// Package kvs mirrors a service's desired edge state into a CloudFront
// KeyValueStore, which is where a CloudFront Function verifying signed URLs
// reads its key material and its kill switches from.
//
// The entries themselves are the service's business: this package knows only
// how to reconcile a map of them against the store, and which of the store's
// entries the caller is allowed to remove.
package kvs

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfrontkeyvaluestore"
	"github.com/aws/aws-sdk-go-v2/service/cloudfrontkeyvaluestore/types"
)

// Owned reports whether a KeyValueStore entry is the publisher's to
// reconcile. Sync puts and updates whatever it is given, but deletes only
// entries this says it owns, so entries another flow writes — a take-down,
// an operator's kill switch — survive a sync that does not mention them.
//
// It has no default: getting it wrong deletes another flow's entries, and
// the two services that share this package draw the line in opposite
// directions, so NewPublisher asks for it.
type Owned func(key string) bool

// OwnedExcept claims every entry except the ones under the given prefixes.
// Use it when the publisher writes the bulk of the store and another flow
// owns a few reserved namespaces — elephant-assets, whose take-down flow
// owns "pin:" and "deny:".
func OwnedExcept(prefixes ...string) Owned {
	return func(key string) bool {
		for _, prefix := range prefixes {
			if strings.HasPrefix(key, prefix) {
				return false
			}
		}

		return true
	}
}

// OwnedPrefixes claims only the entries under the given prefixes. Use it
// when the publisher writes a known, narrow set — elephant-hub, which writes
// "key:" and "deny:aud:" and must leave anything else in the store alone.
func OwnedPrefixes(prefixes ...string) Owned {
	return func(key string) bool {
		for _, prefix := range prefixes {
			if strings.HasPrefix(key, prefix) {
				return true
			}
		}

		return false
	}
}

// updateBatchSize is the CloudFront KVS UpdateKeys batch limit.
const updateBatchSize = 50

// Publisher mirrors the entries a service owns into a CloudFront
// KeyValueStore.
type Publisher struct {
	client *cloudfrontkeyvaluestore.Client
	arn    string
	owned  Owned
}

// NewPublisher returns a Publisher for the KeyValueStore named by arn.
// owned decides which of the store's existing entries Sync may delete; see
// Owned, OwnedExcept and OwnedPrefixes. A nil owned makes Sync delete
// nothing, which is the safe reading of "unspecified" but leaves stale keys
// behind, so pass one.
func NewPublisher(
	client *cloudfrontkeyvaluestore.Client, arn string, owned Owned,
) *Publisher {
	if owned == nil {
		owned = func(string) bool { return false }
	}

	return &Publisher{
		client: client,
		arn:    arn,
		owned:  owned,
	}
}

// SyncResult reports what a Sync changed. A healthy steady state writes
// nothing; a sync that keeps putting the same entries means something else
// is editing the store.
type SyncResult struct {
	Puts    int
	Deletes int
}

// Sync reconciles the store with the desired entries: missing and changed
// entries are put, stale entries the publisher owns are deleted, and
// entries it does not own are left alone.
func (p *Publisher) Sync(
	ctx context.Context, desired map[string]string,
) (SyncResult, error) {
	var res SyncResult

	desc, err := p.client.DescribeKeyValueStore(ctx,
		&cloudfrontkeyvaluestore.DescribeKeyValueStoreInput{
			KvsARN: aws.String(p.arn),
		})
	if err != nil {
		return res, fmt.Errorf("describe key value store: %w", err)
	}

	etag := desc.ETag

	current := make(map[string]string)

	var nextKey *string

	for {
		page, err := p.client.ListKeys(ctx,
			&cloudfrontkeyvaluestore.ListKeysInput{
				KvsARN:    aws.String(p.arn),
				NextToken: nextKey,
			})
		if err != nil {
			return res, fmt.Errorf("list keys: %w", err)
		}

		for _, item := range page.Items {
			current[aws.ToString(item.Key)] = aws.ToString(item.Value)
		}

		if page.NextToken == nil {
			break
		}

		nextKey = page.NextToken
	}

	var (
		puts    []types.PutKeyRequestListItem
		deletes []types.DeleteKeyRequestListItem
	)

	for key, value := range desired {
		if current[key] != value {
			puts = append(puts, types.PutKeyRequestListItem{
				Key:   aws.String(key),
				Value: aws.String(value),
			})
		}
	}

	for key := range current {
		if !p.owned(key) {
			continue
		}

		if _, ok := desired[key]; !ok {
			deletes = append(deletes, types.DeleteKeyRequestListItem{
				Key: aws.String(key),
			})
		}
	}

	for len(puts) > 0 || len(deletes) > 0 {
		batchPuts := take(&puts, updateBatchSize)
		batchDeletes := take(&deletes, updateBatchSize-len(batchPuts))

		update, err := p.client.UpdateKeys(ctx,
			&cloudfrontkeyvaluestore.UpdateKeysInput{
				KvsARN:  aws.String(p.arn),
				IfMatch: etag,
				Puts:    batchPuts,
				Deletes: batchDeletes,
			})
		if err != nil {
			return res, fmt.Errorf("update keys: %w", err)
		}

		res.Puts += len(batchPuts)
		res.Deletes += len(batchDeletes)

		etag = update.ETag
	}

	return res, nil
}

// PutEntry writes a single entry to the store. Used by the flows that own
// the entries Sync leaves alone — a take-down, an audience kill switch.
func (p *Publisher) PutEntry(ctx context.Context, key, value string) error {
	desc, err := p.client.DescribeKeyValueStore(ctx,
		&cloudfrontkeyvaluestore.DescribeKeyValueStoreInput{
			KvsARN: aws.String(p.arn),
		})
	if err != nil {
		return fmt.Errorf("describe key value store: %w", err)
	}

	_, err = p.client.PutKey(ctx, &cloudfrontkeyvaluestore.PutKeyInput{
		KvsARN:  aws.String(p.arn),
		IfMatch: desc.ETag,
		Key:     aws.String(key),
		Value:   aws.String(value),
	})
	if err != nil {
		return fmt.Errorf("put key: %w", err)
	}

	return nil
}

// DeleteEntry removes a single entry from the store; removing an entry
// that doesn't exist is not an error.
func (p *Publisher) DeleteEntry(ctx context.Context, key string) error {
	desc, err := p.client.DescribeKeyValueStore(ctx,
		&cloudfrontkeyvaluestore.DescribeKeyValueStoreInput{
			KvsARN: aws.String(p.arn),
		})
	if err != nil {
		return fmt.Errorf("describe key value store: %w", err)
	}

	_, err = p.client.DeleteKey(ctx, &cloudfrontkeyvaluestore.DeleteKeyInput{
		KvsARN:  aws.String(p.arn),
		IfMatch: desc.ETag,
		Key:     aws.String(key),
	})

	if _, ok := errors.AsType[*types.ResourceNotFoundException](err); ok {
		return nil
	}

	if err != nil {
		return fmt.Errorf("delete key: %w", err)
	}

	return nil
}

func take[T any](items *[]T, n int) []T {
	if n <= 0 || len(*items) == 0 {
		return nil
	}

	if n > len(*items) {
		n = len(*items)
	}

	batch := (*items)[:n]
	*items = (*items)[n:]

	return batch
}
