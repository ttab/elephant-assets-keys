package keys

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ttab/elephant-assets-client/signing"
	"github.com/ttab/elephant-assets-keys/internal/postgres"
	elepg "github.com/ttab/elephantine/pg"
)

// Store persists the key set. The service that rotates the keys is the only
// writer.
type Store interface {
	// Load returns the persisted set, or an empty set when none has
	// been persisted yet.
	Load(ctx context.Context) (*Set, error)
	Save(ctx context.Context, set *Set) error
}

// PostgresStore keeps the key set as one row per key in the signing_key
// table, keyed by kid. Each key's secret material is sealed with AES-GCM
// under the key-encryption key before it is written, so key material is
// never at rest in plaintext — the same approach elephant-index uses for
// its stored credentials. Retired keys are kept as tombstone rows with a
// NULL secret so their kids are never reused.
//
// The table is created by the migration in this module's schema directory,
// which the service vendors into its own ./schema — see that package. The
// queries are this module's own (internal/postgres), so a service's sqlc
// setup neither has to know about the table nor has to spell the queries the
// same way as the other services that use it.
type PostgresStore struct {
	pool *pgxpool.Pool
	q    *postgres.Queries
	key  [EncryptionKeySize]byte
	log  *slog.Logger
}

// PostgresStoreOption configures a PostgresStore.
type PostgresStoreOption func(*PostgresStore)

// WithStoreLogger sets the logger the store reports an unreadable key row
// on. It defaults to slog.Default().
func WithStoreLogger(log *slog.Logger) PostgresStoreOption {
	return func(s *PostgresStore) {
		if log != nil {
			s.log = log
		}
	}
}

// NewPostgresStore returns a Store backed by the signing_key table in the
// pool's database, sealing secret material under key. Parse key from the
// environment with ParseEncryptionKey.
func NewPostgresStore(
	pool *pgxpool.Pool, key [EncryptionKeySize]byte,
	opts ...PostgresStoreOption,
) *PostgresStore {
	s := PostgresStore{
		pool: pool,
		q:    postgres.New(pool),
		key:  key,
		log:  slog.Default(),
	}

	for _, opt := range opts {
		opt(&s)
	}

	return &s
}

// Load reads the key set. A row whose secret cannot be decrypted is kept as
// a key without material rather than failing the whole load: the
// key-encryption key it was sealed under is gone, so nothing can sign or
// verify with that kid again, but the service must still be able to start,
// rotate a usable key in and serve every other key it holds. The kid is
// logged; the encrypted material never is.
func (s *PostgresStore) Load(ctx context.Context) (*Set, error) {
	rows, err := s.q.ListSigningKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("read signing keys: %w", err)
	}

	set := Set{Keys: make([]signing.Key, 0, len(rows))}

	for _, row := range rows {
		key := signing.Key{
			KID:       row.Kid,
			NotBefore: row.NotBefore.Time,
			NotAfter:  row.NotAfter.Time,
			Use:       signing.KeyUse(row.Use),
		}

		if row.Secret.Valid {
			secret, err := decrypt(row.Secret.String, s.key)
			if err != nil {
				s.log.WarnContext(ctx,
					"discarding an unreadable signing key",
					"kid", row.Kid,
					"err", err.Error())
			} else {
				key.Secret = secret
			}
		}

		set.Keys = append(set.Keys, key)
	}

	return &set, nil
}

func (s *PostgresStore) Save(ctx context.Context, set *Set) error {
	return elepg.WithTX(ctx, s.pool, func(tx pgx.Tx) error { //nolint:wrapcheck
		q := s.q.WithTx(tx)

		for _, key := range set.Keys {
			var secret pgtype.Text

			if len(key.Secret) > 0 {
				encrypted, err := encrypt(key.Secret, s.key)
				if err != nil {
					return fmt.Errorf(
						"encrypt secret for %q: %w", key.KID, err)
				}

				secret = pgtype.Text{String: encrypted, Valid: true}
			}

			err := q.UpsertSigningKey(ctx, postgres.UpsertSigningKeyParams{
				Kid:       key.KID,
				Secret:    secret,
				NotBefore: pgtype.Timestamptz{Time: key.NotBefore, Valid: true},
				NotAfter:  pgtype.Timestamptz{Time: key.NotAfter, Valid: true},
				Use:       string(key.Use),
			})
			if err != nil {
				return fmt.Errorf("upsert key %q: %w", key.KID, err)
			}
		}

		return nil
	})
}
