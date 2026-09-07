package keys

import (
	"io"
	"log"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ttab/elephant-assets-client/signing"
	"github.com/ttab/elephant-assets-keys/schema"
	"github.com/ttab/eltest"
)

func TestMain(m *testing.M) {
	exitCode := m.Run()

	err := eltest.PurgeBackingServices()
	if err != nil {
		log.Printf("purge backing services: %v", err)
	}

	os.Exit(exitCode)
}

// storeTestPool creates a migrated per-test database in the shared test
// PostgreSQL container. The migrations are this module's own, which is also
// what a service vendors into its ./schema, so the test exercises the same
// DDL the services run.
func storeTestPool(t *testing.T) *pgxpool.Pool {
	t.Helper()

	pg := eltest.NewPostgres(t, eltest.Postgres17_6)
	env := pg.Database(t, "keys", schema.Migrations, true)

	pool, err := pgxpool.New(t.Context(), env.PostgresURI)
	if err != nil {
		t.Fatalf("create connection pool: %v", err)
	}

	t.Cleanup(pool.Close)

	return pool
}

// TestPostgresStore exercises the encrypted per-key store: a set survives
// the round trip, the secret column holds ciphertext rather than key
// material, and a retired key persists as a tombstone.
func TestPostgresStore(t *testing.T) {
	pool := storeTestPool(t)
	ctx := t.Context()

	var key [EncryptionKeySize]byte
	copy(key[:], "0123456789abcdef0123456789abcdef")

	store := NewPostgresStore(pool, key)

	// An empty store loads an empty set.
	set, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("load empty: %v", err)
	}

	if len(set.Keys) != 0 {
		t.Fatalf("expected empty set, got %d keys", len(set.Keys))
	}

	// Bootstrap, save, reload — the active keys survive the round trip.
	_, err = EnsureRotation(set, time.Now(), DefaultPolicy())
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}

	err = store.Save(ctx, set)
	if err != nil {
		t.Fatalf("save: %v", err)
	}

	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	if len(loaded.Keys) != len(set.Keys) {
		t.Fatalf("expected %d keys, got %d", len(set.Keys), len(loaded.Keys))
	}

	now := time.Now()

	for _, use := range []signing.KeyUse{
		signing.KeyUseDelivery, signing.KeyUsePublic,
	} {
		orig, ok := set.ActiveFor(now, use)
		if !ok {
			t.Fatalf("no active %s key after bootstrap", use)
		}

		back, ok := loaded.ActiveFor(now, use)
		if !ok {
			t.Fatalf("no active %s key after reload", use)
		}

		if back.KID != orig.KID ||
			string(back.Secret) != string(orig.Secret) {
			t.Errorf("%s key did not survive the round trip", use)
		}

		// timestamptz keeps microseconds, so a reloaded window is the
		// original truncated — never rounded up, which would let a key
		// verify a token minted a hair before its window opened.
		if !back.NotBefore.Equal(orig.NotBefore.Truncate(time.Microsecond)) ||
			!back.NotAfter.Equal(orig.NotAfter.Truncate(time.Microsecond)) {
			t.Errorf("%s key window did not survive the round trip: "+
				"%v-%v, want %v-%v", use,
				back.NotBefore, back.NotAfter,
				orig.NotBefore, orig.NotAfter)
		}
	}

	active, _ := set.ActiveFor(now, signing.KeyUseDelivery)

	// The secret column must be ciphertext, never the raw key material.
	var stored string

	err = pool.QueryRow(ctx,
		"SELECT secret FROM signing_key WHERE kid = $1", active.KID,
	).Scan(&stored)
	if err != nil {
		t.Fatalf("read stored secret: %v", err)
	}

	if stored == string(active.Secret) {
		t.Error("secret stored in plaintext")
	}

	if stored[:3] != "v1." {
		t.Errorf("stored secret is not versioned ciphertext: %.8q", stored)
	}

	// A store opened under a different key still loads: a key whose
	// material cannot be decrypted comes back without material, so
	// nothing signs or verifies with it, rather than failing the load and
	// taking the whole service down with it. The kid is kept so that
	// rotation cannot reallocate it.
	var wrong [EncryptionKeySize]byte
	copy(wrong[:], "ffffffffffffffffffffffffffffffff")

	unreadable, err := NewPostgresStore(pool, wrong,
		WithStoreLogger(discardTestLogger())).Load(ctx)
	if err != nil {
		t.Fatalf("load under the wrong key-encryption key: %v", err)
	}

	if len(unreadable.Keys) != len(loaded.Keys) {
		t.Errorf("loaded %d keys under the wrong key, want %d",
			len(unreadable.Keys), len(loaded.Keys))
	}

	for _, k := range unreadable.Keys {
		if len(k.Secret) > 0 {
			t.Errorf("key %q kept material under the wrong key", k.KID)
		}
	}

	if _, ok := unreadable.ActiveFor(now, signing.KeyUseDelivery); ok {
		t.Error("an unreadable key set must have no active key")
	}

	// A retired key persists as a tombstone with a NULL secret.
	retired := loaded.Keys[0].KID
	for i := range loaded.Keys {
		loaded.Keys[i].Secret = nil
	}

	err = store.Save(ctx, loaded)
	if err != nil {
		t.Fatalf("save tombstones: %v", err)
	}

	var secretNull bool

	err = pool.QueryRow(ctx,
		"SELECT secret IS NULL FROM signing_key WHERE kid = $1", retired,
	).Scan(&secretNull)
	if err != nil {
		t.Fatalf("check tombstone: %v", err)
	}

	if !secretNull {
		t.Error("tombstoned key should have a NULL secret")
	}

	// A tombstone still keeps its kid allocated after a reload, so
	// EnsureRotation cannot mint new material under it.
	tombstoned, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("reload tombstones: %v", err)
	}

	if !kidExists(tombstoned, retired) {
		t.Errorf("expected %q to remain allocated", retired)
	}
}

// discardTestLogger is a logger that throws everything away, for the tests
// that exercise a path that warns.
func discardTestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestPostgresStoreKeepsExistingMaterial covers the write rule that makes a
// lost key-generation race harmless: a second writer that allocated the
// same kid with different material cannot replace what is stored, while a
// retirement (a NULL secret) still applies.
func TestPostgresStoreKeepsExistingMaterial(t *testing.T) {
	pool := storeTestPool(t)
	ctx := t.Context()

	var key [EncryptionKeySize]byte
	copy(key[:], "0123456789abcdef0123456789abcdef")

	store := NewPostgresStore(pool, key, WithStoreLogger(discardTestLogger()))

	now := time.Date(2026, 9, 4, 10, 0, 0, 0, time.UTC)

	first, err := signing.GenerateKey(
		kidA, signing.KeyUseDelivery, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate the first key: %v", err)
	}

	err = store.Save(ctx, &Set{Keys: []signing.Key{first}})
	if err != nil {
		t.Fatalf("save the first key: %v", err)
	}

	// The same kid, different material: what a second replica bootstrapping
	// against the same empty database would produce.
	second, err := signing.GenerateKey(
		kidA, signing.KeyUseDelivery, now, now.Add(24*time.Hour))
	if err != nil {
		t.Fatalf("generate the second key: %v", err)
	}

	if string(second.Secret) == string(first.Secret) {
		t.Fatal("the two generated keys share their material")
	}

	err = store.Save(ctx, &Set{Keys: []signing.Key{second}})
	if err != nil {
		t.Fatalf("save the second key: %v", err)
	}

	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}

	if len(loaded.Keys) != 1 {
		t.Fatalf("expected one key, got %d", len(loaded.Keys))
	}

	if string(loaded.Keys[0].Secret) != string(first.Secret) {
		t.Error("the stored key material was overwritten by the second writer")
	}

	// Retirement is the one write that does replace the secret column.
	retired := loaded.Keys[0]
	retired.Secret = nil

	err = store.Save(ctx, &Set{Keys: []signing.Key{retired}})
	if err != nil {
		t.Fatalf("save the tombstone: %v", err)
	}

	tombstoned, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("reload the tombstone: %v", err)
	}

	if len(tombstoned.Keys[0].Secret) != 0 {
		t.Error("a retired key kept its material")
	}
}
