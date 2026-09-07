# elephant-assets-keys

The signing key authority for services that hand out HMAC-signed asset
URLs: key generation, windowed rotation, an encrypted Postgres store, and
the CloudFront KeyValueStore sync that puts the verification keys where a
CloudFront Function can read them.

It is shared rather than copied so that the rotation schedule is reviewed
once instead of per service, and so that a signer and the edge verifier can
never disagree about which key material is valid. Two services use it:

* **elephant-assets** signs image URLs (`key:`, `keyuse:`, `namespaces`,
  `classes` and `variants` KVS entries; its take-down flow owns `pin:` and
  `deny:`).
* **elephant-hub** signs plugin and schema asset URLs (`key:` and
  `deny:aud:` entries only).

The URL token format itself lives in
[`elephant-assets-client/signing`](https://github.com/ttab/elephant-assets-client),
which this module builds on; the entries a service wants in the
KeyValueStore are the service's own business.

```go
import (
	"github.com/ttab/elephant-assets-keys"
	"github.com/ttab/elephant-assets-keys/kvs"
)
```

The module path's last element is `elephant-assets-keys`, but the package is
`keys` — the import above binds `keys`, and that is how call sites read.

## The key set

`keys.Set` is an alias for `signing.Set`: every key the service still has to
care about, each with a kid, secret material, a validity window and a use.

* **Delivery keys** are rotated on a schedule and sign URLs with a bounded
  expiry.
* **Public keys** sign permanent URLs (`exp=0`), so they are rotated rarely
  and with long overlapping windows. A service that mints no permanent URLs
  gets one anyway — it costs a row — and can ignore it.

`Set.ActiveFor(t, use)` picks the key a signer should use: the one whose
window covers `t`, preferring the most recently opened window.
`keys.VerificationKeys(set, now, policy)` returns what the edge must accept,
which is a wider set: upcoming keys (pre-distributed before signers reach
for them) and recently retired ones (tokens signed just before a window
closed are still valid).

A retired key is kept as a **tombstone**: its row stays, with the secret
gone. That is what stops a kid from ever being reallocated with different
key material, which would make an old token verify against a new key.

## Rotation policy

`keys.DefaultPolicy()`:

| Field               | Default  | Meaning                                                                    |
|---------------------|----------|----------------------------------------------------------------------------|
| `Lifetime`          | 90 days  | How long a delivery key signs for.                                         |
| `Lead`              | 14 days  | How far ahead of the handover the successor is generated and published.    |
| `Retention`         | 45 days  | How long a retired delivery key keeps verifying (max token lifetime plus margin). |
| `PublicLifetime`    | 10 years | How long a public key signs and verifies for.                              |
| `PublicRotateEvery` | 1 year   | How often a fresh public key is minted.                                    |
| `PublicRetention`   | 0        | A public key is dropped exactly when its window closes.                    |

`Retention` has to cover the longest token a service mints, plus the time it
takes to notice and fix a rotation job that has stopped running. A service
with a shorter maximum token lifetime can shorten it; one that mints longer
tokens **must** lengthen it, or tokens will stop verifying before they
expire.

Because the newest public key signs, a permanent URL is guaranteed to keep
working for at least `PublicLifetime - PublicRotateEvery` — nine years on
the defaults — and that floor does not shrink as the years pass.

`keys.EnsureRotation(set, now, policy)` advances a set to whatever the policy
requires at `now`: it bootstraps an empty set, keeps an active delivery key,
pre-distributes the successor inside the lead window, rolls the public key,
and tombstones anything past its retention horizon. It is idempotent and
reports whether the set changed, so the caller only writes when it has to:

```go
set, err := store.Load(ctx)
if err != nil { … }

changed, err := keys.EnsureRotation(set, time.Now(), policy)
if err != nil { … }

if changed {
	err = store.Save(ctx, set)
	if err != nil { … }
}
```

Run that on a schedule — hourly is plenty — under a lock, so that only one
replica rotates. **The lock has to cover the load, the rotation and the
save**, not just the schedule: kids are allocated deterministically, so two
replicas rotating against the same state generate the same kid with
different material. `Save` refuses to replace stored material for exactly
that reason (below), but a caller that keeps what it generated rather than
what was stored would sign with a key nothing else knows.

Nothing in this module schedules anything or starts a goroutine.

### Withdrawing a key early

`keys.RetireKey(set, kid, now)` drops one key's material and closes its
window at `now`. That is the answer to leaked key material, which the
mechanical schedule cannot express — `EnsureRotation` only retires a key
once its window has closed and its retention has run out, which is months.
Afterwards the key signs nothing, verifies nothing, and drops out of
`VerificationKeys`, so the next edge store sync deletes its entry; the kid
stays as a tombstone. Save, run `EnsureRotation` to mint the replacement,
and publish:

```go
changed, err := keys.RetireKey(set, kid, time.Now())
if err != nil { … } // an unknown kid: a typo must not read as containment
```

It reports `false` for a key that was already retired, so running it twice
is not a failure.

## Storage

`keys.Store` is the persistence interface (`Load`, `Save`).
`keys.NewPostgresStore(pool, key)` is the implementation: one row per key in
the `signing_key` table, with each secret sealed with AES-GCM under a 32-byte
key-encryption key, so key material is never at rest in plaintext.

`keys.ParseEncryptionKey` decodes that key from an environment value,
accepting both base64 and hex (the two services were configured with
different encodings before they shared this code):

```go
key, err := keys.ParseEncryptionKey(os.Getenv("ASSET_KEY_ENCRYPTION_KEY"))
if err != nil { … }

store := keys.NewPostgresStore(pool, key)
```

Losing the key-encryption key means losing every signing key, which
invalidates every URL in circulation. Rotating it is not implemented; it
would mean re-sealing every row.

`Load` does not fail on a row it cannot decrypt: the key comes back without
material — so nothing signs or verifies with it and `ActiveFor` skips it —
and the kid is logged at warn level. A service started against the wrong
key-encryption key therefore comes up, rotates a usable key in and keeps
serving everything that does not depend on the unreadable ones, rather than
refusing to start. `Save` then tombstones those rows, since material nothing
can read is worth nothing.

`Save` never replaces existing material with different material: only a
retirement (a `NULL` secret) rewrites the secret column. That is what makes
a lost key-generation race harmless — the winner's key stays — and it is why
a rotating caller should re-`Load` after a `Save` rather than trust what it
generated.

The queries are the module's own (`internal/postgres`, generated by sqlc), so
a consuming service's sqlc setup does not have to know about the table.

### Getting the table created

Nothing here applies a migration — a migration at startup turns every
restart, scale-up and rollback into a schema change. The migration lives in
`schema/001_signing_keys.sql`, and a service **vendors** it into its own
`./schema`, because neither `mage sql:migrate` nor elephant-platform's
`setup db migrate` looks inside a dependency:

```sh
mage sql:vendorAdd github.com/ttab/elephant-assets-keys schema
mage sql:vendor
mage sql:migrate
```

`mage sql:vendorCheck` (wire it into a test) then fails if a later version of
this module ships a migration the service has not vendored.

`schema.Migrations` embeds the same files for a test that migrates a scratch
database.

## Edge sync

`kvs.Publisher` reconciles a map of desired entries against a CloudFront
KeyValueStore.

```go
publisher := kvs.NewPublisher(
	cloudfrontkeyvaluestore.NewFromConfig(awsConf), kvsARN,
	kvs.OwnedPrefixes("key:", "deny:aud:"))

entries := map[string]string{}
for _, k := range keys.VerificationKeys(set, now, policy) {
	entries["key:"+k.KID] = k.Secret.Hex()
}

res, err := publisher.Sync(ctx, entries)
```

`Sync` puts what is missing or changed and deletes what is stale — but only
among the entries the publisher **owns**, so entries another flow writes
survive a sync that does not mention them. Ownership has no default, because
getting it wrong deletes another flow's entries and the two services draw
the line in opposite directions:

* `kvs.OwnedPrefixes("key:", "deny:aud:")` — an allow-list, for a service
  that writes a known narrow set.
* `kvs.OwnedExcept("pin:", "deny:")` — a deny-list, for a service that
  writes the bulk of the store and reserves a few namespaces for another
  flow.

A healthy steady state returns a zero `SyncResult`. A sync that keeps putting
the same entries means something else is editing the store.

`PutEntry` and `DeleteEntry` write single entries, for the flows that own
what `Sync` leaves alone — a take-down, an audience kill switch. Deleting an
entry that does not exist is not an error.

## Development

```sh
go test ./...          # the store test starts Postgres in docker via eltest
golangci-lint run ./...
golangci-lint fmt ./...
```

After changing `schema/` or `queries.sql`:

```sh
mage sql:librarySchema schema schema.sql   # regenerate the flat schema sqlc reads
mage sql:generate                          # regenerate internal/postgres
```

`TestSchemaMatchesTheMigrations` fails if the first step is skipped. Both
targets run their tools in a pinned docker image; never install sqlc or tern
locally.

A new migration is a **new file** in `schema/`. Editing an existing one
breaks every service that has already vendored and applied it.
