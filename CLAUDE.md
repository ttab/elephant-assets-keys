# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with
code in this repository.

## What this is

The signing key authority shared by the services that hand out HMAC-signed
asset URLs: key generation, windowed rotation, the encrypted Postgres store,
and the CloudFront KeyValueStore sync. `README.md` documents the API and the
rotation policy — read it first, and keep it in step with any change to
either.

It was extracted from `../elephant-assets` (`keys/` and the publisher half of
`assets/edge.go`) so that elephant-assets and elephant-hub run one rotation
implementation rather than two. **This module holds the signing keys for
both**, so treat everything here as security-critical: a change that lets a
kid be reallocated, a retired key keep signing, or a sync delete another
flow's entries is a live incident in two systems.

The URL token format itself is not here — it lives in the `signing` package
of `github.com/ttab/elephant-assets-client` (`../elephant-assets-client`),
which this module builds on. The service-specific entries that go into the
KeyValueStore are not here either: elephant-assets keeps its
`BuildEdgeEntries` (namespaces, classes, variants) and elephant-hub builds
its own.

## Build & test

```sh
go vet ./...                # compile check, leaves nothing behind
go test ./...               # the store test starts Postgres in docker (eltest)
golangci-lint run ./...
golangci-lint fmt ./...
```

After changing `schema/` or `queries.sql`:

```sh
mage sql:librarySchema schema schema.sql   # the flat schema sqlc reads
mage sql:generate                          # internal/postgres
```

`TestSchemaMatchesTheMigrations` fails if the first is skipped. Both targets
run their tools in a docker image the mage target pins; never install sqlc or
tern locally, and never run one off the host's PATH — the generated files are
committed build artifacts, so a different compiler version silently
substitutes itself for everyone else's.

## Layout

- `keys.go` — package doc, the `Set` alias, kid allocation. Kids follow
  `{year}{seq}` (`2026a`, `2026b`, …) with a `pub` prefix for public keys.
- `rotate.go` — `Policy`, `DefaultPolicy`, `VerificationKeys`,
  `EnsureRotation`, `RetireKey`. Nothing here schedules anything or starts a
  goroutine: the service calls `EnsureRotation` on its own timer, under its
  own lock.
- `store.go` — `Store` and `PostgresStore`, one row per key in `signing_key`,
  each secret AES-GCM sealed.
- `aes.go` — the seal (the elephant-index scheme, `v1.` + base64url) and
  `ParseEncryptionKey`.
- `schema/` — the tern migration a service vendors with `mage sql:vendor`,
  plus `Migrations` for tests. `schema.sql` at the root is the flattened copy
  sqlc reads, generated from it.
- `queries.sql` / `internal/postgres/` — this module's own sqlc setup, so a
  consuming service's sqlc setup need not know about the table.
- `kvs/` — `Publisher`: `Sync` reconciles a desired entry map against a
  CloudFront KeyValueStore, `PutEntry`/`DeleteEntry` write single entries.

## Invariants worth being careful about

- **A kid is never reallocated.** A retired key stays as a tombstone row:
  kid and window, secret `NULL`. Reallocating one would make an old token
  verify against unrelated key material.
- **A retired key keeps verifying for `Retention` past its window**, because
  a token signed in the window's last minute is valid past it. Shortening
  `Retention` below a service's maximum token lifetime breaks live URLs.
- **The successor is published before it signs.** `Lead` exists so the edge
  knows a key before any signer reaches for it; a signer that flips first
  hands out tokens the edge rejects.
- **Ownership of KVS entries has no default.** `NewPublisher` takes it as an
  argument because `Sync` deletes what it owns and does not mention, and the
  two services draw the line in opposite directions (`OwnedExcept` vs
  `OwnedPrefixes`). A nil rule owns nothing, which leaks stale entries rather
  than deleting live ones.
- **Stored key material is never overwritten.** `UpsertSigningKey` only
  replaces the secret column with `NULL` (retirement); an insert that
  collides with an existing key keeps what is stored. Two replicas
  bootstrapping the same empty database allocate the same kid, and the loser
  must not replace a key the winner may already have published to the edge.
  A rotating caller therefore re-`Load`s after a `Save`.
- **`Load` degrades rather than failing.** A row whose secret will not
  decrypt yields a key without material, not an error, so the wrong
  key-encryption key costs the affected kids rather than the service.
- **Retirement is a separate operation.** `EnsureRotation` will not withdraw
  a key early; `RetireKey` is what an incident uses, and the service still
  has to publish the set for the edge to stop accepting it.
- **A migration is a new file.** Editing `schema/001_signing_keys.sql` breaks
  every service that has already vendored and applied it.
- **Nothing here applies a migration.** A migration at startup turns every
  restart, scale-up and rollback into a schema change.

## Conventions

Mirrors elephant-assets:

- Error wrapping states the action attempted:
  `fmt.Errorf("read signing keys: %w", err)` — never prefix with "failed to".
- No ignored errors. `elephantine.Close` for deferred closes,
  `elephantine/pg` helpers for transactions and rollbacks.
- Fix lint issues properly; `//nolint` only where the linter is genuinely
  wrong, with the reason on the line.
- `wrapcheck` wants errors from external packages wrapped; the `elephantine`
  and `pg` helper signatures are the exceptions already carrying a `//nolint`.
- Keep the dependency set small: `elephant-assets-client/signing`, pgx,
  elephantine (pg helpers), the AWS KVS SDK, and mage/eltest for the build
  and tests. Anything else needs a reason — two services take on every
  dependency added here.
