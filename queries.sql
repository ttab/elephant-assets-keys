-- name: ListSigningKeys :many
SELECT kid, secret, not_before, not_after, use
FROM signing_key
ORDER BY kid;

-- name: UpsertSigningKey :exec
-- Writes one key row. Existing secret material is never replaced with
-- different material: kids are allocated deterministically, so two replicas
-- that generate a key against the same state pick the same kid, and the
-- loser of that race must not overwrite the material the winner may already
-- have published to the edge. A NULL secret is the retirement tombstone and
-- is always applied.
INSERT INTO signing_key (kid, secret, not_before, not_after, use)
VALUES (@kid, @secret, @not_before, @not_after, @use)
ON CONFLICT (kid) DO UPDATE
        SET secret = CASE
                WHEN excluded.secret IS NULL THEN NULL
                ELSE coalesce(signing_key.secret, excluded.secret)
            END,
            not_before = excluded.not_before,
            not_after = excluded.not_after,
            use = excluded.use;
