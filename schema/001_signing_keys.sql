CREATE TABLE IF NOT EXISTS signing_key (
       kid text NOT NULL PRIMARY KEY,
       -- Encrypted secret material; NULL for a retired key (a tombstone
       -- that keeps the kid allocated so it is never reused).
       secret text,
       not_before timestamp with time zone NOT NULL,
       not_after timestamp with time zone NOT NULL,
       use text NOT NULL
);

---- create above / drop below ----

DROP TABLE IF EXISTS signing_key;
