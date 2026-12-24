CREATE TABLE IF NOT EXISTS consultations (
    id TEXT PRIMARY KEY NOT NULL DEFAULT (lower(hex(randomblob(16)))),
    sender TEXT NOT NULL,
    dest TEXT NOT NULL CHECK (sender <> dest),
    body TEXT NOT NULL,
    expires INTEGER NOT NULL,
    answer TEXT,
    retry_key TEXT,
    UNIQUE(sender, retry_key)
) STRICT;

CREATE INDEX IF NOT EXISTS pending_by_dest ON consultations(dest) WHERE answer IS NULL;

CREATE TABLE IF NOT EXISTS outbox (
    request_id TEXT NOT NULL REFERENCES consultations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ask','reply')),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','uncertain','queued','fetched')),
    PRIMARY KEY(request_id,kind)
) STRICT;

CREATE INDEX IF NOT EXISTS pending_notices ON outbox(state) WHERE state='pending';

-- Inter-node replication is independent of local application notifications.
CREATE TABLE IF NOT EXISTS transfers (
    request_id TEXT NOT NULL REFERENCES consultations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ask','reply')),
    retry_at INTEGER NOT NULL DEFAULT 0,
    delivered INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(request_id,kind)
) STRICT;
CREATE INDEX IF NOT EXISTS transfers_due ON transfers(retry_at) WHERE delivered=0;
