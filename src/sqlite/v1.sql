-- v0 has a CHECK constraint that only permits ask and reply.
DROP INDEX transfers_due;
ALTER TABLE transfers RENAME TO transfers_v0;
CREATE TABLE transfers (
    request_id TEXT NOT NULL REFERENCES consultations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ask','reply','receipt')),
    retry_at INTEGER NOT NULL DEFAULT 0,
    delivered INTEGER NOT NULL DEFAULT 0 CHECK(delivered IN (0,1)),
    fetched INTEGER NOT NULL DEFAULT 0 CHECK(fetched IN (0,1)),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
    last_error TEXT CHECK(last_error IN ('unconfirmed','send_failed','no_response','rejected','invalid_ack')),
    PRIMARY KEY(request_id,kind)
) STRICT;
INSERT INTO transfers(request_id,kind,retry_at,delivered)
    SELECT request_id,kind,retry_at,delivered FROM transfers_v0;
DROP TABLE transfers_v0;
CREATE INDEX transfers_due ON transfers(retry_at) WHERE delivered=0;
