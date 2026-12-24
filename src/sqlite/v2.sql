CREATE TABLE muted (recipient TEXT PRIMARY KEY) STRICT;
CREATE TABLE notification_bindings (
    recipient TEXT PRIMARY KEY,
    destination TEXT NOT NULL UNIQUE
) STRICT;

-- A muted notice stays suppressed on unmute. Reading or answering the message
-- can still move it to fetched. Never overwrite an uncertain submission.
DROP INDEX pending_notices;
ALTER TABLE outbox RENAME TO outbox_v1;
CREATE TABLE outbox (
    request_id TEXT NOT NULL REFERENCES consultations(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK (kind IN ('ask','reply')),
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','uncertain','queued','fetched','muted')),
    PRIMARY KEY(request_id,kind)
) STRICT;
INSERT INTO outbox SELECT request_id,kind,state FROM outbox_v1;
DROP TABLE outbox_v1;
CREATE INDEX pending_notices ON outbox(state) WHERE state='pending';

CREATE TRIGGER mute_existing AFTER INSERT ON muted BEGIN
    UPDATE outbox SET state='muted' WHERE state='pending'
      AND EXISTS (SELECT 1 FROM consultations WHERE id=request_id
        AND CASE kind WHEN 'ask' THEN dest ELSE sender END=NEW.recipient);
END;
CREATE TRIGGER mute_new AFTER INSERT ON outbox WHEN NEW.state='pending' BEGIN
    UPDATE outbox SET state='muted' WHERE rowid=NEW.rowid
      AND EXISTS (SELECT 1 FROM consultations JOIN muted
        ON recipient=CASE NEW.kind WHEN 'ask' THEN dest ELSE sender END
        WHERE id=NEW.request_id);
END;
CREATE TRIGGER mute_deferred AFTER UPDATE OF state ON outbox WHEN NEW.state='pending' BEGIN
    UPDATE outbox SET state='muted' WHERE rowid=NEW.rowid
      AND EXISTS (SELECT 1 FROM consultations JOIN muted
        ON recipient=CASE NEW.kind WHEN 'ask' THEN dest ELSE sender END
        WHERE id=NEW.request_id);
END;
