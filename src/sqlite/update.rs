//! A signed operator can compare durable, unanswered work across a binary
//! replacement. This is a snapshot, not a network fence. Never reissue an ask.
use super::{Result, Store, StoreError, control, notification};
use rusqlite::Connection;
use serde_json::{Value, json};
use un_agent_link_protocol::{crypto::sha256, identity::to_lower_hex};

fn fold(db: &Connection, sql: &str, now: i64, digest: &mut [u8; 32]) -> Result<u64> {
    let mut stmt = db.prepare(sql)?;
    let mut rows = stmt.query([now])?;
    let mut count = 0;
    while let Some(row) = rows.next()? {
        let item: String = row.get(0)?;
        // Stream one row at a time. No plaintext leaves the daemon.
        let mut block = [0; 64];
        block[..32].copy_from_slice(digest);
        block[32..].copy_from_slice(&sha256(item.as_bytes()));
        *digest = sha256(&block);
        count += 1;
    }
    Ok(count)
}

impl<F: Fn() -> i64> Store<F> {
    pub(super) fn check_update(&mut self, expected: Option<&str>) -> Result<Value> {
        let rt = self
            .bridge
            .clone()
            .ok_or(StoreError::Exchange("update checkpoints require v2"))?;
        let engine = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let wire = &engine.db;
        let node = engine.local_node().as_str();
        let result = self.write(|db, now| {
            if control::mode(db)? != "draining" {
                return Err(StoreError::Exchange("pause intake before update-check"));
            }
            ensure_idle(wire, db, now)?;
            let mut digest = sha256(format!("ual:carry:1:{node}").as_bytes());
            let open = fold(wire, WIRE_ROWS, now, &mut digest)?;
            let local = fold(db, JOURNAL_ROWS, now, &mut digest)?;
            let checkpoint = to_lower_hex(&digest);
            if let Some(expected) = expected {
                if expected != checkpoint {
                    return Err(StoreError::Exchange(
                        "pending work changed; intake remains paused, reconcile before resume",
                    ));
                }
                db.execute(
                    "UPDATE operation_mode SET mode='open' WHERE singleton=1",
                    [],
                )?;
            }
            Ok(json!({
                "protocol": 2, "mode": control::mode(db)?, "mode_scope": "local_ipc",
                "checkpoint": checkpoint, "wire_open": open, "ipc_open": local
            }))
        })?;
        drop(engine);
        if expected.is_some() {
            self.record_audit(
                "info",
                "intake",
                "resumed after update checkpoint matched",
                None,
                None,
            );
        }
        Ok(result)
    }
}

const WIRE_ROWS: &str = "SELECT json_array('wire',asker_node,request_id,target_node,
    from_mailbox_id,to_mailbox_id,hex(ask_transfer_id),created_at,expires_at,body_utf8)
    FROM consultations WHERE state='open' AND expires_at>? ORDER BY asker_node,request_id";
const JOURNAL_ROWS: &str = "SELECT json_array('ipc',id,sender,dest,retry_key,expires,body,o.state)
    FROM consultations c LEFT JOIN outbox o ON o.request_id=c.id AND o.kind='ask'
    WHERE answer IS NULL AND expires>? ORDER BY id";

fn ensure_idle(wire: &Connection, db: &Connection, now: i64) -> Result<()> {
    let d = notification::snapshot(db, now)?;
    let pending: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM outbox o JOIN consultations c ON c.id=o.request_id
         WHERE o.state='pending' AND c.expires>?)",
        [now],
        |r| r.get(0),
    )?;
    let busy: bool = wire.query_row(
        "SELECT EXISTS(SELECT 1 FROM outbox WHERE state IN ('pending','in_flight'))
         OR EXISTS(SELECT 1 FROM artifacts WHERE state!='committed')
         OR EXISTS(SELECT 1 FROM consultations
            WHERE state='open' AND expires_at>? AND delivery_state!='delivered')",
        [now],
        |r| r.get(0),
    )?;
    if busy || pending || d.outstanding_transfers != 0 || d.unread_replies != 0 || d.uncertain != 0
    {
        return Err(StoreError::Exchange(
            "resolve transfers, unread replies and outstanding notices before updating",
        ));
    }
    Ok(())
}
