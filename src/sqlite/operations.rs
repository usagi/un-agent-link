//! Per-mailbox receipts and operational data. Never return payloads or retry keys.
use super::{Result, Store, directory, schema};
use crate::{Error, LIFETIME};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

impl<F: Fn() -> i64> Store<F> {
    /// Bounded, non-consuming MCP catch-up after a lost notification.
    pub fn unread_notices(&mut self, actor: &str) -> Result<Value> {
        self.participants(actor)?;
        self.write(|db, now| {
            let mut query = db.prepare(
                "SELECT o.kind,o.request_id FROM outbox o JOIN consultations c ON c.id=o.request_id
                 WHERE c.expires>? AND o.state IN ('pending','queued','uncertain')
                 AND CASE o.kind WHEN 'ask' THEN c.dest ELSE c.sender END=?
                 ORDER BY o.rowid LIMIT 101",
            )?;
            let mut items = query
                .query_map(params![now, actor], |r| {
                    Ok(json!({
                        "kind":r.get::<_,String>(0)?, "request_id":r.get::<_,String>(1)?
                    }))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let more = items.len() > 100;
            items.truncate(100);
            Ok(json!({"items":items,"more":more}))
        })
    }

    /// A receipt and its optional network transfer commit together.
    pub fn ack(&mut self, actor: &str, id: &str) -> Result<()> {
        self.participants(actor)?;
        let local = self.local.clone();
        let node = self.directory.node.clone();
        let legacy = self.bridge.is_none();
        self.queue_ack(actor, id)?;
        self.write(|db, now| {
            let sender: String = db
                .query_row(
                    "SELECT sender FROM consultations WHERE id=? AND dest=? AND expires>?",
                    params![id, actor, now],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Unavailable)?;
            let changed = db.execute(
                "UPDATE outbox SET state='fetched'
                 WHERE request_id=? AND kind='ask' AND state!='fetched'",
                [id],
            )?;
            if sender == "@job" {
                db.execute(
                    "UPDATE consultations SET answer='received' WHERE id=? AND answer IS NULL",
                    [id],
                )?;
            }
            // A departed local lease must never turn into a network route.
            if legacy
                && changed == 1
                && !local.contains(&sender)
                && node.is_some()
                && directory::owner(&sender) != node.as_deref()
            {
                db.execute(
                    "INSERT INTO transfers(request_id,kind) VALUES (?,'receipt')",
                    [id],
                )?;
            }
            Ok(())
        })
    }

    /// Only reschedule durable, deduplicated node transfers owned by this actor.
    /// An external notification with unknown outcome is never requeued here.
    pub fn recover(&mut self, actor: &str, id: &str) -> Result<usize> {
        self.participants(actor)?;
        self.write(|db, now| {
            let sender: bool = db
                .query_row(
                    "SELECT sender=?1 FROM consultations WHERE id=?2
                 AND (sender=?1 OR dest=?1) AND expires>?3",
                    params![actor, id, now],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Error::Unavailable)?;
            Ok(db.execute(
                "UPDATE transfers SET retry_at=0 WHERE request_id=? AND delivered=0
                 AND retry_at>0 AND (kind='ask')=?",
                params![id, sender],
            )?)
        })
    }

    pub fn purge_older_than(&mut self, cutoff: i64) -> Result<usize> {
        // Both child tables use ON DELETE CASCADE. Keep the entire record
        // while the outcome of even one notification is unknown.
        let rt = self.bridge.clone().filter(|_| self.attention);
        let wire = rt
            .as_ref()
            .map(|r| r.store.lock().map_err(|_| super::StoreError::Conflict))
            .transpose()?;
        self.write(|db, _| {
            let mut removed = 0;
            // Retain the local receipt while the wire store could recreate a reply notice.
            if let Some(wire) = wire {
                let mut q = db.prepare(
                    "SELECT c.id,c.retry_key FROM consultations c JOIN attention.ask_timing t ON t.id=c.id
                     WHERE c.expires=? AND t.answered<? AND c.answer IS NOT NULL
                     AND NOT EXISTS(SELECT 1 FROM outbox WHERE request_id=c.id AND state='uncertain')",
                )?;
                let mut rows = q.query(params![un_agent_link_protocol::UNTIL_CLOSED, cutoff])?;
                let mut stale = Vec::new();
                let mut exists = wire.db.prepare(
                    "SELECT 1 FROM consultations WHERE asker_node=? AND request_id=? AND lower(hex(ask_transfer_id))=?",
                )?;
                while let Some(row) = rows.next()? {
                    let key: String = row.get(1)?;
                    let fields: Vec<_> = key.split(':').collect();
                    if let ["v2", node, rid, transfer, _] = fields.as_slice()
                        && !exists.exists(params![node, rid, transfer])?
                    {
                        stale.push(row.get::<_, String>(0)?);
                    }
                }
                for id in stale {
                    removed += db.execute("DELETE FROM consultations WHERE id=?", [id])?;
                }
            }
            Ok(removed + db.execute(
                "DELETE FROM consultations WHERE expires < ?1 AND expires > -?1 AND NOT EXISTS
                 (SELECT 1 FROM outbox WHERE request_id=consultations.id AND state='uncertain')",
                [cutoff],
            )?)
        })
    }

    pub(crate) fn directory_gaps(&self, target: Option<(&str, &str)>) -> (usize, usize) {
        self.bridge.as_ref().map_or((0, 0), |rt| {
            rt.directory_gaps((self.clock)() as u64, target)
        })
    }

    pub(crate) fn diagnose_target(&mut self, actor: &str, to: &str) -> Result<Value> {
        self.participants(actor)?;
        let delivery = self.recipient_delivery_status(to);
        let state = if delivery != "offline" {
            delivery.as_str()
        } else if let Some((node, agent, id)) = directory::parse_session(to) {
            match self.directory_gaps(Some((node, &format!("~{agent}/{id}")))) {
                (1, 0) => "expired",
                (0, 1) => "certificate_recheck",
                (0, 0) => "not_discovered",
                _ => "unknown",
            }
        } else {
            "not_discovered"
        };
        Ok(json!({"target":to,"state":state,"source":"local_directory"}))
    }

    pub fn diagnose(&mut self, actor: &str, id: Option<&str>) -> Result<Value> {
        self.participants(actor)?;
        let trace = self.attention;
        let v2 = self.uses_v2();
        let (mut info, dest) = self.write(|db, now| {
            let (info, dest) = match id {
                Some(id) => {
                    let (req, dest) = request_status(db, now, actor, id, trace, v2)?;
                    (json!({"request": req}), Some(dest))
                }
                None => (mailbox_status(db, now, actor)?, None),
            };
            Ok((info, dest))
        })?;
        if let Some(dest) = dest {
            let req = &info["request"];
            let reason = if req["cancelled"] == true {
                "cancelled"
            } else if req["answered"] == true {
                "answered"
            } else if req["expired"] == true {
                "expired"
            } else if req["notices"]
                .as_object()
                .is_some_and(|notices| notices.values().any(|v| v == "uncertain"))
                || req["transfers"].as_array().is_some_and(|rows| {
                    rows.iter().any(|t| {
                        t["delivered"] == false && t["attempts"].as_i64().unwrap_or_default() > 0
                    })
                })
            {
                "outcome_unknown"
            } else {
                "pending"
            };
            info["request"]["assessment"] = json!(reason);
            if reason == "cancelled" {
                info["request"]["request_state"] = json!("cancelled");
            } else if let Some(id) = id
                && let Some(state) = self.request_state(actor, id)?
            {
                info["request"]["request_state"] = json!(state);
            }
            info["request"]["recipient_delivery"] = json!(self.recipient_delivery_status(&dest));
        }
        info["version"] = json!(env!("CARGO_PKG_VERSION"));
        info["db_version"] = json!(schema::VERSION);
        info["ipc"] = json!(1);
        info["zenoh_routes"] = if cfg!(feature = "zenoh") {
            json!([1, 2])
        } else {
            json!([])
        };
        Ok(info)
    }
}

fn request_status(
    db: &Connection,
    now: i64,
    actor: &str,
    id: &str,
    trace: bool,
    v2: bool,
) -> Result<(Value, String)> {
    let (expires, answered, sent, dest): (i64, bool, bool, String) = db
        .query_row(
            "SELECT expires,answer IS NOT NULL,sender=?1,dest FROM consultations
         WHERE id=?2 AND (sender=?1 OR dest=?1)",
            params![actor, id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?
        .ok_or(Error::Unavailable)?;
    let notices = db
        .prepare("SELECT kind,state FROM outbox WHERE request_id=?")?
        .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<BTreeMap<String, String>>>()?;
    let transfers = db
        .prepare(
            "SELECT kind,delivered,attempts,last_error,retry_at,fetched
         FROM transfers WHERE request_id=? ORDER BY kind",
        )?
        .query_map([id], |r| {
            let delivered = r.get::<_, bool>(1)?;
            let retry = r.get::<_, i64>(4)?;
            let delay = (!delivered && now < expires).then_some(retry.saturating_sub(now).max(0));
            Ok(json!({
                "kind": r.get::<_,String>(0)?, "delivered": delivered,
                "attempts": r.get::<_,i64>(2)?, "last_error": r.get::<_,Option<String>>(3)?,
                "retry_in_seconds": delay, "receipt": r.get::<_,bool>(5)?
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let (created, queued, listed): (Option<i64>, Option<i64>, Option<i64>) = if trace {
        db.query_row(
            "SELECT created,queued,first_listed FROM attention.ask_timing WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?
        .unwrap_or_default()
    } else {
        Default::default()
    };
    // A v2 lifetime may be custom or extended. Never infer its start from the deadline.
    let created = match created {
        Some(t) => Some(t),
        None if v2 => db
            .query_row(
                "SELECT created FROM projected_times WHERE id=?",
                [id],
                |r| r.get(0),
            )
            .optional()?,
        None => Some(expires.saturating_sub(LIFETIME.as_secs() as i64)),
    };
    let cancelled = expires <= 0;
    let expired = !cancelled && expires <= now;
    let durable = expires == un_agent_link_protocol::UNTIL_CLOSED as i64;
    let queued_without_ack = !answered && notices.get("ask").is_some_and(|s| s == "queued");
    Ok((
        json!({
            "role": if sent {"sender"} else {"recipient"}, "answered": answered,
            "expired": expired, "cancelled":cancelled,"cancelled_at":cancelled.then(||expires.saturating_neg()),"until_closed":durable, "age_seconds": created.map(|t|now.saturating_sub(t).max(0)),
            "created_at":created, "expires_at":(!durable && !cancelled).then_some(expires), "checked_at":now,
            "expired_seconds_ago": expired.then(||now.saturating_sub(expires)),
            "ask_queued_at": queued, "first_listed_at":listed,
            "expired_queued_without_ack": expired && queued_without_ack,
            "notices": notices, "transfers": transfers
        }),
        dest,
    ))
}

fn mailbox_status(db: &Connection, now: i64, actor: &str) -> Result<Value> {
    let (total, inbox): (i64, i64) = db.query_row(
        "SELECT count(*),count(*) FILTER(WHERE dest=?1 AND answer IS NULL)
         FROM consultations WHERE (sender=?1 OR dest=?1) AND expires>?2",
        params![actor, now],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let pending: i64 = db.query_row(
        "SELECT count(*) FROM transfers JOIN consultations ON request_id=id
         WHERE delivered=0 AND expires>? AND CASE kind WHEN 'ask' THEN sender ELSE dest END=?",
        params![now, actor],
        |r| r.get(0),
    )?;
    let uncertain: i64 = db.query_row(
        "SELECT count(*) FROM outbox JOIN consultations ON request_id=id
         WHERE state='uncertain' AND CASE kind WHEN 'ask' THEN dest ELSE sender END=?",
        [actor],
        |r| r.get(0),
    )?;
    let missed: i64 = db.query_row(
        "SELECT count(*) FROM consultations c JOIN outbox o ON o.request_id=c.id
         WHERE c.dest=?1 AND c.expires>0 AND c.expires<=?2 AND c.answer IS NULL AND o.kind='ask' AND o.state='queued'",
        params![actor,now],|r|r.get(0))?;
    Ok(
        json!({"active":{"total":total,"inbox":inbox},"expired_queued_without_ack":missed,
        "pending_transfers":pending,"uncertain_notices":uncertain}),
    )
}
