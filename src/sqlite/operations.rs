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
        self.write(|db, _| {
            Ok(db.execute(
                "DELETE FROM consultations WHERE expires < ? AND NOT EXISTS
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
        let (mut info, dest) = self.write(|db, now| {
            let (info, dest) = match id {
                Some(id) => {
                    let (req, dest) = request_status(db, now, actor, id)?;
                    (json!({"request": req}), Some(dest))
                }
                None => (mailbox_status(db, now, actor)?, None),
            };
            Ok((info, dest))
        })?;
        if let Some(dest) = dest {
            let req = &info["request"];
            let reason = if req["answered"] == true {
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
            if let Some(id) = id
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

fn request_status(db: &Connection, now: i64, actor: &str, id: &str) -> Result<(Value, String)> {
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
    let created: i64 = db
        .query_row(
            "SELECT created FROM projected_times WHERE id=?",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| expires.saturating_sub(LIFETIME.as_secs() as i64));
    Ok((
        json!({
            "role": if sent {"sender"} else {"recipient"}, "answered": answered,
            "expired": expires <= now, "age_seconds": now.saturating_sub(created).max(0),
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
    Ok(json!({"active":{"total":total,"inbox":inbox},
        "pending_transfers":pending,"uncertain_notices":uncertain}))
}
