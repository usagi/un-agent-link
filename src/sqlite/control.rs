//! The intake gate is serialized with local creation and delivery reservations.
use super::{Result, Store, StoreError};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Operator {
    Status {},
    UpdateCheck {},
    ResumeUpdate { checkpoint: String },
    Activity {},
    Unresolved { after: i64 },
    Pause {},
    Freeze {},
    Thaw {},
    Resume {},
}

pub(super) fn mode(db: &Connection) -> Result<String> {
    Ok(db.query_row(
        "SELECT mode FROM operation_mode WHERE singleton=1",
        [],
        |r| r.get(0),
    )?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntakeMode {
    Open,
    Draining,
    Frozen,
    Offline,
}

impl IntakeMode {
    pub fn from_mode_str(mode: Option<&str>) -> Self {
        match mode {
            Some("open") => Self::Open,
            Some("draining") => Self::Draining,
            Some("frozen") => Self::Frozen,
            _ => Self::Offline,
        }
    }

    pub fn can_pause(self) -> bool {
        matches!(self, Self::Open)
    }

    pub fn can_resume(self) -> bool {
        matches!(self, Self::Draining)
    }

    pub fn can_freeze(self) -> bool {
        matches!(self, Self::Open | Self::Draining)
    }

    pub fn can_thaw(self) -> bool {
        matches!(self, Self::Frozen)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverallHealth {
    Ok,
    Warning,
    Error,
    Paused,
    Frozen,
    Offline,
}

impl OverallHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Paused => "paused",
            Self::Frozen => "frozen",
            Self::Offline => "offline",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "ok" => Self::Ok,
            "warning" => Self::Warning,
            "error" => Self::Error,
            "paused" => Self::Paused,
            "frozen" => Self::Frozen,
            _ => Self::Offline,
        }
    }
}

pub fn compute_health(
    mode: &str,
    uncertain: u64,
    expired_unanswered: u64,
    stalled_notices: u64,
    adapter_issues: &[super::directory::AdapterIssue],
) -> OverallHealth {
    if uncertain > 0
        || adapter_issues
            .iter()
            .any(|i| matches!(i.kind.as_str(), "uncertain" | "config_error"))
    {
        return OverallHealth::Error;
    }
    if mode == "frozen" {
        return OverallHealth::Frozen;
    }
    if mode == "draining" {
        return OverallHealth::Paused;
    }
    if !adapter_issues.is_empty() || expired_unanswered > 0 || stalled_notices > 0 {
        return OverallHealth::Warning;
    }
    OverallHealth::Ok
}

impl<F: Fn() -> i64> Store<F> {
    pub fn current_mode(&self) -> Result<String> {
        mode(&self.db)
    }

    pub fn operate(&mut self, op: Operator) -> Result<Value> {
        match &op {
            Operator::UpdateCheck {} => return self.check_update(None),
            Operator::ResumeUpdate { checkpoint } => return self.check_update(Some(checkpoint)),
            _ => {}
        }
        if self.bridge.is_some() && matches!(op, Operator::Freeze {}) {
            return Err(StoreError::FreezeUnsupported);
        }
        if let Operator::Activity {} = op {
            self.expire();
            let self_node = self.node_name().to_owned();
            let nodes = self.cluster_nodes();
            let sessions = self.active_sessions();
            let events = self.recent_activity();
            let notification_adapters = self.enabled_adapters();
            let adapter_issues = self.adapter_issues();
            let recent_log = self.recent_audit_log();
            let status = self.write(|db, now| {
                let current = mode(db)?;
                report(db, now, &current)
            })?;
            let uncertain = status["drain"]["uncertain"].as_u64().unwrap_or(0);
            let expired = status["expired_unanswered"].as_u64().unwrap_or(0);
            let stalled = status["stalled_notices"].as_u64().unwrap_or(0);
            let m = status["mode"].as_str().unwrap_or("open");
            let health = compute_health(m, uncertain, expired, stalled, &adapter_issues);
            return Ok(json!({
                           "self_node": self_node,
                           "mode": status["mode"],
            "attention":self.attention_snapshot()?,
            "mode_scope": if self.bridge.is_some() {"local_ipc"} else {"node"},
                           "as_of": status["as_of"],
                           "health": health.as_str(),
                           "nodes": nodes,
                           "sessions": sessions,
                           "events": events,
                           "notification_adapters": notification_adapters,
                           "adapter_issues": adapter_issues,
                           "recent_log": recent_log,
                           "status": status,
                       }));
        }
        if let Operator::Unresolved { after } = op {
            self.expire();
            let live = self.sessions.clone();
            return self.write(|db, now| unresolved(db, now, after, &live));
        }
        let (transition, value) = self.write(|db, now| {
            let current = mode(db)?;
            let next = match op {
                Operator::Status {} => current.as_str(),
                Operator::Pause {} if current != "frozen" => "draining",
                Operator::Freeze {} => "frozen",
                Operator::Thaw {} if current != "open" => "draining",
                Operator::Resume {} if current != "frozen" => "open",
                _ => return Err(StoreError::Conflict),
            };
            let transition = (current != next).then(|| (current.clone(), next.to_owned()));
            if transition.is_some() {
                db.execute("UPDATE operation_mode SET mode=? WHERE singleton=1", [next])?;
            }
            Ok((transition, report(db, now, next)?))
        })?;
        if let Some((from, to)) = transition {
            self.record_audit(
                "info",
                "intake",
                format!("intake mode changed: {from} -> {to}"),
                None,
                None,
            );
        }
        let mut value = value;
        if self.bridge.is_some() {
            value["protocol"] = json!(2);
            value["update_checkpoint"] = json!(1);
            value["mode_scope"] = json!("local_ipc");
        }
        Ok(value)
    }
}

fn report(db: &Connection, now: i64, mode: &str) -> Result<Value> {
    let count = |sql: &str| -> Result<u64> { Ok(db.query_row(sql, [now], |r| r.get(0))?) };
    let pending = count(
        "SELECT count(*) FROM outbox JOIN consultations ON id=request_id
        WHERE state='pending' AND expires>?",
    )?;
    let stall_cutoff = now.saturating_sub(15);
    let stalled: u64 = db.query_row(
        "SELECT count(*) FROM outbox JOIN consultations ON id=request_id
         WHERE state='pending' AND expires>?1 AND COALESCE((SELECT created FROM projected_times WHERE id=request_id),expires-?3)<=?2",
        rusqlite::params![now,stall_cutoff,crate::LIFETIME.as_secs() as i64],
        |r| r.get(0),
    )?;
    let expired = count(
        "SELECT count(*) FROM consultations WHERE expires>0 AND expires<=? AND answer IS NULL",
    )?;
    let unread = count(
        "SELECT count(*) FROM outbox JOIN consultations ON id=request_id
        WHERE kind='reply' AND state!='fetched' AND expires<=?",
    )?;
    let transfers = count(
        "SELECT count(*) FROM transfers JOIN consultations ON id=request_id
        WHERE delivered=0 AND expires<=?",
    )?;
    Ok(json!({
        "mode":mode, "as_of":now, "drain":super::notification::snapshot(db,now)?,
        "pending_notices":pending, "stalled_notices":stalled, "expired_unanswered":expired,
        "expired_unread":unread, "expired_transfers":transfers
    }))
}

// Stable keyset pagination. Run while frozen for a repeatable reconciliation pass.
// Only IDs, deadlines and state are exposed. Never disclose actors or payloads.
fn unresolved(
    db: &Connection,
    now: i64,
    after: i64,
    live: &std::collections::BTreeSet<String>,
) -> Result<Value> {
    if after < 0 {
        return Err(StoreError::Conflict);
    }
    let mut stmt = db.prepare(
        "SELECT c.rowid,c.id,c.expires,c.expires>0 AND c.answer IS NULL,
           EXISTS(SELECT 1 FROM outbox WHERE request_id=c.id AND kind='reply' AND state!='fetched'),
           EXISTS(SELECT 1 FROM transfers WHERE request_id=c.id AND delivered=0),
           EXISTS(SELECT 1 FROM outbox WHERE request_id=c.id AND state='uncertain'),
           c.sender,c.dest
         FROM consultations c WHERE c.rowid>? AND
           ((c.expires>0 AND c.answer IS NULL) OR EXISTS(SELECT 1 FROM outbox WHERE request_id=c.id
               AND ((kind='reply' AND state!='fetched') OR state='uncertain'))
            OR EXISTS(SELECT 1 FROM transfers WHERE request_id=c.id AND delivered=0))
         ORDER BY c.rowid LIMIT 101",
    )?;
    let mut rows = stmt.query([after])?;
    let mut entries = vec![];
    let mut cursor = after;
    let mut next = None;
    while let Some(row) = rows.next()? {
        if entries.len() == 100 {
            next = Some(cursor);
            break;
        }
        cursor = row.get(0)?;
        let expires: i64 = row.get(2)?;
        let missing = |address: String| address.starts_with('~') && !live.contains(&address);
        entries.push(json!({
            "id":row.get::<_,String>(1)?,"expires":expires,"expired":expires>0 && expires<=now,"cancelled":expires<=0,
            "unanswered":row.get::<_,bool>(3)?,"unread_reply":row.get::<_,bool>(4)?,
            "pending_transfer":row.get::<_,bool>(5)?,"uncertain":row.get::<_,bool>(6)?,
            "sender_not_registered":missing(row.get(7)?),"recipient_not_registered":missing(row.get(8)?)
        }));
    }
    Ok(json!({"as_of":now,"entries":entries,"next":next}))
}
