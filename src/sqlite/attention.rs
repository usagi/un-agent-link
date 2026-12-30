//! Local, signed IPC preferences. The v3 notification journal retains its
//! schema and its durable muted state even when opened by a previous version.
use super::{Result, Store, StoreError, control};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Intent {
    Share,
    Question,
    Task,
    Decision,
}
impl Intent {
    pub fn label(self) -> &'static str {
        match self {
            Self::Share => "share",
            Self::Task => "task",
            Self::Decision => "decision",
            Self::Question => "question",
        }
    }
    pub fn classify(body: &str) -> Self {
        match body.split_once('\n').map(|(head, _)| head) {
            Some("[UAL:share]") => Self::Share,
            Some("[UAL:task]") => Self::Task,
            Some("[UAL:decision]") => Self::Decision,
            _ => Self::Question,
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    Record,
    Display,
    Digest,
    Wake,
}
impl Mode {
    fn label(&self) -> &'static str {
        match self {
            Self::Record => "record",
            Self::Display => "display",
            Self::Digest => "digest",
            Self::Wake => "wake",
        }
    }
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Accepted,
    WaitingExternal,
    WaitingDecision,
    Completed,
}
#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Set {
        intent: Intent,
        mode: Mode,
    },
    Summary,
    Update {
        request_id: String,
        phase: Phase,
        #[serde(default)]
        next: Option<String>,
    },
    Watch {
        source: String,
        run: String,
        wake_on_failure: bool,
    },
    Unwatch {
        source: String,
        run: String,
    },
}

fn check_key(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 80
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_./".contains(&c))
}
fn require_open(db: &Connection) -> Result<()> {
    if control::mode(db)? != "open" {
        return Err(StoreError::IntakePaused);
    }
    Ok(())
}

impl<F: Fn() -> i64> Store<F> {
    pub fn enable_attention(&mut self, dir: &Path) -> Result<()> {
        let path = dir.join("attention.sqlite3");
        match std::fs::symlink_metadata(&path) {
            Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
                return Err(StoreError::Conflict);
            }
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(StoreError::Conflict),
            Err(_) => {
                // open_journal deliberately lacks SQLITE_OPEN_CREATE. ATTACH inherits it.
                let mut file = std::fs::OpenOptions::new();
                file.write(true).create_new(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut file, 0o600);
                file.open(&path).map_err(|_| StoreError::Conflict)?;
            }
            Ok(_) => {}
        }
        self.db.execute(
            "ATTACH DATABASE ? AS attention",
            [path.to_str().ok_or(StoreError::Conflict)?],
        )?;
        let tx = self.db.transaction()?;
        tx.execute_batch("
          CREATE TABLE IF NOT EXISTS attention.ask_timing(
            id TEXT PRIMARY KEY, created INTEGER, queued INTEGER, first_listed INTEGER, answered INTEGER
          ) STRICT;
          CREATE TEMP TRIGGER forget_ask_time AFTER DELETE ON main.consultations
            BEGIN DELETE FROM ask_timing WHERE id=OLD.id; END;
          CREATE TABLE IF NOT EXISTS attention.standby_native(address TEXT PRIMARY KEY,target TEXT NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS attention.standby_source(address TEXT PRIMARY KEY,revision TEXT NOT NULL,batch TEXT NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS attention.standby(address TEXT PRIMARY KEY,banner TEXT NOT NULL,last_seen INTEGER NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS attention.deferred(id TEXT PRIMARY KEY,actor TEXT NOT NULL,intent TEXT NOT NULL) STRICT;
          CREATE INDEX IF NOT EXISTS attention.by_recipient ON deferred(actor);
          CREATE TABLE IF NOT EXISTS attention.preferences(actor TEXT, intent TEXT, mode TEXT NOT NULL,PRIMARY KEY(actor,intent)) STRICT;
          CREATE TABLE IF NOT EXISTS attention.tracking(id TEXT PRIMARY KEY,owner TEXT NOT NULL,phase TEXT NOT NULL,next TEXT,changed INTEGER NOT NULL) STRICT;
          CREATE TABLE IF NOT EXISTS attention.jobs(source TEXT,run TEXT,attempt INTEGER NOT NULL,state TEXT NOT NULL,owner TEXT NOT NULL,changed INTEGER NOT NULL,alert TEXT,PRIMARY KEY(source,run)) STRICT;
          CREATE TABLE IF NOT EXISTS attention.retired(source TEXT PRIMARY KEY) STRICT;
          CREATE INDEX IF NOT EXISTS attention.recent_jobs ON jobs(changed DESC);
          CREATE INDEX IF NOT EXISTS attention.recent_tasks ON tracking(changed DESC);
          CREATE TABLE IF NOT EXISTS attention.notices(id TEXT PRIMARY KEY,intent TEXT NOT NULL,mode TEXT NOT NULL,expires INTEGER NOT NULL) STRICT;
          CREATE INDEX IF NOT EXISTS attention.notice_expiry ON notices(expires);
          CREATE TEMP TABLE subscriptions(source TEXT,run TEXT,owner TEXT NOT NULL,token TEXT UNIQUE NOT NULL,enabled INTEGER NOT NULL,PRIMARY KEY(source,run,owner)) STRICT;
          CREATE INDEX temp.watch_owner ON subscriptions(owner);
          CREATE TEMP TABLE routing(source TEXT,run TEXT,token TEXT NOT NULL,PRIMARY KEY(source,run)) STRICT;
          CREATE TEMP TRIGGER prevent_retired_retry AFTER UPDATE OF state ON main.outbox
            WHEN NEW.state='pending' AND NEW.kind='ask' AND EXISTS
            (SELECT 1 FROM consultations WHERE sender='@job' AND id=NEW.request_id AND answer IS NOT NULL)
            BEGIN UPDATE outbox SET state='muted' WHERE request_id=NEW.request_id AND kind='ask'; END;
          CREATE TEMP TRIGGER retire_route AFTER DELETE ON subscriptions BEGIN DELETE FROM routing WHERE token=OLD.token; END;
          UPDATE outbox SET state='muted' WHERE state='pending' AND request_id IN (SELECT alert FROM attention.jobs WHERE alert IS NOT NULL);
          UPDATE consultations SET answer='retired' WHERE sender='@job' AND answer IS NULL;
        ")?;
        tx.commit()?;
        self.attention = true;
        Ok(())
    }

    pub(super) fn clear_watches(&mut self, actor: &str) -> Result<()> {
        if !self.attention {
            return Ok(());
        }
        self.write(|db,_|{
            db.execute("UPDATE consultations SET answer='retired' WHERE sender='@job' AND dest=? AND answer IS NULL",[actor])?;
            db.execute("DELETE FROM temp.subscriptions WHERE owner=?",[actor])?;
            db.execute("UPDATE outbox SET state='muted' WHERE state='pending' AND request_id IN (SELECT alert FROM attention.jobs WHERE owner=?)",[actor])?;
            Ok(())
        })
    }
    pub(crate) fn attention(&mut self, actor: &str, input: Value) -> Result<Value> {
        self.participants(actor)?;
        if !self.attention {
            return Err(StoreError::Incompatible);
        }
        let action: Action = serde_json::from_value(input).map_err(|_| StoreError::Conflict)?;
        if matches!(action, Action::Watch { .. }) {
            // Leave and lease expiry are infallible. Sweep old routes before admitting new ones.
            let stale = self
                .db
                .prepare("SELECT DISTINCT owner FROM temp.subscriptions")?
                .query_map([], |r| r.get::<_, String>(0))?
                .filter_map(|v| match v {
                    Ok(w) if self.local.contains(&w) => None,
                    other => Some(other),
                })
                .collect::<rusqlite::Result<Vec<_>>>()?;
            for w in stale {
                self.clear_watches(&w)?;
            }
        }
        self.write(|db, now| process_action(db, now, actor, action))
    }
    pub fn attention_snapshot(&self) -> Result<Value> {
        if !self.attention {
            return Ok(Value::Null);
        }
        summary(&self.db, None, (self.clock)())
    }
}

// A sleeping mailbox is readable without a pending external wake. Only a
// live adapter can promote one unread notice from a batch. Never re-arm a
// queued, uncertain, fetched, expired or disabled notice.
pub(super) fn promote(db: &Connection, actor: &str, now: i64) -> Result<()> {
    if !db
        .prepare("SELECT 1 FROM attention.deferred WHERE actor=?")?
        .exists([actor])?
    {
        return Ok(());
    }
    db.execute(
        "UPDATE outbox SET state='pending' WHERE kind='ask' AND state='muted'
      AND request_id=(SELECT c.id FROM attention.deferred d JOIN consultations c ON c.id=d.id
        JOIN outbox o ON o.request_id=c.id AND o.kind='ask' AND o.state='muted'
        LEFT JOIN attention.preferences p ON p.actor=d.actor AND p.intent=d.intent
        WHERE d.actor=?1 AND c.dest=?1 AND c.answer IS NULL AND c.expires>?2
          AND COALESCE(p.mode,'wake')='wake'
          AND NOT EXISTS(SELECT 1 FROM muted WHERE recipient=?1)
        ORDER BY c.expires DESC,c.id LIMIT 1)",
        params![actor, now],
    )?;
    db.execute("DELETE FROM attention.deferred WHERE actor=?", [actor])?;
    Ok(())
}

pub(super) fn route(
    db: &Connection,
    who: &str,
    body: &str,
    id: &str,
    expires: i64,
    now: i64,
) -> Result<bool> {
    let intent = Intent::classify(body).label();
    let mode: String = db
        .query_row(
            "SELECT mode FROM attention.preferences WHERE actor=? AND intent=?",
            params![who, intent],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| "wake".into());
    db.execute("DELETE FROM attention.notices WHERE expires<=?", [now])?;
    if mode == "display" || mode == "digest" {
        db.execute(
            "INSERT INTO attention.notices VALUES(?,?,?,?)",
            params![id, intent, mode, expires],
        )?;
    }
    Ok(mode == "wake")
}

fn suppress(db: &Connection, source: &str, run: &str, actor: Option<&str>) -> Result<()> {
    db.execute("UPDATE consultations SET answer='retired' WHERE sender='@job' AND answer IS NULL AND id IN (SELECT alert FROM attention.jobs WHERE source=?1 AND run=?2 AND (?3 IS NULL OR owner=?3))",params![source,run,actor])?;
    db.execute("UPDATE outbox SET state='muted' WHERE state='pending' AND request_id IN (SELECT alert FROM attention.jobs WHERE source=?1 AND run=?2 AND (?3 IS NULL OR owner=?3))",params![source,run,actor])?;
    Ok(())
}
fn summary(db: &Connection, who: Option<&str>, now: i64) -> Result<Value> {
    let mut preferences = serde_json::Map::new();
    let mut digest = serde_json::Map::new();
    let mut display = Vec::new();
    if let Some(actor) = who {
        for intent in [
            Intent::Share,
            Intent::Question,
            Intent::Task,
            Intent::Decision,
        ] {
            let mode: String = db
                .query_row(
                    "SELECT mode FROM attention.preferences WHERE actor=? AND intent=?",
                    params![actor, intent.label()],
                    |r| r.get(0),
                )
                .optional()?
                .unwrap_or_else(|| "wake".into());
            preferences.insert(intent.label().into(), json!(mode));
        }
    }
    // Classify once, at receipt. Count all digest items and limit only the display list.
    let join=" FROM attention.notices n JOIN consultations c ON c.id=n.id JOIN outbox o ON o.request_id=c.id AND o.kind='ask'
               WHERE (?1 IS NULL OR c.dest=?1) AND n.expires>?2 AND c.answer IS NULL AND o.state!='fetched' ";
    let mut q = db.prepare(&format!(
        "SELECT n.intent,count(*) {join} AND n.mode='digest' GROUP BY n.intent"
    ))?;
    for row in q.query_map(params![who, now], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
    })? {
        let (k, v) = row?;
        digest.insert(k, json!(v));
    }
    let mut q = db.prepare(&format!(
        "SELECT c.id,n.intent,c.dest {join} AND n.mode='display' ORDER BY n.rowid DESC LIMIT 101"
    ))?;
    for row in q.query_map(params![who,now],|r|Ok(json!({"id":r.get::<_,String>(0)?,"intent":r.get::<_,String>(1)?,"owner":r.get::<_,String>(2)?})))?{display.push(row?);}
    let more = display.len() > 100;
    display.truncate(100);
    let mut q=db.prepare("SELECT id,owner,phase,next,changed FROM attention.tracking WHERE (?1 IS NULL OR owner=?1) ORDER BY changed DESC,rowid DESC LIMIT 32")?;
    let tracking=q.query_map([who],|r|Ok(json!({"id":r.get::<_,String>(0)?,"owner":r.get::<_,String>(1)?,"phase":r.get::<_,String>(2)?,"next":r.get::<_,Option<String>>(3)?,"at":r.get::<_,i64>(4)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let mut q=db.prepare("SELECT source,run,attempt,j.state,owner,changed,alert,o.state FROM attention.jobs j LEFT JOIN outbox o ON o.request_id=j.alert AND o.kind='ask' WHERE (?1 IS NULL OR owner=?1) ORDER BY changed DESC,j.rowid DESC LIMIT 32")?;
    let jobs=q.query_map([who],|r|Ok(json!({"source":r.get::<_,String>(0)?,"run":r.get::<_,String>(1)?,"attempt":r.get::<_,i64>(2)?,"state":r.get::<_,String>(3)?,"owner":r.get::<_,String>(4)?,"at":r.get::<_,i64>(5)?,"alert":r.get::<_,Option<String>>(6)?,"notification":r.get::<_,Option<String>>(7)?})))?.collect::<rusqlite::Result<Vec<_>>>()?;
    let capacity = if who.is_none() {
        let used: i64 = db.query_row("SELECT count(*) FROM attention.jobs", [], |r| r.get(0))?;
        json!({"used":used,"remaining":65536-used})
    } else {
        Value::Null
    };
    Ok(
        json!({"job_capacity":capacity,"preferences":preferences,"digest":digest,"display":display,"display_has_more":more,"tracking":tracking,"jobs":jobs}),
    )
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Job {
    Retire {
        source: String,
        confirm: String,
    },
    Bind {
        source: String,
        run: String,
        owner: String,
        watch: String,
    },
    Event {
        source: String,
        run: String,
        attempt: u32,
        state: Status,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Running,
    Success,
    Failure,
    Cancelled,
}
impl<F: Fn() -> i64> Store<F> {
    /// Only the signed operator path can ingest a normalized job event.
    pub fn job(&mut self, input: Value) -> Result<Value> {
        if !self.attention {
            return Err(StoreError::Incompatible);
        }
        let job: Job = serde_json::from_value(input).map_err(|_| StoreError::Conflict)?;
        self.expire();
        let live = self.local.clone();
        self.write(|db, now| process_job(db, now, &live, job))
    }
}

fn process_action(db: &Connection, now: i64, actor: &str, action: Action) -> Result<Value> {
    if !matches!(action, Action::Summary) {
        require_open(db)?;
    }
    match action {
        Action::Set { intent, mode } => {
            db.execute("INSERT INTO attention.preferences VALUES(?,?,?) ON CONFLICT(actor,intent) DO UPDATE SET mode=excluded.mode",params![actor,intent.label(),mode.label()])?;
            Ok(json!({"intent":intent,"mode":mode.label(),"effective":"future_requests"}))
        }
        Action::Summary => summary(db, Some(actor), now),
        Action::Update {
            request_id,
            phase,
            next,
        } => {
            if !db.prepare("SELECT 1 FROM consultations WHERE id=? AND dest=? AND expires>? AND answer IS NULL AND sender!='@job'")?.exists(params![request_id,actor,now])? || next.as_ref().is_some_and(|s|s.len()>128||!s.starts_with('~')||!s.bytes().all(|c|c.is_ascii_alphanumeric()||b"~/.-_".contains(&c))){return Err(StoreError::Conflict)}
            db.execute("DELETE FROM attention.tracking WHERE changed<? AND NOT EXISTS(SELECT 1 FROM consultations c WHERE c.id=tracking.id AND c.expires>?)",params![now-604800,now])?;
            if db.prepare("SELECT 1 WHERE (SELECT count(*) FROM attention.tracking)>=16384 AND NOT EXISTS(SELECT 1 FROM attention.tracking WHERE id=?)")?.exists([&request_id])?{return Err(StoreError::Conflict)}
            let phase = match phase {
                Phase::Accepted => "accepted",
                Phase::WaitingExternal => "waiting_external",
                Phase::WaitingDecision => "waiting_decision",
                Phase::Completed => "completed",
            };
            let changed=db.execute("INSERT INTO attention.tracking VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET phase=excluded.phase,next=excluded.next,changed=excluded.changed WHERE owner=excluded.owner AND phase!='completed'",params![request_id,actor,phase,next,now])?;
            if changed != 1 {
                return Err(StoreError::Conflict);
            }
            Ok(json!({"request_id":request_id,"phase":phase,"next":next,"reply_sent":false}))
        }
        Action::Watch {
            source,
            run,
            wake_on_failure,
        } => {
            if !check_key(&source)
                || !check_key(&run)
                || db
                    .prepare("SELECT 1 FROM attention.retired WHERE source=?")?
                    .exists([&source])?
            {
                return Err(StoreError::Conflict);
            }
            let count: i64 = db.query_row(
                "SELECT count(*) FROM temp.subscriptions WHERE owner=?",
                [actor],
                |r| r.get(0),
            )?;
            if count >= 64
                && !db
                    .prepare(
                        "SELECT 1 FROM temp.subscriptions WHERE source=? AND run=? AND owner=?",
                    )?
                    .exists(params![source, run, actor])?
            {
                return Err(StoreError::Conflict);
            }
            db.execute(
                "DELETE FROM temp.subscriptions WHERE source=? AND run=? AND owner=?",
                params![source, run, actor],
            )?;
            suppress(db, &source, &run, Some(actor))?;
            let token:String=db.query_row("INSERT INTO temp.subscriptions VALUES(?,?,?,lower(hex(randomblob(16))),?) RETURNING token",params![source,run,actor,wake_on_failure],|r|r.get(0))?;
            Ok(json!({"watch":token,"operator_binding_required":true}))
        }
        Action::Unwatch { source, run } => {
            db.execute(
                "DELETE FROM temp.subscriptions WHERE source=? AND run=? AND owner=?",
                params![source, run, actor],
            )?;
            suppress(db, &source, &run, Some(actor))?;
            Ok(json!({"watch":false}))
        }
    }
}

fn process_job(
    db: &Connection,
    now: i64,
    live: &std::collections::BTreeSet<String>,
    job: Job,
) -> Result<Value> {
    require_open(db)?;
    match job {
        Job::Retire { source, confirm } => {
            if source!=confirm || !check_key(&source) || db.prepare("SELECT 1 FROM temp.subscriptions WHERE source=?")?.exists([&source])?
              || db.prepare("SELECT 1 FROM attention.jobs j LEFT JOIN outbox o ON o.request_id=j.alert WHERE j.source=? AND (j.state='running' OR o.state IN ('pending','uncertain','queued'))")?.exists([&source])?{return Err(StoreError::Conflict)}
            let count = db.execute("DELETE FROM attention.jobs WHERE source=?", [&source])?;
            if count == 0 {
                return Err(StoreError::Conflict);
            }
            db.execute("INSERT INTO attention.retired VALUES(?)", [source])?;
            Ok(json!({"retired":count}))
        }
        Job::Bind {
            source,
            run,
            owner,
            watch,
        } => {
            if !live.contains(&owner)||!db.prepare("SELECT 1 FROM temp.subscriptions WHERE source=? AND run=? AND owner=? AND token=?")?.exists(params![source,run,owner,watch])?{return Err(StoreError::Conflict)}
            let old: Option<String> = db
                .query_row(
                    "SELECT token FROM temp.routing WHERE source=? AND run=?",
                    params![source, run],
                    |r| r.get(0),
                )
                .optional()?;
            if old.as_ref() != Some(&watch) {
                suppress(db, &source, &run, None)?;
                db.execute(
                    "DELETE FROM temp.subscriptions WHERE source=? AND run=? AND token!=?",
                    params![source, run, watch],
                )?;
                db.execute(
                    "INSERT OR REPLACE INTO temp.routing VALUES(?,?,?)",
                    params![source, run, watch],
                )?;
            }
            Ok(json!({"bound":owner}))
        }
        Job::Event {
            source,
            run,
            attempt,
            state,
        } => {
            if !check_key(&source) || !check_key(&run) || attempt == 0 {
                return Err(StoreError::Conflict);
            }
            let state = match state {
                Status::Running => "running",
                Status::Failure => "failure",
                Status::Success => "success",
                Status::Cancelled => "cancelled",
            };
            let prior: Option<(u32, String)> = db
                .query_row(
                    "SELECT attempt,state FROM attention.jobs WHERE source=? AND run=?",
                    params![source, run],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            // Keep the high-water mark even when the watch ends. Never evict
            // deduplication records to make room for a new job.
            if prior.is_none()
                && db.query_row("SELECT count(*)>=65536 FROM attention.jobs", [], |r| {
                    r.get::<_, bool>(0)
                })?
            {
                return Err(StoreError::JobsFull);
            }
            if let Some((last, prev)) = prior {
                if last == attempt && prev != state && prev != "running" && state != "running" {
                    return Err(StoreError::Conflict);
                }
                if attempt < last || (attempt == last && (state == prev || prev != "running")) {
                    return Ok(json!({"ignored":true,"attempt":last,"state":prev}));
                }
            }
            let (owner,enabled):(String,bool)=db.query_row("SELECT owner,enabled FROM temp.subscriptions JOIN temp.routing USING(source,run,token) WHERE source=? AND run=?",params![source,run],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(StoreError::Conflict)?;
            if !live.contains(&owner) {
                return Err(StoreError::Conflict);
            }
            suppress(db, &source, &run, None)?;
            let mut alert = None::<String>;
            if enabled && state == "failure" {
                let body = format!(
                    "CI failure {source} / {run} #{attempt}. Receipt only. Do not reply or retry automatically."
                );
                let id:String=db.query_row("INSERT INTO consultations(sender,dest,body,expires) VALUES('@job',?,?,?) RETURNING id",params![owner,body,now+900],|r|r.get(0))?;
                db.execute("INSERT INTO outbox(request_id,kind) VALUES(?,'ask')", [&id])?;
                alert = Some(id);
            }
            db.execute(
                "INSERT OR REPLACE INTO attention.jobs VALUES(?,?,?,?,?,?,?)",
                params![source, run, attempt, state, owner, now, alert],
            )?;
            Ok(json!({"ignored":false,"attempt":attempt,"state":state,"alert":alert}))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::notification::{Dispatch, Submission};
    fn open(dir: &Path) -> Store<impl Fn() -> i64> {
        let mut s = Store::open(dir.join("journal"), ["a", "b"], || 100).unwrap();
        s.enable_attention(dir).unwrap();
        s
    }
    fn watch(s: &mut Store<impl Fn() -> i64>, owner: &str, enabled: bool) {
        let token = s
            .attention(
                owner,
                json!({"action":"watch","source":"ci","run":"42","wake_on_failure":enabled}),
            )
            .unwrap();
        let bind =
            json!({"action":"bind","owner":owner,"watch":token["watch"],"source":"ci","run":"42"});
        s.job(bind).unwrap();
    }
    fn event(attempt: u32, state: &str) -> Value {
        json!({"action":"event","source":"ci","run":"42","attempt":attempt,"state":state})
    }
    #[test]
    fn queued_sleeping_target_retains_only_its_bound_desktop_ticket() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        let actor = "~oak/codex/12345678";
        let target = "10000000-0000-4000-8000-000000000001";
        s.directory
            .standby
            .insert(actor.into(), ("review".into(), 100));
        s.directory
            .standby_native
            .insert(actor.into(), target.into());
        s.db.execute("INSERT INTO consultations(id,sender,dest,expires,body) VALUES('q','a',?,1000,'review')",[actor]).unwrap();
        s.db.execute("INSERT INTO outbox(request_id,kind) VALUES('q','ask')", [])
            .unwrap();
        assert_eq!(s.native_targets().unwrap().len(), 1);
        let (n, _) = s.claim_native(actor, None).unwrap();
        let (n, reserved) = s.claim_native(actor, n.as_ref()).unwrap();
        assert!(reserved);
        let ticket = n.unwrap();
        assert!(s.mark_queued(&ticket).unwrap());
        assert!(s.native_targets().unwrap().is_empty());
        assert!(s.native_wake_allowed(&ticket, target).unwrap());
        assert!(!s.native_wake_allowed(&ticket, "other").unwrap());
        assert!(s.claim_native(actor, None).unwrap().0.is_none());
        s.directory.standby_native.remove(actor);
        assert!(!s.native_wake_allowed(&ticket, target).unwrap());
    }

    #[test]
    fn deferred_batch_promotes_once_and_never_replays_a_claim() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        let ids: Vec<_> = (0..3)
            .map(|_| s.ask("a", "b", "question", None).unwrap())
            .collect();
        s.db.execute("UPDATE outbox SET state='muted'", []).unwrap();
        for id in &ids {
            s.db.execute(
                "INSERT INTO attention.deferred VALUES(?,'b','question')",
                [id],
            )
            .unwrap();
        }
        s.ack("b", &ids[0]).unwrap();
        promote(&s.db, "a", 100).unwrap();
        assert!(s.claim().unwrap().is_none());
        promote(&s.db, "b", 100).unwrap();
        let notice = s.claim().unwrap().unwrap();
        assert_ne!(notice.request_id, ids[0]);
        drop(s);
        let mut reopened = open(dir.path());
        promote(&reopened.db, "b", 100).unwrap();
        assert!(reopened.claim().unwrap().is_none());
        assert_eq!(reopened.inbox("b").unwrap().len(), 3);
    }

    #[test]
    fn mode_is_pinned_at_receipt_and_unrelated_traffic_does_not_hide_it() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        for (mode, count) in [("display", 1), ("digest", 110), ("record", 120)] {
            s.attention("b", json!({"action":"set","intent":"share","mode":mode}))
                .unwrap();
            s.write(|db,now|{
                for _ in 0..count{
                    let body="[UAL:share]\nnews";
                    let id:String=db.query_row("INSERT INTO consultations(sender,dest,body,expires) VALUES('a','b',?,200) RETURNING id",[body],|r|r.get(0))?;
                    assert!(!route(db,"b",body,&id,200,now)?);
                    db.execute("INSERT INTO outbox VALUES(?,'ask','muted')",[id])?;
                }
                Ok(())
            }).unwrap();
        }
        drop(s);
        let mut s = open(dir.path());
        let v = s.attention("b", json!({"action":"summary"})).unwrap();
        assert_eq!(v["display"].as_array().unwrap().len(), 1);
        assert_eq!(v["digest"]["share"], 110);
        assert_eq!(v["preferences"]["share"], "record");
        assert_eq!(
            s.attention("a", json!({"action":"summary"})).unwrap()["digest"],
            json!({})
        );
    }
    #[test]
    fn replacing_a_watch_at_capacity_invalidates_prior_route_and_pending_notice() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        watch(&mut s, "a", true);
        s.job(event(1, "failure")).unwrap();
        let subscribe =
            |run: String| json!({"action":"watch","source":"ci","run":run,"wake_on_failure":false});
        for i in 0..63 {
            s.attention("a", subscribe(format!("extra{i}"))).unwrap();
        }
        assert!(s.attention("a", subscribe("extra63".into())).is_err());
        s.attention("a", subscribe("42".into())).unwrap();
        assert!(s.claim().unwrap().is_none());
        assert!(s.job(event(2, "failure")).is_err());
        assert_eq!(
            s.db.query_row("SELECT count(*) FROM temp.routing", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn previous_binding_cannot_reclaim_and_retired_sources_cannot_be_replayed() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        watch(&mut s, "a", true);
        let old: String =
            s.db.query_row("SELECT token FROM temp.routing", [], |r| r.get(0))
                .unwrap();
        s.job(event(1, "failure")).unwrap();
        watch(&mut s, "b", true);
        assert!(s.inbox("a").unwrap().is_empty());
        assert!(
            s.job(json!({"action":"bind","owner":"a","watch":old,"source":"ci","run":"42"}))
                .is_err()
        );
        let retire = json!({"action":"retire","source":"ci","confirm":"ci"});
        assert!(s.job(retire.clone()).is_err());
        s.attention("b", json!({"action":"unwatch","source":"ci","run":"42"}))
            .unwrap();
        assert_eq!(s.job(retire).unwrap()["retired"], 1);
        assert_eq!(s.attention_snapshot().unwrap()["job_capacity"]["used"], 0);
        drop(s);
        let mut s = open(dir.path());
        assert!(
            s.attention(
                "b",
                json!({"action":"watch","source":"ci","run":"42","wake_on_failure":true})
            )
            .is_err()
        );
        assert!(s.job(event(1, "failure")).is_err());
    }
    #[test]
    fn a_late_deferral_cannot_reschedule_a_retired_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        watch(&mut s, "a", true);
        s.job(event(1, "failure")).unwrap();
        let n = s.claim_for("a").unwrap().unwrap();
        s.job(event(2, "success")).unwrap();
        s.complete_notice(&n, Submission::NotSubmitted).unwrap();
        assert!(s.claim().unwrap().is_none());
        assert!(s.inbox("a").unwrap().is_empty());
    }
    #[test]
    fn jobs_cannot_choose_a_recipient_or_replay_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        let fail = event(1, "failure");
        assert!(s.job(fail.clone()).is_err());
        watch(&mut s, "a", true);
        let mut forged = fail.clone();
        forged["owner"] = json!("b");
        assert!(s.job(forged).is_err());
        s.job(event(1, "running")).unwrap();
        let alert = s.job(fail.clone()).unwrap();
        assert_eq!(s.job(fail.clone()).unwrap()["ignored"], true);
        assert_eq!(s.job(event(1, "running")).unwrap()["ignored"], true);
        assert!(s.job(event(1, "success")).is_err());
        assert!(s.claim_for("b").unwrap().is_none());
        let notice = s.claim_for("a").unwrap().unwrap();
        assert_eq!(notice.request_id, alert["alert"]);
        assert_eq!(
            s.complete_notice(&notice, Submission::Unknown).unwrap(),
            Dispatch::Uncertain
        );
        drop(s);
        let mut s = open(dir.path());
        assert_eq!(s.job(fail.clone()).unwrap()["ignored"], true);
        assert!(s.job(event(2, "failure")).is_err());
        watch(&mut s, "b", true);
        assert_eq!(s.job(fail).unwrap()["ignored"], true);
        s.job(event(2, "success")).unwrap();
        assert!(s.claim().unwrap().is_none());
        assert_eq!(
            s.attention_snapshot().unwrap()["jobs"][0]["state"],
            "success"
        );
        s.job(event(3, "failure")).unwrap();
        let n = s.claim_for("b").unwrap().unwrap();

        s.ack("b", &n.request_id).unwrap();
        assert!(s.confirm_monitor(&n).unwrap());
        assert!(!s.mark_queued(&n).unwrap());
        assert!(s.inbox("b").unwrap().is_empty());
        watch(&mut s, "a", false);
        assert!(s.job(event(4, "failure")).unwrap()["alert"].is_null());
        assert!(s.claim().unwrap().is_none());
    }
    #[test]
    fn changing_owner_suppresses_pending_notifications_and_requires_new_consent() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = open(dir.path());
        watch(&mut s, "a", true);
        s.job(event(1, "failure")).unwrap();
        watch(&mut s, "b", true);
        assert!(s.claim().unwrap().is_none());
        s.job(event(2, "failure")).unwrap();
        s.clear_watches("b").unwrap();
        assert!(s.claim().unwrap().is_none());
        assert!(s.job(event(3, "failure")).is_err());
        watch(&mut s, "a", true);
        s.job(event(3, "failure")).unwrap();
        drop(s);
        let mut s = open(dir.path());
        assert!(s.claim().unwrap().is_none());
    }
}
