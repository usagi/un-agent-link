//! Local work assignments. A handoff never grants mailbox or filesystem access.
pub(super) mod role;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, path::Path};
use un_agent_link_protocol::{
    crypto::{random_bytes, sha256},
    identity::to_lower_hex,
};

type Result<T> = std::result::Result<T, String>;
pub(super) type Live = BTreeMap<String, String>;
const HOLD: &str = "handoff ledger inconsistent; keep work on hold and restore a verified copy";
const DENIED: &str = "not authorized for this handoff";
const STALE: &str = "work changed; refresh the task before deciding";
const STORAGE: &str = "private handoff storage unavailable";
fn id() -> Result<String> {
    random_bytes::<16>()
        .map(|b| to_lower_hex(&b))
        .map_err(|_| "random source unavailable".into())
}
fn token(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
fn text(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && !s.chars().any(char::is_control)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    goal: String,
    repository: String,
    branch: String,
    baseline: String,
    dirty: bool,
    completed: String,
    unverified: String,
    protected: String,
    outstanding: String,
    evidence: String,
    next: String,
}
impl Checkpoint {
    fn validate(&self) -> Result<()> {
        if ![
            &self.goal,
            &self.repository,
            &self.branch,
            &self.completed,
            &self.unverified,
            &self.protected,
            &self.outstanding,
            &self.evidence,
            &self.next,
        ]
        .into_iter()
        .all(|s| text(s))
            || !matches!(self.baseline.len(), 40 | 64)
            || !self.baseline.bytes().all(|x| x.is_ascii_hexdigit())
        {
            return Err("expected a complete checkpoint with a full baseline commit".into());
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    RoleCreate {
        title: String,
    },
    RoleChange {
        update: Box<role::Change>,
        reason: String,
    },
    RoleHistory {
        work: String,
        after: i64,
    },
    List {
        after: Option<String>,
    },
    Init,
    Audit {
        work: String,
    },
    Reconstruct {
        note: Box<Checkpoint>,
        reason: String,
    },
    Preview {
        work: String,
        to: String,
    },
    Show {
        work: String,
    },
    Create {
        project: String,
        title: String,
        owner: String,
    },
    Checkpoint {
        note: Box<Checkpoint>,
    },
    Propose {
        to: String,
    },
    Accept {
        checkpoint: String,
    },
    Cancel {
        reason: String,
    },
    Replace {
        to: String,
        reason: String,
    },
    Conflict {
        other_head: String,
        reason: String,
    },
    Resolve {
        other_head: String,
        to: String,
        reason: String,
    },
    Confirm {
        checkpoint: String,
        baseline: String,
        verified: bool,
        reason: String,
    },
    Finish,
}
impl Action {
    fn admin(&self) -> bool {
        matches!(
            self,
            Self::RoleCreate { .. }
                | Self::RoleChange { .. }
                | Self::RoleHistory { .. }
                | Self::Init
                | Self::Audit { .. }
                | Self::Reconstruct { .. }
                | Self::Create { .. }
                | Self::Cancel { .. }
                | Self::Replace { .. }
                | Self::Conflict { .. }
                | Self::Resolve { .. }
                | Self::Confirm { .. }
        )
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Binding {
    address: String,
    incarnation: String,
}
impl Binding {
    fn new(live: &Live, address: String) -> Result<Self> {
        let incarnation = live
            .get(&address)
            .ok_or("choose a connected local MCP session")?
            .clone();
        Ok(Self {
            address,
            incarnation,
        })
    }
    fn active(&self, live: &Live) -> bool {
        live.get(&self.address) == Some(&self.incarnation)
    }
}
#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Assigned,
    Pending,
    Review,
    Hold,
    Conflict,
    Finished,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Task {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    role: Option<role::Role>,
    work: String,
    project: String,
    title: String,
    generation: i64,
    head: String,
    parent: Option<String>,
    phase: Phase,
    owner: Binding,
    successor: Option<Binding>,
    other_head: Option<String>,
    checkpoint: Option<String>,
    note: Option<Checkpoint>,
    reason: Option<String>,
}
impl Task {
    fn held(&self, live: &Live) -> bool {
        !self.owner.active(live) || self.successor.as_ref().is_some_and(|s| !s.active(live))
    }
    fn visible(&self, who: &str, live: &Live) -> bool {
        self.role.is_none()
            && !self.held(live)
            && !matches!(self.phase, Phase::Conflict | Phase::Hold | Phase::Finished)
            && (self.owner.address == who
                || self.successor.as_ref().is_some_and(|b| b.address == who))
    }
    fn view(&self, live: &Live, details: bool) -> Value {
        let mut v = json!({"work":self.work,"project":self.project,"title":self.title,"generation":self.generation,
            "head":self.head,"parent":self.parent,"phase":self.phase,"last_owner":self.owner.address,
            "proposed":self.successor.as_ref().map(|s|&s.address),"checkpoint":self.checkpoint,"other_head":self.other_head,
            "automatic_resume":false});
        if let Some(role) = &self.role {
            v["role_work"] = json!(true);
            if details {
                v["role"] = json!(role);
                v["candidate"] = json!(self.successor);
                v["binding"] = json!(self.owner);
            }
        }
        if self.role.is_none()
            && self.held(live)
            && !matches!(self.phase, Phase::Conflict | Phase::Finished | Phase::Hold)
        {
            v["phase"] = json!("recovery_hold");
        }
        if v["phase"] == "assigned" {
            v["owner"] = json!(self.owner.address);
        }
        if details {
            v["note"] = json!(self.note);
            v["reason"] = json!(self.reason);
        }
        v
    }
    fn advance(&mut self, action: Action, who: &str, live: &Live, next: &str) -> Result<()> {
        use Action::*;
        let active = self.phase == Phase::Assigned && self.owner.address == who && !self.held(live);
        let reason = match action {
            Checkpoint { note } if active => {
                note.validate()?;
                self.note = Some(*note);
                self.checkpoint = Some(next.into());
                None
            }
            Propose { to }
                if active && to != who && self.checkpoint.as_ref() == Some(&self.head) =>
            {
                self.successor = Some(Binding::new(live, to)?);
                self.phase = Phase::Pending;
                None
            }
            Accept { checkpoint }
                if self.phase == Phase::Pending
                    && !self.held(live)
                    && self.successor.as_ref().is_some_and(|b| b.address == who)
                    && self.checkpoint.as_ref() == Some(&checkpoint) =>
            {
                self.owner = self.successor.take().ok_or(HOLD)?;
                self.phase = Phase::Review;
                None
            }
            Cancel { reason } if !matches!(self.phase, Phase::Conflict | Phase::Finished) => {
                self.phase = Phase::Hold;
                self.successor = None;
                Some(reason)
            }
            Replace { to, reason } if !matches!(self.phase, Phase::Conflict | Phase::Finished) => {
                self.owner = Binding::new(live, to)?;
                self.successor = None;
                self.phase = Phase::Review;
                Some(reason)
            }
            Conflict { other_head, reason }
                if self.phase != Phase::Conflict
                    && token(&other_head)
                    && other_head != self.head =>
            {
                self.phase = Phase::Conflict;
                self.other_head = Some(other_head);
                self.successor = None;
                Some(reason)
            }
            Resolve {
                other_head,
                to,
                reason,
            } if self.phase == Phase::Conflict && self.other_head.as_ref() == Some(&other_head) => {
                self.owner = Binding::new(live, to)?;
                self.phase = Phase::Review;
                self.other_head = None;
                Some(reason)
            }
            Confirm {
                checkpoint,
                baseline,
                verified: true,
                reason,
            } if self.phase == Phase::Review
                && !self.held(live)
                && self.checkpoint.as_ref() == Some(&checkpoint)
                && self.note.as_ref().is_some_and(|n| n.baseline == baseline) =>
            {
                self.phase = Phase::Assigned;
                Some(reason)
            }
            Reconstruct { note, reason }
                if self.phase == Phase::Review && self.note.is_none() && !self.held(live) =>
            {
                note.validate()?;
                self.note = Some(*note);
                self.checkpoint = Some(next.into());
                Some(reason)
            }
            Finish if active => {
                self.phase = Phase::Finished;
                None
            }
            _ => {
                return Err(
                    "handoff blocked; check assignment, checkpoint and live connections".into(),
                );
            }
        };
        if reason.as_ref().is_some_and(|s| !text(s)) {
            return Err("a concise operator reason is required".into());
        }
        self.reason = reason;
        self.parent = Some(std::mem::replace(&mut self.head, next.into()));
        self.generation = self.generation.checked_add(1).ok_or(HOLD)?;
        Ok(())
    }
}

fn open(path: &Path, create: bool) -> Result<Connection> {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            if !m.is_file() {
                return Err(STORAGE.into());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if m.mode() & 0o077 != 0 || m.nlink() != 1 {
                    return Err(STORAGE.into());
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            let temp = tempfile::NamedTempFile::new_in(path.parent().ok_or(STORAGE)?)
                .map_err(|_| STORAGE)?;
            let db = Connection::open(temp.path()).map_err(|_| STORAGE)?;
            db.execute_batch(
                "BEGIN IMMEDIATE;
                CREATE TABLE ledger(id TEXT PRIMARY KEY NOT NULL);
                CREATE TABLE current(blocked INTEGER NOT NULL DEFAULT 0,work TEXT PRIMARY KEY NOT NULL,head TEXT UNIQUE NOT NULL,generation INTEGER NOT NULL);
                CREATE TABLE events(
                    work TEXT NOT NULL, generation INTEGER NOT NULL, head TEXT UNIQUE NOT NULL,
                    command TEXT UNIQUE NOT NULL, fingerprint TEXT NOT NULL, author TEXT NOT NULL,
                    action TEXT NOT NULL, record TEXT NOT NULL, PRIMARY KEY(work,generation)
                ); PRAGMA user_version=1;",
            )
            .map_err(|_| STORAGE)?;
            db.execute("INSERT INTO ledger VALUES(?)", [id()?])
                .map_err(|_| STORAGE)?;
            db.execute_batch("COMMIT").map_err(|_| STORAGE)?;
            drop(db);
            temp.as_file().sync_all().map_err(|_| STORAGE)?;
            temp.persist_noclobber(path).map_err(|_| STORAGE)?;
        }
        Err(_) => {
            return Err(
                "work ledger unavailable; restore an existing ledger or initialize explicitly"
                    .into(),
            );
        }
    }
    let db = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )
    .map_err(|_| STORAGE)?;
    if db
        .query_row("PRAGMA user_version", [], |r| r.get::<_, i32>(0))
        .map_err(|_| HOLD)?
        != 1
    {
        return Err(HOLD.into());
    }
    db.busy_timeout(std::time::Duration::from_millis(150))
        .map_err(|_| STORAGE)?;
    db.execute_batch("PRAGMA max_page_count=32768; PRAGMA trusted_schema=OFF;")
        .map_err(|_| STORAGE)?;
    Ok(db)
}

fn latest(db: &Connection, work: &str) -> Result<Task> {
    let (raw,head,generation,blocked):(String,String,i64,bool)=db.query_row(
        "SELECT e.record,e.head,e.generation,c.blocked FROM current c JOIN events e ON e.head=c.head AND e.work=c.work AND e.generation=c.generation WHERE c.work=?",
        [work],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional().map_err(|_|HOLD)?.ok_or(DENIED)?;
    if blocked
        || db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE work=? AND generation>?)",
                params![work, generation],
                |r| r.get::<_, bool>(0),
            )
            .map_err(|_| HOLD)?
    {
        return Err(HOLD.into());
    }
    let t: Task = serde_json::from_str(&raw).map_err(|_| HOLD)?;
    if t.head != head || t.work != work || t.generation != generation || !token(&head) {
        return Err(HOLD.into());
    }
    if generation == 1 {
        if t.parent.is_some() {
            return Err(HOLD.into());
        }
    } else if !db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM events WHERE work=? AND generation=? AND head=?)",
            params![work, generation - 1, t.parent],
            |r| r.get::<_, bool>(0),
        )
        .map_err(|_| HOLD)?
    {
        return Err(HOLD.into());
    }
    Ok(t)
}
fn audit(db: &Connection, work: &str) -> Result<()> {
    let mut statement=db.prepare("SELECT generation,head,json_extract(record,'$.parent'),json_extract(record,'$.work'),json_extract(record,'$.head'),json_extract(record,'$.generation') FROM events WHERE work=? ORDER BY generation").map_err(|_|HOLD)?;
    let mut rows = statement.query([work]).map_err(|_| HOLD)?;
    let mut parent = None;
    let mut generation = 0i64;
    while let Some(r) = rows.next().map_err(|_| HOLD)? {
        generation += 1;
        let head: String = r.get(1).map_err(|_| HOLD)?;
        if r.get::<_, i64>(0).map_err(|_| HOLD)? != generation
            || !token(&head)
            || r.get::<_, Option<String>>(2).map_err(|_| HOLD)? != parent
            || r.get::<_, String>(3).map_err(|_| HOLD)? != work
            || r.get::<_, String>(4).map_err(|_| HOLD)? != head
            || r.get::<_, i64>(5).map_err(|_| HOLD)? != generation
        {
            return Err(HOLD.into());
        }
        parent = Some(head);
    }
    if parent != Some(latest(db, work)?.head) {
        return Err(HOLD.into());
    }
    Ok(())
}

fn quarantine(db: rusqlite::Transaction<'_>, work: &str) -> Result<Value> {
    db.execute("UPDATE current SET blocked=1 WHERE work=?", [work])
        .map_err(|_| STORAGE)?;
    db.commit().map_err(|_| STORAGE)?;
    Err(HOLD.into())
}

pub(super) fn handle(
    path: &Path,
    epoch: &str,
    live: &Live,
    who: &str,
    admin: bool,
    mut input: Value,
) -> Result<Value> {
    let fields = input.as_object_mut().ok_or("expected a work command")?;
    let mut take = |key: &str| fields.remove(key).unwrap_or(Value::Null);
    let command = take("command");
    let expected = take("expected");
    let recipient = take("recipient");
    let reviewed = take("reviewed");
    let operation = input["action"]
        .as_str()
        .ok_or("action required")?
        .to_owned();
    let action: Action =
        serde_json::from_value(input.clone()).map_err(|_| "invalid handoff action or fields")?;
    let reader = matches!(
        action,
        Action::List { .. } | Action::Show { .. } | Action::Preview { .. }
    );
    if !admin && !live.contains_key(who) || !reader && admin != action.admin() {
        return Err(DENIED.into());
    }
    let mut conn = open(path, matches!(action, Action::Init))?;
    let db = conn
        .transaction_with_behavior(if reader {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        })
        .map_err(|_| STORAGE)?;
    let ledger: String = db
        .query_row("SELECT id FROM ledger", [], |r| r.get(0))
        .map_err(|_| HOLD)?;
    if !token(&ledger) {
        return Err(HOLD.into());
    }
    let view = |task: &Task, details: bool| {
        let mut v = task.view(live, details);
        v["expected"] = json!({"ledger":ledger,"epoch":epoch,"work":task.work,"head":task.head,"generation":task.generation});
        v
    };
    if let Action::RoleHistory { work, after } = &action {
        audit(&db, work)?;
        if latest(&db, work)?.role.is_none() {
            return Err(DENIED.into());
        }
        let mut stmt=db.prepare("SELECT generation,author,command,record FROM events WHERE work=? AND generation>? ORDER BY generation LIMIT 16").map_err(|_|HOLD)?;
        let mut rows = stmt.query(params![work, after]).map_err(|_| HOLD)?;
        let mut result = Vec::new();
        while let Some(row) = rows.next().map_err(|_| HOLD)? {
            let t: Task = serde_json::from_str(&row.get::<_, String>(3).map_err(|_| HOLD)?)
                .map_err(|_| HOLD)?;
            let role = t.role.ok_or(HOLD)?;
            result.push(json!({
                "head":t.head,"parent":t.parent,"generation":t.generation,"phase":t.phase,
                "reason":t.reason,"author":row.get::<_,String>(1).map_err(|_|HOLD)?,
                "command":row.get::<_,String>(2).map_err(|_|HOLD)?,
                "actor":role.actor,"owner":t.owner,"candidate":t.successor,"at":role.at
            }));
        }
        return Ok(json!(result));
    }
    if let Action::Audit { work } = &action {
        if audit(&db, work).is_err() {
            return quarantine(db, work);
        }
        return Ok(json!({"checked":work}));
    }
    if matches!(action, Action::List { .. } | Action::Init) {
        let after = match action {
            Action::List { after } => after.unwrap_or_default(),
            _ => String::new(),
        };
        let mut tasks = Vec::new();
        let mut stmt = db
            .prepare("SELECT work FROM current WHERE work>? ORDER BY work LIMIT 33")
            .map_err(|_| HOLD)?;
        let ids = stmt
            .query_map([after], |r| r.get::<_, String>(0))
            .map_err(|_| HOLD)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|_| HOLD)?;
        for work in ids.iter().take(32) {
            let Ok(task) = latest(&db, work) else {
                if admin {
                    tasks.push(json!({"work":work,"phase":"integrity_hold"}));
                }
                continue;
            };
            if admin || task.visible(who, live) {
                tasks.push(view(&task, false));
            }
        }
        let next = (ids.len() > 32).then(|| ids[31].clone());
        return Ok(
            json!({"expected":{"ledger":ledger,"epoch":epoch},"tasks":tasks,"recipients":live,"next":next}),
        );
    }
    let preview = |task: &Task, to: &str| -> Result<Value> {
        let binding = live.get(to).ok_or("recipient disconnected")?;
        let mut value = view(task, true);
        value["recipient"] = json!(binding);
        value["to"] = json!(to);
        value["reviewed"] = json!(to_lower_hex(&sha256(value.to_string().as_bytes())));
        Ok(value)
    };
    if let Action::Preview { work, to } = &action {
        let task = latest(&db, work)?;
        if !admin
            && (!task.visible(who, live)
                || task.owner.address != who
                || task.phase != Phase::Assigned)
        {
            return Err(DENIED.into());
        }
        return preview(&task, to);
    }
    if let Action::Show { work } = action {
        let task = latest(&db, &work)?;
        if !admin && !task.visible(who, live) {
            return Err(DENIED.into());
        }
        return Ok(view(&task, true));
    }
    let command = command
        .as_str()
        .filter(|s| token(s))
        .ok_or("command must be a random 32-digit hex ID")?;
    if expected["epoch"] != epoch || expected["ledger"] != ledger {
        return Err(STALE.into());
    }
    let fingerprint = to_lower_hex(&sha256(
        json!([
            ledger,
            admin,
            who,
            live.get(who),
            expected,
            recipient,
            reviewed,
            input
        ])
        .to_string()
        .as_bytes(),
    ));
    let prior = db
        .query_row(
            "SELECT fingerprint,work,head,generation FROM events WHERE command=?",
            [command],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| HOLD)?;
    if let Some((hash, work, head, generation)) = prior {
        if hash != fingerprint {
            return Err("command ID reused with different input".into());
        }
        return Ok(json!({"work":work,"head":head,"generation":generation,"replayed":true}));
    }
    // Reserve space for operator interventions before SQLite reaches its hard limit.
    let soft_pages = if cfg!(test) { 256 } else { 30720 };
    if (!admin
        || matches!(
            action,
            Action::Create { .. } | Action::RoleCreate { .. } | Action::RoleChange { .. }
        ))
        && db
            .query_row("PRAGMA page_count", [], |r| r.get::<_, i64>(0))
            .map_err(|_| STORAGE)?
            >= soft_pages
    {
        return Err("work ledger nearly full; pause new work and archive the ledger".into());
    }
    let target = match &action {
        Action::Create { owner, .. } => Some(owner),
        Action::Propose { to } | Action::Replace { to, .. } | Action::Resolve { to, .. } => {
            Some(to)
        }
        _ => None,
    };
    if let Some(to) = target
        && (recipient.is_null() || live.get(to).map(String::as_str) != recipient.as_str())
    {
        return Err("refresh the local recipient binding before sharing".into());
    }
    let head = id()?;
    let task = if let Action::RoleCreate { title } = action {
        if !text(&title) || expected != json!({"ledger":ledger,"epoch":epoch}) {
            return Err(STALE.into());
        }
        Task {
            work: id()?,
            role: Some(role::Role::new()?),
            project: "role".into(),
            title,
            generation: 1,
            head,
            parent: None,
            phase: Phase::Hold,
            owner: Binding {
                address: String::new(),
                incarnation: String::new(),
            },
            successor: None,
            other_head: None,
            checkpoint: None,
            note: None,
            reason: None,
        }
    } else if let Action::Create {
        project,
        title,
        owner,
    } = action
    {
        if !text(&project) || !text(&title) || expected != json!({"ledger":ledger,"epoch":epoch}) {
            return Err("expected project and title for a new task".into());
        }
        Task {
            role: None,
            work: id()?,
            project,
            title,
            generation: 1,
            head,
            parent: None,
            phase: Phase::Assigned,
            owner: Binding::new(live, owner)?,
            successor: None,
            other_head: None,
            checkpoint: None,
            note: None,
            reason: None,
        }
    } else {
        let mut task = latest(&db, expected["work"].as_str().ok_or(STALE)?)?;
        if !admin && !task.visible(who, live) {
            return Err(DENIED.into());
        }
        if expected != view(&task, false)["expected"] {
            return Err(STALE.into());
        }
        if let Some(to) = target
            && reviewed != preview(&task, to)?["reviewed"]
        {
            return Err("preview the current note and recipient before sharing".into());
        }
        if !matches!(action, Action::Checkpoint { .. }) && audit(&db, &task.work).is_err() {
            return quarantine(db, &task.work);
        }
        if let Action::RoleChange { update, reason } = action {
            task.role_change(*update, reason, head, &expected, command)?;
        } else if task.role.is_some() {
            return Err(DENIED.into());
        } else {
            task.advance(action, who, live, &head)?;
        }
        task
    };
    let record = serde_json::to_string(&task).map_err(|_| HOLD)?;
    db.execute(
        "INSERT INTO events VALUES(?,?,?,?,?,?,?,?)",
        params![
            task.work,
            task.generation,
            task.head,
            command,
            fingerprint,
            who,
            operation,
            record
        ],
    )
    .map_err(|_| STORAGE)?;
    db.execute("INSERT INTO current(work,head,generation) VALUES(?,?,?) ON CONFLICT(work) DO UPDATE SET head=excluded.head,generation=excluded.generation",params![task.work,task.head,task.generation]).map_err(|_|STORAGE)?;
    db.commit().map_err(|_| STORAGE)?;
    Ok(view(&task, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn note() -> Value {
        json!({"goal":"test","repository":"fixture","branch":"topic","baseline":"1".repeat(40),
            "dirty":true,"completed":"setup","unverified":"test","protected":"settings",
            "outstanding":"old-id","evidence":"report","next":"inspect diff"})
    }
    fn run(path: &Path, live: &Live, who: &str, mut cmd: Value) -> Result<Value> {
        if cmd.get("command").is_none() {
            cmd["command"] = json!(id()?);
        }
        handle(path, "epoch", live, who, who == "op", cmd)
    }
    fn create(path: &Path, live: &Live) -> Value {
        let status = run(path, live, "op", json!({"action":"init"})).unwrap();
        run(
            path,
            live,
            "op",
            json!({"action":"create","expected":status["expected"],"project":"p","title":"title","owner":"a","recipient":"1"}),
        )
        .unwrap()
    }
    fn pending(path: &Path, live: &Live) -> Value {
        let task = create(path, live);
        let checkpoint = run(
            path,
            live,
            "a",
            json!({"action":"checkpoint","expected":task["expected"],"note":note()}),
        )
        .unwrap();
        let v = run(
            path,
            live,
            "a",
            json!({"action":"preview","work":task["work"],"to":"b"}),
        )
        .unwrap();
        assert!(run(path,live,"a",json!({"action":"propose","to":"b","recipient":"2","expected":checkpoint["expected"]})).is_err());
        let cmd = json!({"action":"propose","reviewed":v["reviewed"],"to":"b","recipient":"2","expected":checkpoint["expected"],"command":id().unwrap()});
        let pending = run(path, live, "a", cmd.clone()).unwrap();
        assert_eq!(run(path, live, "a", cmd).unwrap()["replayed"], true);
        assert!(run(path,live,"a",json!({"action":"propose","to":"c","recipient":"3","expected":checkpoint["expected"]})).is_err());
        pending
    }
    fn live() -> Live {
        [("a", "1"), ("b", "2"), ("c", "3")]
            .map(|(a, b)| (a.into(), b.into()))
            .into()
    }
    #[test]
    fn acceptance_is_scoped_reviewed_and_never_auto_resumes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = &tmp.path().join("work");
        let live = &live();
        let p = pending(path, live);
        let other = create(path, live);
        assert_ne!(other["work"], p["work"]);
        let show = json!({"action":"show","work":p["work"]});
        assert!(run(path, live, "c", show.clone()).is_err());
        assert_eq!(run(path, live, "b", show.clone()).unwrap()["note"], note());
        let accept =
            json!({"action":"accept","checkpoint":p["checkpoint"],"expected":p["expected"]});
        assert!(run(path, live, "a", accept.clone()).is_err());
        let review = run(path, live, "b", accept).unwrap();
        assert_eq!(review["phase"], "review");
        assert!(run(path, live, "a", show.clone()).is_err());
        assert!(
            run(
                path,
                live,
                "b",
                json!({"action":"finish","expected":review["expected"]})
            )
            .is_err()
        );
        let mut confirm = json!({"action":"confirm","expected":review["expected"],"checkpoint":p["checkpoint"],"baseline":"1".repeat(40),"verified":false,"reason":"checked"});
        assert!(run(path, live, "op", confirm.clone()).is_err());
        confirm["verified"] = json!(true);
        assert!(run(path, live, "b", confirm.clone()).is_err());
        let assigned = run(path, live, "op", confirm).unwrap();
        assert_eq!(assigned["owner"], "b");
        assert_eq!(assigned["automatic_resume"], false);
        let done = run(
            path,
            live,
            "b",
            json!({"action":"finish","expected":assigned["expected"]}),
        )
        .unwrap();
        assert_eq!(done["phase"], "finished");
        let db = Connection::open(path).unwrap();
        db.execute("UPDATE current SET generation=1,head=(SELECT head FROM events WHERE work=current.work AND generation=1) WHERE work=?",[p["work"].as_str().unwrap()]).unwrap();
        assert_eq!(run(path, live, "a", show).unwrap_err(), HOLD);
        let list = json!({"action":"list"});
        let visible = run(path, live, "a", list.clone()).unwrap();
        assert_eq!(visible["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(visible["tasks"][0]["work"], other["work"]);
        assert!(
            run(path, live, "op", list).unwrap()["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t["work"] == p["work"] && t["phase"] == "integrity_hold")
        );
    }
    #[test]
    fn disconnect_reuse_and_divergence_require_operator_decisions() {
        let tmp = tempfile::tempdir().unwrap();
        let path = &tmp.path().join("work");
        let mut live = live();
        let p = pending(path, &live);
        live.remove("a");
        let show = json!({"action":"show","work":p["work"]});
        assert_eq!(
            run(path, &live, "op", show.clone()).unwrap()["phase"],
            "recovery_hold"
        );
        live.insert("a".into(), "4".into());
        assert!(run(path, &live, "a", show.clone()).is_err());
        assert!(
            run(
                path,
                &live,
                "b",
                json!({"action":"accept","checkpoint":p["checkpoint"],"expected":p["expected"]})
            )
            .is_err()
        );
        let candidate = json!({"action":"replace","expected":p["expected"],"to":"a","recipient":"1","reason":"lost"});
        assert!(run(path, &live, "op", candidate).is_err());
        let other = id().unwrap();
        let flag = json!({"action":"conflict","other_head":other,"reason":"confirmed divergence","expected":p["expected"],"command":id().unwrap()});
        assert!(run(path, &live, "b", flag.clone()).is_err());
        assert!(handle(path, "new-epoch", &live, "op", true, flag.clone()).is_err());
        let held = run(path, &live, "op", flag.clone()).unwrap();
        assert!(handle(path, "new-epoch", &live, "op", true, flag).is_err());
        assert_eq!(held["phase"], "conflict");
        assert!(run(path,&live,"op",json!({"action":"replace","to":"b","recipient":"2","expected":held["expected"],"reason":"lost"})).is_err());
        let v = run(
            path,
            &live,
            "op",
            json!({"action":"preview","work":p["work"],"to":"c"}),
        )
        .unwrap();
        let resolved=run(path,&live,"op",json!({"action":"resolve","reviewed":v["reviewed"],"to":"c","recipient":"3","expected":held["expected"],"other_head":other,"reason":"compared changes"})).unwrap();
        assert_eq!(resolved["phase"], "review");
        assert_eq!(resolved["parent"], held["head"]);
        let db = Connection::open(path).unwrap();
        db.execute("DELETE FROM events WHERE generation=2", [])
            .unwrap();
        assert_eq!(
            run(
                path,
                &live,
                "op",
                json!({"action":"audit","work":p["work"]})
            )
            .unwrap_err(),
            HOLD
        );
        assert_eq!(
            db.query_row(
                "SELECT blocked FROM current WHERE head=?",
                [resolved["head"].as_str().unwrap()],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
        for request in [
            json!({"action":"confirm","checkpoint":resolved["checkpoint"],"baseline":"1".repeat(40),"verified":true,"reason":"reviewed","expected":resolved["expected"]}),
            json!({"action":"replace","to":"a","recipient":"4","reason":"offline","expected":resolved["expected"]}),
        ] {
            assert_eq!(run(path, &live, "op", request).unwrap_err(), HOLD);
        }
    }

    #[test]
    fn reserve_allows_operator_intervention() {
        let tmp = tempfile::tempdir().unwrap();
        let path = &tmp.path().join("work");
        let live = &live();
        let p = pending(path, live);
        let assigned: Vec<_> = (0..16).map(|_| create(path, live)).collect();
        Connection::open(path)
            .unwrap()
            .execute_batch("CREATE TABLE padding AS SELECT zeroblob(2097152)")
            .unwrap();
        assert!(
            run(
                path,
                live,
                "b",
                json!({"action":"accept","checkpoint":p["checkpoint"],"expected":p["expected"]})
            )
            .unwrap_err()
            .contains("nearly full")
        );
        for a in assigned {
            assert!(
                run(
                    path,
                    live,
                    "a",
                    json!({"action":"finish","expected":a["expected"]})
                )
                .unwrap_err()
                .contains("nearly full")
            );
        }
        run(
            path,
            live,
            "op",
            json!({"action":"cancel","reason":"capacity","expected":p["expected"]}),
        )
        .unwrap();
    }

    #[test]
    fn ledger_loss_blocks_recreation_and_empty_baseline_blocks_confirmation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = &tmp.path().join("work");
        let live = &live();
        let init = run(path, live, "op", json!({"action":"init"})).unwrap();
        let create = json!({"action":"create","project":"p","title":"t","owner":"a","recipient":"1","expected":init["expected"],"command":id().unwrap()});
        let first = run(path, live, "op", create.clone()).unwrap();
        let preview = run(
            path,
            live,
            "op",
            json!({"action":"preview","work":first["work"],"to":"c"}),
        )
        .unwrap();
        let review=run(path,live,"op",json!({"action":"replace","expected":first["expected"],"to":"c","recipient":"3","reviewed":preview["reviewed"],"reason":"old owner disconnected"})).unwrap();
        assert!(run(path,live,"op",json!({"action":"confirm","expected":review["expected"],"verified":true,"baseline":"none","checkpoint":"none","reason":"no evidence"})).is_err());
        let restored=run(path,live,"op",json!({"action":"reconstruct","expected":review["expected"],"note":note(),"reason":"inspected working tree"})).unwrap();
        assert_eq!(restored["phase"], "review");
        fs::remove_file(path).unwrap();
        assert!(run(path, live, "op", create.clone()).is_err());
        assert!(run(path, live, "op", json!({"action":"list"})).is_err());
        assert!(!path.exists());
        run(path, live, "op", json!({"action":"init"})).unwrap();
        assert!(run(path, live, "op", create).is_err());
    }

    #[test]
    fn task_pages_are_bounded_and_nonparticipants_see_no_notes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = &tmp.path().join("work");
        let live = &live();
        for _ in 0..35 {
            create(path, live);
        }
        let page = run(path, live, "op", json!({"action":"list"})).unwrap();
        assert_eq!(page["tasks"].as_array().unwrap().len(), 32);
        let next = run(
            path,
            live,
            "op",
            json!({"action":"list","after":page["next"]}),
        )
        .unwrap();
        assert_eq!(next["tasks"].as_array().unwrap().len(), 3);
        assert!(next["next"].is_null());
        assert_eq!(
            run(path, live, "b", json!({"action":"list"})).unwrap()["tasks"],
            json!([])
        );
    }
}
