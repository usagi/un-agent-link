//! Single-controller offline model. Neither a live configuration nor an
//! external adapter can be supplied to this command.
mod adapters;
mod ingress;
use rusqlite::{Connection, params};
use serde_json::{Value, json};
use std::{cell::Cell, path::Path};
use un_agent_link::sqlite::{
    Store, StoreError,
    notification::{Dispatch, Drain, Submission},
};

type Result<T> = std::result::Result<T, String>;

fn check(ok: bool, label: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(label.to_owned()) }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Old,
    New,
}

impl Side {
    fn name(self) -> &'static str {
        match self {
            Self::Old => "old",
            Self::New => "new",
        }
    }
}

enum Fault {
    None,
    BeforeSubmit,
    LostResponse,
}

// Model the old interface using a separate synthetic Store. A journal outside
// both stores models durable routing decisions and independently observed sends.
struct Lab<'a> {
    root: &'a Path,
    clock: &'a Cell<i64>,
    journal: Connection,
}

type Mailbox<'a> = Store<Box<dyn Fn() -> i64 + 'a>>;

impl<'a> Lab<'a> {
    fn open(root: &'a Path, clock: &'a Cell<i64>) -> Result<Self> {
        let journal =
            Connection::open(root.join("controller.sqlite")).map_err(|_| "open journal")?;
        journal.execute_batch(
            "CREATE TABLE IF NOT EXISTS gate(id INTEGER PRIMARY KEY CHECK(id=1), phase TEXT NOT NULL);
             INSERT OR IGNORE INTO gate VALUES(1,'old');
             CREATE TABLE IF NOT EXISTS routes(token TEXT PRIMARY KEY, owner TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS events(owner TEXT, request_id TEXT, kind TEXT, recipient TEXT);"
        ).map_err(|_|"initialize journal")?;
        Ok(Self {
            root,
            clock,
            journal,
        })
    }

    fn mailbox(&self, side: Side) -> Result<Mailbox<'a>> {
        let clock = self.clock;
        let now: Box<dyn Fn() -> i64> = Box::new(move || clock.get());
        Store::open(self.root.join(side.name()), ["sender", "recipient"], now)
            .map_err(crate::message)
            .map_err(String::from)
    }

    fn phase(&self) -> Result<String> {
        self.journal
            .query_row("SELECT phase FROM gate WHERE id=1", [], |r| r.get(0))
            .map_err(|_| "read phase".into())
    }

    fn transition(&self, next: &str) -> Result<bool> {
        let current = self.phase()?;
        let permitted = match (current.as_str(), next) {
            ("old", "draining")
            | ("draining", "restored")
            | ("new", "hold")
            | ("hold", "restored") => true,
            ("draining", "new") => {
                self.mailbox(Side::Old)?
                    .drain_status()
                    .map_err(crate::message)?
                    == Drain::default()
            }
            _ => false,
        };
        if !permitted {
            return Ok(false);
        }
        Ok(self
            .journal
            .execute(
                "UPDATE gate SET phase=? WHERE id=1 AND phase=?",
                params![next, current],
            )
            .map_err(|_| "write phase")?
            == 1)
    }

    fn intake(&self, side: Side, token: &str) -> Result<Option<String>> {
        let allowed = matches!(
            (self.phase()?.as_str(), side),
            ("old" | "restored", Side::Old) | ("new", Side::New)
        );
        if !allowed {
            return Ok(None);
        }
        // Pin the operation to one side before enqueueing. A response lost
        // during rollback cannot cause the same token to cross to the other DB.
        self.journal
            .execute(
                "INSERT OR IGNORE INTO routes VALUES(?,?)",
                params![token, side.name()],
            )
            .map_err(|_| "pin route")?;
        let owner: String = self
            .journal
            .query_row("SELECT owner FROM routes WHERE token=?", [token], |r| {
                r.get(0)
            })
            .map_err(|_| "read route")?;
        if owner != side.name() {
            return Ok(None);
        }
        Ok(Some(
            self.mailbox(side)?
                .ask("sender", "recipient", "synthetic", Some(token))
                .map_err(crate::message)?,
        ))
    }

    fn dispatch(&self, side: Side, fault: Fault) -> Result<Option<Dispatch>> {
        let allowed = matches!(
            (self.phase()?.as_str(), side),
            ("old" | "draining" | "restored", Side::Old) | ("new", Side::New)
        );
        if !allowed {
            return Ok(None);
        }
        let mut failed = false;
        let result = self
            .mailbox(side)?
            .dispatch_one(|notice| {
                if matches!(fault, Fault::BeforeSubmit) {
                    return Submission::NotSubmitted;
                }
                // No unique index: a duplicate attempt must remain visible.
                if self
                    .journal
                    .execute(
                        "INSERT INTO events VALUES(?,?,?,?)",
                        params![
                            side.name(),
                            notice.request_id,
                            notice.kind,
                            notice.recipient
                        ],
                    )
                    .is_err()
                {
                    failed = true;
                    return Submission::Unknown;
                }
                match fault {
                    Fault::LostResponse => Submission::Unknown,
                    _ => Submission::Accepted,
                }
            })
            .map_err(crate::message)?;
        check(!failed, "write mock queue")?;
        Ok(Some(result))
    }

    fn count(&self) -> Result<u64> {
        self.journal
            .query_row("SELECT count(*) FROM events", [], |r| r.get(0))
            .map_err(|_| "count events".into())
    }
}

pub fn run() -> Result<Value> {
    let dir = tempfile::Builder::new()
        .prefix("ual-rehearsal-")
        .tempdir()
        .map_err(|_| "create isolated trial")?;
    let mut summary = exercise(dir.path())?;
    let abort_dir = dir.path().join("abort");
    std::fs::create_dir(&abort_dir).map_err(|_| "create abort trial")?;
    exercise_abort(&abort_dir)?;
    summary["abort_preserved_uncertain"] = json!(true);
    summary["ingress"] = ingress::exercise(dir.path())?;
    summary["adapters"] = adapters::exercise(dir.path())?;
    dir.close().map_err(|_| "clean up trial")?;
    Ok(summary)
}

fn exercise(root: &Path) -> Result<Value> {
    use Side::{New, Old};
    let clock = Cell::new(100);
    let lab = Lab::open(root, &clock)?;
    let first = lab.intake(Old, "first")?.ok_or("old intake")?;
    check(
        lab.dispatch(Old, Fault::BeforeSubmit)? == Some(Dispatch::Deferred) && lab.count()? == 0,
        "definite non-submission",
    )?;
    check(
        lab.dispatch(Old, Fault::LostResponse)? == Some(Dispatch::Uncertain),
        "lost response",
    )?;
    check(lab.transition("draining")?, "stop old intake")?;
    drop(lab);
    let lab = Lab::open(root, &clock)?;
    check(
        lab.intake(Old, "blocked")?.is_none() && lab.intake(New, "blocked")?.is_none(),
        "intake fence",
    )?;
    let mut old = lab.mailbox(Old)?;
    let blocked = old.drain_status().map_err(crate::message)?;
    check(
        blocked.uncertain == 1 && !lab.transition("new")?,
        "uncertain hold",
    )?;
    check(
        old.recover("sender", &first).map_err(crate::message)? == 0
            && lab.dispatch(Old, Fault::None)? == Some(Dispatch::Idle)
            && lab.count()? == 1,
        "restart duplicated notice",
    )?;
    old.ack("recipient", &first).map_err(crate::message)?;
    check(!lab.transition("new")?, "unanswered hold")?;
    old.reply("recipient", &first, "synthetic reply")
        .map_err(crate::message)?;
    check(
        lab.dispatch(Old, Fault::None)? == Some(Dispatch::Queued) && !lab.transition("new")?,
        "unread answer hold",
    )?;
    old.result("sender", &first).map_err(crate::message)?;
    check(
        lab.transition("new")?
            && lab.intake(Old, "disabled")?.is_none()
            && lab.dispatch(Old, Fault::None)?.is_none()
            && lab.intake(New, "first")?.is_none(),
        "cutover",
    )?;
    let active = lab.intake(New, "active")?.ok_or("new intake")?;
    check(
        lab.dispatch(New, Fault::LostResponse)? == Some(Dispatch::Uncertain),
        "new uncertain",
    )?;
    let pending = lab.intake(New, "pending")?.ok_or("pending intake")?;
    check(
        lab.transition("hold")?
            && lab.intake(New, "blocked")?.is_none()
            && lab.intake(Old, "blocked")?.is_none()
            && lab.dispatch(New, Fault::None)?.is_none(),
        "rollback fence",
    )?;
    drop(lab);
    let lab = Lab::open(root, &clock)?;
    check(
        lab.transition("restored")?
            && lab.dispatch(New, Fault::None)?.is_none()
            && lab.intake(New, "disabled")?.is_none()
            && lab.intake(Old, "active")?.is_none()
            && lab.intake(Old, "pending")?.is_none(),
        "rollback routing",
    )?;
    let mut new = lab.mailbox(New)?;
    let retained = new.drain_status().map_err(crate::message)?;
    check(
        retained.unanswered == 2
            && retained.uncertain == 1
            && new
                .diagnose("recipient", Some(&active))
                .map_err(crate::message)?["request"]["notices"]["ask"]
                == "uncertain"
            && new
                .diagnose("recipient", Some(&pending))
                .map_err(crate::message)?["request"]["notices"]["ask"]
                == "pending",
        "preserve new records",
    )?;
    let restored = lab.intake(Old, "restored")?.ok_or("resume old intake")?;
    check(
        lab.dispatch(Old, Fault::None)? == Some(Dispatch::Queued) && lab.count()? == 4,
        "restore one worker",
    )?;
    // Check the independent delivery journal, including direction and multiplicity.
    for (side, id, kind, to) in [
        (Old, &first, "ask", "recipient"),
        (Old, &first, "reply", "sender"),
        (New, &active, "ask", "recipient"),
        (Old, &restored, "ask", "recipient"),
    ] {
        let count: u64 = lab
            .journal
            .query_row(
                "SELECT count(*) FROM events
            WHERE owner=? AND request_id=? AND kind=? AND recipient=?",
                params![side.name(), id, kind, to],
                |r| r.get(0),
            )
            .map_err(|_| "read mock queue")?;
        check(count == 1, "wrong or duplicate routing")?;
    }
    clock.set(1899);
    check(
        old.drain_status().map_err(crate::message)?.unanswered == 1,
        "early expiry",
    )?;
    clock.set(1900);
    check(
        old.drain_status().map_err(crate::message)? == Drain::default()
            && new.drain_status().map_err(crate::message)?.uncertain == 1
            && matches!(
                old.result("sender", &restored),
                Err(StoreError::Rule(un_agent_link::Error::Unavailable))
            ),
        "expiry boundary",
    )?;
    Ok(
        json!({"version":env!("CARGO_PKG_VERSION"),"mode":"offline","status":"passed",
       "mock_submissions":lab.count()?,"duplicates":0,"before_drain":blocked,
       "rollback_preserved":retained,"final_phase":lab.phase()?,"expiry_seconds":1800}),
    )
}

// A timeout must not silently count as reconciliation, even after expiry.
// Abort before cutover, reopen only the old intake, and retain the evidence.
fn exercise_abort(root: &Path) -> Result<()> {
    use Side::{New, Old};
    let clock = Cell::new(100);
    let lab = Lab::open(root, &clock)?;
    lab.intake(Old, "expired")?.ok_or("missing abort case")?;
    check(
        lab.dispatch(Old, Fault::LostResponse)? == Some(Dispatch::Uncertain)
            && lab.transition("draining")?,
        "start abort case",
    )?;
    clock.set(1900);
    check(
        !lab.transition("new")? && lab.transition("restored")?,
        "expired uncertain hold",
    )?;
    drop(lab);
    let lab = Lab::open(root, &clock)?;
    check(
        lab.intake(New, "disabled")?.is_none()
            && lab.intake(Old, "fresh")?.is_some()
            && lab.dispatch(Old, Fault::None)? == Some(Dispatch::Queued)
            && lab.dispatch(Old, Fault::None)? == Some(Dispatch::Idle)
            && lab
                .mailbox(Old)?
                .drain_status()
                .map_err(crate::message)?
                .uncertain
                == 1
            && lab.count()? == 2,
        "abort and restore",
    )
}
