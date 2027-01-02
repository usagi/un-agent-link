//! One connection per caller. The injected clock returns Unix seconds.
pub mod attention;
pub mod control;
pub mod directory;
pub mod link;
pub mod notification;
mod operations;
pub mod schema;
mod update;
mod v2_ipc;
use crate::{Error, LIFETIME, body};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::Serialize;
use std::{collections::BTreeSet, path::Path, time::Duration};

#[derive(Debug)]
pub enum StoreError {
    JobsFull,
    Exchange(&'static str),
    Rule(Error),
    Conflict,
    SelectionChanged,
    IntakePaused,
    FreezeUnsupported,
    Incompatible,
    Corrupt,
    Database(rusqlite::Error),
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e)
    }
}

impl From<Error> for StoreError {
    fn from(e: Error) -> Self {
        Self::Rule(e)
    }
}

type Result<T> = std::result::Result<T, StoreError>;

#[derive(Debug, Serialize)]
pub struct Entry {
    pub id: String,
    pub sender: String,
    pub body: String,
    #[serde(serialize_with = "visible_deadline")]
    pub expires: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_by: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overdue: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct Record {
    #[serde(flatten)]
    pub question: Entry,
    pub dest: String,
    pub answer: Option<String>,
    pub notifications: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress: Option<directory::ProgressNote>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub request_id: String,
    pub kind: String,
    pub recipient: String,
}

pub struct Store<F> {
    reply_grace: std::collections::BTreeMap<String, (String, std::time::Instant)>,
    projected_hooks: std::collections::VecDeque<v2_ipc::ProjectedHook>,
    bridge: Option<std::sync::Arc<crate::v2::runtime::V2DaemonRuntime>>,
    attention: bool,
    db: Connection,
    sessions: BTreeSet<String>,
    clock: F,
    local: BTreeSet<String>,
    directory: directory::Directory,
}

fn visible_deadline<S: serde::Serializer>(
    value: &i64,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    (*value != un_agent_link_protocol::UNTIL_CLOSED as i64)
        .then_some(*value)
        .serialize(s)
}

fn entry(row: &rusqlite::Row<'_>, now: i64) -> rusqlite::Result<Entry> {
    let body: String = row.get(2)?;
    let mut lines = body.lines();
    let header = match lines.next() {
        Some("[UAL:share]" | "[UAL:task]" | "[UAL:decision]" | "[UAL:question]") => lines.next(),
        other => other,
    };
    let reply_by = header
        .and_then(|v| {
            v.strip_prefix("[UAL:reply_by=")?
                .strip_suffix(']')?
                .parse::<i64>()
                .ok()
        })
        .filter(|t| *t > 0);
    Ok(Entry {
        id: row.get(0)?,
        sender: row.get(1)?,
        body,
        reply_by,
        overdue: reply_by.map(|by| now >= by),
        expires: row.get(3)?,
        acknowledged: None,
    })
}

impl<F: Fn() -> i64> Store<F> {
    pub fn open<'a>(
        path: impl AsRef<Path>,
        sessions: impl IntoIterator<Item = &'a str>,
        clock: F,
    ) -> Result<Self> {
        Self::from_database(Connection::open(path)?, sessions, clock, false)
    }

    /// Never create or initialize an active notification journal on restart.
    pub fn open_journal<'a>(
        path: &Path,
        sessions: impl IntoIterator<Item = &'a str>,
        clock: F,
    ) -> Result<Self> {
        let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        Self::from_database(db, sessions, clock, true)
    }

    fn from_database<'a>(
        mut db: Connection,
        sessions: impl IntoIterator<Item = &'a str>,
        clock: F,
        existing: bool,
    ) -> Result<Self> {
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if existing {
            schema::check_journal(&tx)?;
        } else {
            schema::initialize(&tx)?;
        }
        tx.commit()?;
        // Do not change the on-disk journal format. V2 TTL is per request.
        db.execute_batch(
            "CREATE TEMP TABLE projected_times (id TEXT PRIMARY KEY,created INTEGER NOT NULL)",
        )?;
        let sessions: BTreeSet<_> = sessions.into_iter().map(String::from).collect();
        Ok(Self {
            projected_hooks: Default::default(),
            reply_grace: Default::default(),
            attention: false,
            bridge: None,
            db,
            local: sessions.clone(),
            directory: Default::default(),
            sessions,
            clock,
        })
    }

    pub fn local_sessions(&self) -> &BTreeSet<String> {
        &self.local
    }

    pub fn participants(&mut self, actor: &str) -> Result<&BTreeSet<String>> {
        self.expire();
        if !self.local.contains(actor) {
            return Err(Error::UnknownSession.into());
        }
        Ok(&self.sessions)
    }

    // Acquire the writer lock before checking time, even for read-and-ack operations.
    fn write<T>(&mut self, f: impl FnOnce(&Connection, i64) -> Result<T>) -> Result<T> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let result = f(&tx, (self.clock)())?;
        tx.commit()?;
        Ok(result)
    }

    pub fn has_retry_key(&self, sender: &str, key: &str) -> bool {
        if let Some(rt) = &self.bridge {
            return rt.store.lock().map_or(true,|store|store.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM retry_keys WHERE profile='signed-ipc' AND agent=? AND operation='ask' AND retry_key=? AND expires_at>?)",
            params![sender,key,(self.clock)()],|r|r.get(0)).unwrap_or(true));
        }
        self.db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM consultations WHERE sender=?1 AND retry_key=?2)",
                params![sender, key],
                |r| r.get::<_, bool>(0),
            )
            .unwrap_or(false)
    }

    pub fn ask(
        &mut self,
        sender: &str,
        dest: &str,
        text: &str,
        key: Option<&str>,
    ) -> Result<String> {
        self.ask_selected(sender, dest, text, key, None, None)
    }

    pub(crate) fn ask_selected(
        &mut self,
        sender: &str,
        dest: &str,
        text: &str,
        key: Option<&str>,
        selection: Option<&str>,
        ttl_secs: Option<u64>,
    ) -> Result<String> {
        self.participants(sender)?;
        let selected = selection.is_none_or(|token| {
            self.active_sessions().iter().any(|s| {
                s.address == dest && crate::session_tags::selection(&serde_json::json!(s)) == token
            })
        });
        if !self.sessions.contains(dest) && !self.on_standby(dest) {
            return Err(Error::UnknownSession.into());
        }
        if sender == dest {
            return Err(Error::SelfAddressed.into());
        }
        let text = body(text)?;
        if let Some(rt) = self.bridge.clone() {
            return self.ask_v2(
                &rt,
                sender,
                dest,
                text,
                key,
                selected,
                ttl_secs.unwrap_or(un_agent_link_protocol::UNTIL_CLOSED),
            );
        }
        if ttl_secs.is_some() {
            return Err(StoreError::Exchange("custom TTL requires v2"));
        }
        let remote = !self.local.contains(dest);
        let id = self.write(|db, now| {
            if let Some(key) = key {
                let previous = db
                    .query_row(
                        "SELECT id, expires, dest=?3 AND body=?4 FROM consultations
                     WHERE sender=?1 AND retry_key=?2",
                        params![sender, key, dest, text],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, bool>(2)?,
                            ))
                        },
                    )
                    .optional()?;
                if let Some((id, expires, same)) = previous {
                    if expires <= now {
                        return Err(Error::Unavailable.into());
                    }
                    if !same {
                        return Err(StoreError::Conflict);
                    }
                    return Ok(id);
                }
            }
            if !selected {
                return Err(StoreError::SelectionChanged);
            }
            if control::mode(db)? != "open" {
                return Err(StoreError::IntakePaused);
            }
            let expires = now
                .checked_add(LIFETIME.as_secs() as i64)
                .ok_or(Error::InvalidDeadline)?;
            let id: String = db.query_row(
                "INSERT INTO consultations(sender,dest,body,expires,retry_key)
                 VALUES (?,?,?,?,?) RETURNING id",
                params![sender, dest, text, expires, key],
                |r| r.get(0),
            )?;
            db.execute(
                if remote {
                    "INSERT INTO transfers(request_id,kind) VALUES (?,'ask')"
                } else {
                    "INSERT INTO outbox(request_id,kind) VALUES (?,'ask')"
                },
                [&id],
            )?;
            Ok(id)
        })?;
        self.push_activity(&id, sender, dest, "ask", None);
        Ok(id)
    }

    pub fn inbox(&mut self, actor: &str) -> Result<Vec<Entry>> {
        self.participants(actor)?;
        let trace = self.attention;
        self.write(|db, now| {
            let mut stmt = db.prepare(
                "SELECT id,sender,body,expires,state='fetched' FROM consultations
                JOIN outbox ON request_id=id AND kind='ask'
                WHERE dest=? AND answer IS NULL AND expires>? ORDER BY consultations.rowid",
            )?;
            let entries = stmt
                .query_map(params![actor, now], |r| {
                    let mut e = entry(r, now)?;
                    e.acknowledged = r.get::<_, bool>(4)?.then_some(true);
                    Ok(e)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if trace && !entries.is_empty() {
                db.execute("UPDATE attention.ask_timing SET first_listed=?1 WHERE first_listed IS NULL
                    AND id IN (SELECT id FROM consultations JOIN outbox ON request_id=id AND kind='ask'
                    WHERE dest=?2 AND answer IS NULL AND expires>?1)",params![now,actor])?;
            }
            Ok(entries)
        })
    }

    pub fn reply(&mut self, actor: &str, id: &str, text: &str) -> Result<()> {
        self.participants(actor)?;
        let text = body(text)?;
        if let Some(rt) = self.bridge.clone() {
            return self.reply_v2(&rt, actor, id, text);
        }
        let local = self.local.clone();
        let leases = self.directory.leases.clone();
        let sender = self.write(|db, now| {
            let changed = db.execute(
                "UPDATE consultations SET answer=?
                 WHERE id=? AND dest=? AND expires>? AND answer IS NULL",
                params![text, id, actor, now],
            )?;
            if changed == 0 {
                let answered: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM consultations
                     WHERE id=? AND dest=? AND expires>? AND answer IS NOT NULL)",
                    params![id, actor, now],
                    |r| r.get(0),
                )?;
                return Err(if answered {
                    Error::AlreadyAnswered
                } else {
                    Error::Unavailable
                }
                .into());
            }
            db.execute(
                "UPDATE outbox SET state='fetched'
                    WHERE request_id=? AND kind='ask'",
                [id],
            )?;
            let sender: String =
                db.query_row("SELECT sender FROM consultations WHERE id=?", [id], |r| {
                    r.get(0)
                })?;
            // A departed local mailbox must never become a remote delivery.
            // Returning here rolls back both the answer and the notice update.
            if sender.starts_with('~') && leases.get(&sender).is_none_or(|until| *until <= now) {
                return Err(Error::Unavailable.into());
            }
            db.execute(
                if !local.contains(&sender) {
                    "INSERT INTO transfers(request_id,kind) VALUES (?,'reply')"
                } else {
                    "INSERT INTO outbox(request_id,kind) VALUES (?,'reply')"
                },
                [id],
            )?;
            Ok(sender)
        })?;
        self.push_activity(id, actor, &sender, "reply", Some(100));
        Ok(())
    }

    pub fn result(&mut self, actor: &str, id: &str) -> Result<Record> {
        self.participants(actor)?;
        let progress = self.progress_of(id);
        let projected = self.bridge.is_some();
        self.write(|db, now| {
            let mut record = db
                .query_row(
                    "SELECT id,sender,body,expires,dest,answer
                FROM consultations
                WHERE id=? AND sender=? AND (expires>? OR ?)",
                    params![id, actor, now,projected],
                    |r| {
                        Ok(Record {
                            question: entry(r,now)?,
                            dest: r.get(4)?,
                            answer: r.get(5)?,
                            notifications: Default::default(),
                            progress: progress.clone(),
                        })
                    },
                )
                .optional()?
                .ok_or(Error::Unavailable)?;
            if record.question.expires <= 0 {
                return Err(StoreError::Exchange("request cancelled"));
            }
            if record.answer.is_none() && record.question.expires <= now {
                return Err(StoreError::Exchange("request expired without an answer; do not retry automatically"));
            }
            if record.answer.is_some() {
                if projected {
                    db.execute("INSERT INTO outbox(request_id,kind,state) VALUES(?,'reply','fetched')
                         ON CONFLICT(request_id,kind) DO UPDATE SET state='fetched'",[id])?;
                }else{
                    db.execute("UPDATE outbox SET state='fetched' WHERE request_id=? AND kind='reply' AND state!='fetched'",[id])?;
                }
            }
            record.notifications = db
                .prepare("SELECT kind,state FROM outbox WHERE request_id=?")?
                .query_map([id], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            if let Some(state) = db
                .query_row(
                    "SELECT delivered,fetched FROM transfers WHERE request_id=? AND kind='ask'",
                    [id],
                    |r| Ok((r.get::<_, bool>(0)?, r.get::<_, bool>(1)?)),
                )
                .optional()?
            {
                record.notifications.insert(
                    "ask".into(),
                    if state.1 || record.answer.is_some() {
                        "fetched"
                    } else if state.0 {
                        "delivered"
                    } else {
                        "pending"
                    }
                    .into(),
                );
            }
            if record.answer.is_some(){record.question.overdue=None;}
            Ok(record)
        })
    }

    /// Pin explicitly configured destinations across daemon restarts.
    pub fn bind_notifications(&mut self, routes: &[(String, String)]) -> Result<()> {
        self.write(|db, _| {
            for (name, target) in routes {
                db.execute(
                    "INSERT INTO notification_bindings VALUES(?1,?2) ON CONFLICT DO NOTHING",
                    params![name, target],
                )?;
                if !db
                    .prepare(
                        "SELECT 1 FROM notification_bindings WHERE recipient=?1 AND destination=?2",
                    )?
                    .exists(params![name, target])?
                {
                    return Err(StoreError::Conflict);
                }
            }
            Ok(())
        })
    }

    pub fn notifications(&mut self, actor: &str, enabled: Option<bool>) -> Result<bool> {
        self.participants(actor)?;
        let standby = self.on_standby(actor);
        self.write(|db, _| {
            if let Some(on) = enabled {
                if !on && standby {
                    db.execute("DELETE FROM attention.deferred WHERE actor=?",[actor])?;
                    db.execute("UPDATE outbox SET state='muted' WHERE kind='ask' AND state='pending' AND request_id IN (SELECT id FROM consultations WHERE dest=?)",[actor])?;
                }
                db.execute(
                    if on {
                        "DELETE FROM muted WHERE recipient=?"
                    } else {
                        "INSERT OR IGNORE INTO muted VALUES(?)"
                    },
                    [actor],
                )?;
            }
            Ok(!db
                .prepare("SELECT 1 FROM muted WHERE recipient=?")?
                .exists([actor])?)
        })
    }

    /// Reserve once. A crash after commit leaves the outcome uncertain, never pending.
    pub fn claim(&mut self) -> Result<Option<Notice>> {
        self.claim_matching(None, false, None, |_| true)
    }

    /// Select only this adapter's mailbox inside the reservation transaction.
    pub fn claim_for(&mut self, recipient: &str) -> Result<Option<Notice>> {
        self.claim_matching(Some(recipient), false, None, |_| true)
    }

    /// Give an active MCP client time to acknowledge before a native wake.
    /// A changed queue head must get its own grace period.
    pub fn claim_native(
        &mut self,
        recipient: &str,
        previous: Option<&Notice>,
    ) -> Result<(Option<Notice>, bool)> {
        self.claim_head(recipient, previous, None)
    }

    /// Reserve only replies for the same mailbox in the same transaction.
    /// Retain individual IDs for reads, recovery and acknowledgement.
    pub fn claim_native_batch(
        &mut self,
        recipient: &str,
        previous: Option<&Notice>,
    ) -> Result<(Vec<Notice>, bool)> {
        let mut batch = Vec::new();
        let (head, reserved) = self.claim_head(recipient, previous, Some(&mut batch))?;
        if let Some(head) = head {
            batch.insert(0, head);
        }
        Ok((batch, reserved))
    }

    fn claim_head(
        &mut self,
        recipient: &str,
        previous: Option<&Notice>,
        batch: Option<&mut Vec<Notice>>,
    ) -> Result<(Option<Notice>, bool)> {
        let mut reserved = false;
        let next = self.claim_matching(Some(recipient), true, batch, |head| {
            reserved = Some(head) == previous;
            reserved
        })?;
        Ok((next, reserved))
    }

    fn claim_matching(
        &mut self,
        recipient: Option<&str>,
        native: bool,
        batch: Option<&mut Vec<Notice>>,
        reserve: impl FnOnce(&Notice) -> bool,
    ) -> Result<Option<Notice>> {
        let sleeping = native
            && recipient.is_some_and(|a| {
                !self.local.contains(a)
                    && self.directory.standby_native.contains_key(a)
                    && self.on_standby(a)
            });
        let lease = recipient.filter(|r| r.starts_with('~')).map(|r| {
            if self.local.contains(r) {
                self.directory.leases.get(r).copied().unwrap_or(0)
            } else {
                0
            }
        });
        // A client often reads a reply in the same turn. Defer the reservation
        // itself so a read during the grace period leaves no uncertain send.
        let dynamic = recipient.filter(|r| r.starts_with('~'));
        let mut grace = dynamic.and_then(|r| self.reply_grace.remove(r));
        let standby = dynamic.filter(|a| self.on_standby(a));
        let result=self.write(|db, now| {
            if !sleeping && lease.is_some_and(|expires|expires<=now) {return Ok(None);}
            if control::mode(db)?=="frozen" {return Ok(None);}
            if sleeping && control::mode(db)?!="open" {return Ok(None);}
            if let Some(actor)=standby {attention::promote(db,actor,now)?;}
            let next = db
                .query_row(
                    "SELECT o.request_id,o.kind,
                CASE o.kind WHEN 'ask' THEN c.dest ELSE c.sender END
                FROM outbox o JOIN consultations c ON c.id=o.request_id
                WHERE o.state='pending' AND c.expires>?1 AND (NOT ?3 OR o.kind='ask')
                AND NOT EXISTS (SELECT 1 FROM muted m WHERE m.recipient=CASE o.kind WHEN 'ask' THEN c.dest ELSE c.sender END)
                AND (?2 IS NULL OR (CASE o.kind WHEN 'ask' THEN c.dest ELSE c.sender END)=?2)
                ORDER BY (?4 AND o.kind='reply'), o.rowid LIMIT 1",
                    params![now, recipient,sleeping,native],
                    |r| {
                        Ok(Notice {
                            request_id: r.get(0)?,
                            kind: r.get(1)?,
                            recipient: r.get(2)?,
                        })
                    },
                )
                .optional()?;
            if let Some(n) = &next && n.kind == "reply" && dynamic.is_some() {
                let since = grace.take()
                    .filter(|(id, _)| *id == n.request_id)
                    .map(|(_, t)| t)
                    .unwrap_or_else(std::time::Instant::now);
                // Keep the timer through the native adapter's two polls.
                grace = Some((n.request_id.clone(), since));
                if since.elapsed() < Duration::from_secs(3) {
                    return Ok(None);
                }
            } else {
                grace = None;
            }
            if let Some(n) = &next && reserve(n) {
                grace = None;
                db.execute(
                    "UPDATE outbox SET state='uncertain'
                    WHERE request_id=? AND kind=?",
                    params![n.request_id, n.kind],
                )?;
                if n.kind == "reply" && let Some(extra) = batch {
                    // Bound native command lines, including on Windows.
                    let mut q = db.prepare("UPDATE outbox SET state='uncertain' WHERE rowid IN (
                        SELECT o.rowid FROM outbox o JOIN consultations c ON o.request_id=c.id
                        WHERE o.kind='reply' AND o.state='pending' AND c.sender=? AND c.answer IS NOT NULL
                        AND c.expires>? ORDER BY o.rowid LIMIT 15) RETURNING request_id")?;
                    for id in q.query_map(params![n.recipient, now], |row| row.get(0))? {
                        extra.push(Notice { request_id: id?, ..n.clone() });
                    }
                }
            }
            Ok(next)
        });
        if let (Some(actor), Some(pair)) = (dynamic, grace) {
            if self.reply_grace.len() >= 1024 {
                self.reply_grace
                    .retain(|_, (_, t)| t.elapsed().as_secs() < 60);
            }
            self.reply_grace.insert(actor.to_owned(), pair);
        }
        result
    }
}
