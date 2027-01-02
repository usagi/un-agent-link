//! Notification submission is a separate side effect from mailbox storage.
//! An adapter receives routing metadata only. It must never retry internally.
use super::{Notice, Result, Store};
use rusqlite::params;

#[derive(Debug, PartialEq, Eq)]
pub enum Submission {
    /// Positive confirmation of queue insertion, not a read receipt.
    Accepted,
    /// Proof that no submission occurred. Never use this for a timeout.
    NotSubmitted,
    /// Including a lost response after a possible external side effect.
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Dispatch {
    Idle,
    Queued,
    Deferred,
    Uncertain,
    AlreadyFetched,
}

#[derive(Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct Drain {
    pub unanswered: u64,
    pub unread_replies: u64,
    pub outstanding_transfers: u64,
    pub uncertain: u64,
}

impl<F: Fn() -> i64> Store<F> {
    /// One attempt per call. Commit the reservation *before* invoking the
    /// adapter, without keeping an SQLite writer lock during external I/O.
    pub fn dispatch_one(&mut self, submit: impl FnOnce(&Notice) -> Submission) -> Result<Dispatch> {
        let notice = self.claim()?;
        self.submit_reserved(notice, submit)
    }

    pub fn dispatch_for(
        &mut self,
        recipient: &str,
        submit: impl FnOnce(&Notice) -> Submission,
    ) -> Result<Dispatch> {
        let notice = self.claim_for(recipient)?;
        self.submit_reserved(notice, submit)
    }

    fn submit_reserved(
        &mut self,
        notice: Option<Notice>,
        submit: impl FnOnce(&Notice) -> Submission,
    ) -> Result<Dispatch> {
        let Some(notice) = notice else {
            return Ok(Dispatch::Idle);
        };
        self.complete_notice(&notice, submit(&notice))
    }

    /// Finish a committed reservation after asynchronous adapter I/O.
    pub fn complete_notice(&mut self, notice: &Notice, result: Submission) -> Result<Dispatch> {
        self.complete_batch(std::slice::from_ref(notice), result)
    }

    pub fn complete_batch(&mut self, notices: &[Notice], result: Submission) -> Result<Dispatch> {
        let (state, outcome) = match result {
            Submission::Accepted => ("queued", Dispatch::Queued),
            Submission::NotSubmitted => ("pending", Dispatch::Deferred),
            Submission::Unknown => ("uncertain", Dispatch::Uncertain),
        };
        if self.finish_batch(notices, state)? {
            Ok(outcome)
        } else {
            Ok(Dispatch::AlreadyFetched)
        }
    }

    /// Late delivery acknowledgements must not undo a fetch.
    pub fn mark_queued(&mut self, notice: &Notice) -> Result<bool> {
        self.finish_notice(notice, "queued")
    }

    /// A fast client may acknowledge after the monitor flush but before
    /// confirmation. Keep the stronger receipt without claiming a second wake.
    pub fn confirm_monitor(&mut self, notice: &Notice) -> Result<bool> {
        if self.mark_queued(notice)? {
            return Ok(true);
        }
        Ok(self
            .db
            .prepare(
                "SELECT 1 FROM outbox o JOIN consultations c ON c.id=o.request_id
            WHERE o.request_id=? AND o.kind=? AND o.state='fetched'
            AND CASE o.kind WHEN 'ask' THEN c.dest ELSE c.sender END=?",
            )?
            .exists(params![notice.request_id, notice.kind, notice.recipient])?)
    }

    fn finish_notice(&mut self, notice: &Notice, state: &str) -> Result<bool> {
        self.finish_batch(std::slice::from_ref(notice), state)
    }

    fn finish_batch(&mut self, notices: &[Notice], state: &str) -> Result<bool> {
        let trace = self.attention && state == "queued";
        self.write(|db, now| {
            let mut changed = false;
            for notice in notices {
                let updated = db.execute(
                    "UPDATE outbox SET state=?1
                 WHERE request_id=?2 AND kind=?3 AND state='uncertain'
                   AND EXISTS(SELECT 1 FROM consultations WHERE id=?2
                     AND CASE ?3 WHEN 'ask' THEN dest ELSE sender END=?4)",
                    params![state, notice.request_id, notice.kind, notice.recipient],
                )? == 1;
                changed |= updated;
                if updated && trace && notice.kind == "ask" {
                    db.execute(
                        "INSERT INTO attention.ask_timing(id,queued) VALUES(?,?)
                     ON CONFLICT(id) DO UPDATE SET queued=excluded.queued",
                        params![notice.request_id, now],
                    )?;
                }
            }
            Ok(changed)
        })
    }

    /// Node-local operator snapshot. Unknown external outcomes block cutover
    /// even after expiry. The caller must fence intake and workers separately.
    pub fn drain_status(&mut self) -> Result<Drain> {
        self.write(snapshot)
    }
}
pub(super) fn snapshot(db: &rusqlite::Connection, now: i64) -> Result<Drain> {
    Ok(db.query_row(
        "SELECT
                 (SELECT count(*) FROM consultations WHERE expires>?1 AND answer IS NULL),
                 (SELECT count(*) FROM outbox JOIN consultations ON id=request_id
                  WHERE expires>?1 AND kind='reply' AND state!='fetched'),
                 (SELECT count(*) FROM transfers JOIN consultations ON id=request_id
                  WHERE expires>?1 AND delivered=0),
                 (SELECT count(*) FROM outbox WHERE state='uncertain')",
        [now],
        |row| {
            Ok(Drain {
                unanswered: row.get(0)?,
                unread_replies: row.get(1)?,
                outstanding_transfers: row.get(2)?,
                uncertain: row.get(3)?,
            })
        },
    )?)
}

impl<F: Fn() -> i64> Store<F> {
    /// Recheck at the point of use. Queued notifications never create new
    /// wake tickets on startup, and a receipt or an operator pause cancels one.
    pub fn wake_allowed(&mut self, n: &Notice) -> Result<bool> {
        self.notice_current(n, "queued", 15)
    }
    pub fn native_wake_allowed(&mut self, notice: &Notice, target: &str) -> Result<bool> {
        if !self.wake_allowed(notice)? {
            return Ok(false);
        }
        let actor = &notice.recipient;
        let current = if self.local.contains(actor) {
            self.local_target(actor)
        } else {
            self.directory.standby_native.get(actor).map(String::as_str)
        };
        Ok(current == Some(target))
    }

    pub fn reservation_current(&mut self, n: &Notice) -> Result<bool> {
        self.notice_current(n, "uncertain", 0)
    }
    fn notice_current(&mut self, n: &Notice, state: &str, margin: i64) -> Result<bool> {
        self.expire();
        if !self.local.contains(&n.recipient)
            && !(n.kind == "ask"
                && self.directory.standby_native.contains_key(&n.recipient)
                && self.on_standby(&n.recipient))
        {
            return Ok(false);
        }
        self.write(|db, now| {
            if super::control::mode(db)? == "frozen"
                || (margin > 0 && super::control::mode(db)? != "open")
            {
                return Ok(false);
            }
            Ok(db
                .prepare(
                    "SELECT 1 FROM outbox o JOIN consultations c ON c.id=o.request_id
                 WHERE o.request_id=?1 AND o.kind=?2 AND o.state=?5 AND c.expires>?4
                   AND ((o.kind='ask' AND c.dest=?3 AND c.answer IS NULL)
                     OR (o.kind='reply' AND c.sender=?3 AND c.answer IS NOT NULL))
                   AND NOT EXISTS (SELECT 1 FROM muted WHERE recipient=?3)",
                )?
                .exists(params![
                    n.request_id,
                    n.kind,
                    n.recipient,
                    now + margin,
                    state
                ])?)
        })
    }
}
