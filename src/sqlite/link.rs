//! Static session ownership. Transfer IDs are stable across connection loss.
use super::{Result, Store, StoreError};
use crate::{Error, LIFETIME, body};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Transfer {
    pub id: String,
    pub from: String,
    pub to: String,
    pub expires: i64,
    pub text: String,
    pub kind: String,
}

impl<F: Fn() -> i64> Store<F> {
    pub fn bind_pair(&mut self, local: &str, peer: &str) -> Result<()> {
        self.participants(local)?;
        if !self.sessions.contains(peer) {
            return Err(Error::UnknownSession.into());
        }
        if local == peer || self.sessions.len() != 2 {
            return Err(StoreError::Conflict);
        }
        self.bind_routes(
            local,
            &BTreeMap::from([
                (local.to_owned(), local.to_owned()),
                (peer.to_owned(), peer.to_owned()),
            ]),
        )
    }

    /// Never silently move a persisted session or this database to another node.
    pub fn bind_routes(&mut self, node: &str, owners: &BTreeMap<String, String>) -> Result<()> {
        self.bind_profile(node, owners, &Default::default())
    }

    /// Never silently move a persisted session or this database to another node.
    pub fn bind_profile(
        &mut self,
        node: &str,
        owners: &BTreeMap<String, String>,
        retired: &std::collections::BTreeSet<String>,
    ) -> Result<()> {
        if retired.contains(node) || owners.values().any(|o| retired.contains(o)) {
            return Err(StoreError::Conflict);
        }
        let local = owners
            .iter()
            .filter(|(_, owner)| *owner == node)
            .map(|(name, _)| name.clone())
            .collect::<std::collections::BTreeSet<_>>();
        if node.is_empty() || owners.keys().ne(self.sessions.iter()) {
            return Err(StoreError::Conflict);
        }
        self.write(|db, _| {
            db.execute("INSERT OR IGNORE INTO binding VALUES(1,?,'')", [node])?;
            let (old, peer): (String, String) =
                db.query_row("SELECT local,peer FROM binding", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            // Older pair databases kept the two mailbox names in binding.
            let legacy_changed = !peer.is_empty()
                && (owners.get(&peer) != Some(&peer) || owners.get(&old) != Some(&old));
            if old != node || legacy_changed {
                return Err(StoreError::Conflict);
            }
            let mut previous = db.prepare("SELECT session,node FROM ownership")?;
            let rows =
                previous.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows {
                let (session, owner) = row?;
                if owners.get(&session) != Some(&owner)
                    && !((retired.contains(&owner)
                        || (owner == node && retired.contains(&session)))
                        && !owners.contains_key(&session))
                {
                    return Err(StoreError::Conflict);
                }
            }
            for (session, owner) in owners {
                db.execute(
                    "INSERT OR IGNORE INTO ownership VALUES(?,?)",
                    [session, owner],
                )?;
            }
            Ok(())
        })?;
        self.directory.owners = owners.clone();
        self.local = local;
        self.directory.node = Some(node.to_owned());
        Ok(())
    }

    /// Advance the retry time before I/O so a lost response cannot starve other IDs.
    pub fn next_transfer(&mut self) -> Result<Option<Transfer>> {
        self.write(|db, now| {
            if super::control::mode(db)?=="frozen" {return Ok(None);}
            let next = db
                .query_row(
                    "SELECT id,kind,expires,CASE kind WHEN 'ask' THEN body WHEN 'receipt' THEN '' ELSE answer END, sender,dest
                 FROM transfers JOIN consultations ON id=request_id
                 WHERE delivered=0 AND retry_at<=? AND expires>?
                 ORDER BY retry_at,transfers.rowid LIMIT 1",
                    [now, now],
                    |r| {
                        let kind:String=r.get(1)?;
                        let (from,to)=if kind=="ask" {(4,5)}else{(5,4)};
                        Ok(Transfer {
                            id: r.get(0)?,
                            kind,
                            expires: r.get(2)?,
                            text: r.get(3)?,
                            from: r.get(from)?,
                            to: r.get(to)?,
                        })
                    },
                )
                .optional()?;
            if let Some(t) = &next {
                db.execute(
                    "UPDATE transfers SET retry_at=?,attempts=attempts+1,last_error='unconfirmed' WHERE request_id=? AND kind=?",
                    params![now.saturating_add(2), t.id, t.kind],
                )?;
            }
            Ok(next)
        })
    }

    pub fn transfer_failure(&mut self, t: &Transfer, reason: &str) -> Result<()> {
        self.write(|db, _| {
            db.execute(
                "UPDATE transfers SET last_error=? WHERE request_id=? AND kind=? AND delivered=0",
                params![reason, t.id, t.kind],
            )?;
            Ok(())
        })
    }

    pub fn acknowledge(&mut self, t: &Transfer) -> Result<()> {
        self.write(|db, _| {
            db.execute(
                "UPDATE transfers SET delivered=1,last_error=NULL WHERE request_id=? AND kind=?",
                params![t.id, t.kind],
            )?;
            Ok(())
        })
    }

    /// A matching replay succeeds without touching the answer or notice state.
    pub fn receive(&mut self, t: &Transfer) -> Result<()> {
        self.receive_tracked(t).map(|_| ())
    }

    /// Receive a cluster transfer and return `true` only for a newly committed `ask`/`reply`.
    pub fn receive_tracked(&mut self, t: &Transfer) -> Result<bool> {
        self.expire();
        if !self.local.contains(&t.to)
            || self.local.contains(&t.from)
            || !self.sessions.contains(&t.from)
            || t.id.len() != 32
            || !t.id.bytes().all(|c| c.is_ascii_hexdigit())
            || (t.kind != "receipt" && body(&t.text)? != t.text)
        {
            return Err(StoreError::Conflict);
        }
        let is_new = self.write(|db, now| {
            if super::control::mode(db)?=="frozen" {return Err(StoreError::IntakePaused);}
            if t.expires <= now || t.expires > now.saturating_add(LIFETIME.as_secs() as i64) {
                return Err(Error::Unavailable.into());
            }
            if t.kind=="receipt" {
                if !t.text.is_empty() || db.execute(
                    "UPDATE transfers SET fetched=1 WHERE kind='ask' AND request_id=?1
                     AND EXISTS(SELECT 1 FROM consultations WHERE id=?1 AND sender=?2 AND dest=?3 AND expires=?4)",
                     params![t.id,t.to,t.from,t.expires])?!=1 {return Err(StoreError::Conflict);}
                return Ok(false);
            }
            let inserted = match t.kind.as_str() {
                "ask" => db.execute(
                    "INSERT INTO consultations(id,sender,dest,body,expires)
                    VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                    params![t.id, t.from, t.to, t.text, t.expires],
                )?,
                "reply" => db.execute(
                    "UPDATE consultations SET answer=?
                    WHERE id=? AND sender=? AND dest=? AND expires=? AND answer IS NULL",
                    params![t.text, t.id, t.to, t.from, t.expires],
                )?,
                _ => return Err(StoreError::Conflict),
            };
            if inserted == 0 {
                let same = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM consultations WHERE id=?1 AND expires=?2 AND
                       ((?3='ask' AND sender=?4 AND dest=?5 AND body=?6) OR
                        (?3='reply' AND dest=?4 AND sender=?5 AND answer=?6)))",
                    params![t.id, t.expires, t.kind, t.from, t.to, t.text],
                    |r| r.get::<_, bool>(0),
                )?;
                if !same {
                    return Err(StoreError::Conflict);
                }
                Ok(false)
            } else {
                db.execute(
                    "INSERT INTO outbox(request_id,kind) VALUES(?,?)",
                    params![t.id, t.kind],
                )?;
                Ok(true)
            }
        })?;
        if is_new {
            self.push_activity(
                &t.id,
                &t.from,
                &t.to,
                &t.kind,
                (t.kind == "reply").then_some(100),
            );
        }
        Ok(is_new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receive_tracked_distinguishes_new_duplicate_and_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sqlite3");
        let mut store = Store::open(&path, ["alpha", "beta"], || 1000).unwrap();
        store.bind_pair("beta", "alpha").unwrap();

        let ask = Transfer {
            id: "0123456789abcdef0123456789abcdef".into(),
            from: "alpha".into(),
            to: "beta".into(),
            expires: 2000,
            text: "hello".into(),
            kind: "ask".into(),
        };
        assert!(store.receive_tracked(&ask).unwrap());
        assert!(!store.receive_tracked(&ask).unwrap());

        let mut sender =
            Store::open(dir.path().join("s.sqlite3"), ["alpha", "beta"], || 1000).unwrap();
        sender.bind_pair("alpha", "beta").unwrap();
        let req_id = sender.ask("alpha", "beta", "ping", None).unwrap();
        let receipt = Transfer {
            id: req_id,
            from: "beta".into(),
            to: "alpha".into(),
            expires: 1000 + LIFETIME.as_secs() as i64,
            text: String::new(),
            kind: "receipt".into(),
        };
        assert!(!sender.receive_tracked(&receipt).unwrap());

        let reply = Transfer {
            id: ask.id.clone(),
            from: "alpha".into(),
            to: "beta".into(),
            expires: 2000,
            text: "world".into(),
            kind: "reply".into(),
        };
        let _ = store.ask("beta", "alpha", "q2", Some("k2")).unwrap();
        assert!(!store.receive_tracked(&reply).unwrap_or(false));
    }
}
