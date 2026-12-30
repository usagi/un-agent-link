//! Signed local IPC front end for migrated nodes. Only the v2 store originates
//! transfers. The local view owns notice claims and fetches, never network retries.
use super::*;
use crate::v2::{
    runtime::V2DaemonRuntime,
    store::{AskRetryRequest, RetryOutcome, V2StoreError},
};
use std::sync::Arc;
use un_agent_link_protocol::{
    DeliveryMode,
    crypto::{random_bytes, sha256},
    identity::{MailboxId, NodeName, RequestId, to_lower_hex},
    payloads::SessionClaimV2,
};

pub type ProjectedHook = (&'static str, String, String, String);

// Only the dedicated projection DB uses this column as a source-scoped
// identity. Real retry keys are stored exclusively in the v2 engine.
fn projection_id(
    db: &Connection,
    asker: &str,
    wire: &str,
    sender: &str,
    transfer: &[u8],
    expires: i64,
) -> Result<(String, String)> {
    let key = format!("v2:{asker}:{wire}:{}:{expires}", to_lower_hex(transfer));
    if let Some(id) = db
        .query_row(
            "SELECT id FROM consultations WHERE sender=? AND retry_key=?",
            params![sender, key],
            |r| r.get(0),
        )
        .optional()?
    {
        return Ok((id, key));
    }
    // Keep the original local id and all notice receipts on extension.
    // A reused wire id with a different transfer is still a new generation.
    let prefix = format!("v2:{asker}:{wire}:{}:", to_lower_hex(transfer));
    if let Some(id) = db
        .query_row(
            "SELECT id FROM consultations WHERE sender=?1 AND retry_key=?2||expires
         AND expires<?3 AND answer IS NULL",
            params![sender, prefix, expires],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        db.execute(
            "UPDATE consultations SET expires=?,retry_key=? WHERE id=?",
            params![expires, key, id],
        )?;
        return Ok((id, key));
    }
    let occupied = db
        .query_row(
            "SELECT sender,retry_key,expires FROM consultations WHERE id=?",
            [wire],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        )
        .optional()?;
    if let Some((old, k, prior_expiry)) = occupied
        && (old != sender || k.is_some() || expires != prior_expiry)
    {
        return Ok((
            to_lower_hex(&random_bytes::<16>().map_err(|_| StoreError::Corrupt)?),
            key,
        ));
    }
    Ok((wire.to_owned(), key))
}

fn address(node: &str, id: &str) -> String {
    match id.strip_prefix('~') {
        Some(s) => format!("~{node}/{s}"),
        None => format!("{node}-{id}"),
    }
}
// Local leases are ordered by address. Advancing only their deadlines is
// covered by periodic Info publication (30s for a 90s lease). A notification
// would also trigger a wildcard discovery query for every MCP heartbeat.
fn needs_announcement(old: &[SessionClaimV2], new: &[SessionClaimV2], now: u64) -> bool {
    old.len() != new.len()
        || old.iter().zip(new).any(|(a, b)| {
            a.mailbox_id != b.mailbox_id
                || a.banner != b.banner
                || a.delivery_mode != b.delivery_mode
                || b.expires_at < a.expires_at
                || a.expires_at <= now
        })
}

fn mailbox(node: &str, addr: &str) -> Result<MailboxId> {
    let id = if let Some((owner, app, key)) = directory::parse_session(addr) {
        if owner != node {
            return Err(StoreError::Conflict);
        }
        format!("~{app}/{key}")
    } else {
        addr.strip_prefix(&format!("{node}-"))
            .ok_or(StoreError::Conflict)?
            .to_owned()
    };
    MailboxId::parse(&id).map_err(|_| StoreError::Conflict)
}

impl<F: Fn() -> i64> Store<F> {
    pub fn uses_v2(&self) -> bool {
        self.bridge.is_some()
    }
    pub fn take_projected_hooks(&mut self, limit: usize) -> Vec<ProjectedHook> {
        self.projected_hooks
            .drain(..limit.min(self.projected_hooks.len()))
            .collect()
    }
    pub fn attach_v2(&mut self, rt: Arc<V2DaemonRuntime>) -> Result<()> {
        let fixed = rt
            .local_mailboxes
            .read()
            .map_err(|_| StoreError::Conflict)?
            .iter()
            .map(|s| address(self.node_name(), s))
            .collect::<BTreeSet<_>>();
        if self.local != fixed
            || rt
                .store
                .lock()
                .map_err(|_| StoreError::Conflict)?
                .local_node()
                .as_str()
                != self.node_name()
        {
            return Err(StoreError::Conflict);
        }
        let identity = rt.identity.read().map_err(|_| StoreError::Conflict)?;
        self.set_local_capabilities(
            identity.tags.clone(),
            Some(identity.node_description.clone()),
        );
        drop(identity);
        self.bridge = Some(rt);
        if self.attention {
            let mut stmt = self
                .db
                .prepare("SELECT address,banner,last_seen FROM attention.standby")?;
            for row in stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get::<_, String>(1)?, r.get::<_, u64>(2)?),
                ))
            })? {
                let (addr, entry) = row?;
                if directory::owner(&addr) != Some(self.node_name())
                    || !directory::valid_role(&entry.0)
                    || self.directory.standby.len() >= 32
                {
                    return Err(StoreError::Corrupt);
                }
                self.directory.standby.insert(addr, entry);
            }
            let mut query = self
                .db
                .prepare("SELECT address,target FROM attention.standby_native")?;
            for row in
                query.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            {
                let (addr, tid) = row?;
                if !self.on_standby(&addr)
                    || !self.owns_ipc_reservation(&addr, &format!("tid:{tid}"))?
                {
                    return Err(StoreError::Corrupt);
                }
                self.directory.standby_native.insert(addr, tid);
            }
            self.publish_standby(true)?;
        }
        Ok(())
    }

    fn publish_standby(&self, announce: bool) -> Result<()> {
        let rt = self.bridge.as_ref().ok_or(Error::Unavailable)?;
        let entries = self
            .directory
            .standby
            .iter()
            .filter(|(a, _)| directory::owner(a) == Some(self.node_name()))
            .map(|(a, (b, t))| {
                Ok((
                    mailbox(self.node_name(), a)?,
                    b[..b.floor_char_boundary(128)].to_owned(),
                    *t,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        *rt.standby.write().map_err(|_| StoreError::Conflict)? = entries;
        if announce {
            rt.info_changed.notify_one();
        }
        Ok(())
    }

    pub fn pinned_registration(&self, base: &str, id: &str) -> bool {
        let node = self.node_name();
        let app = base.strip_prefix(&format!("{node}-")).unwrap_or(base);
        self.on_standby(&format!("~{node}/{app}/{id}"))
    }

    pub fn on_standby(&self, address: &str) -> bool {
        self.directory.standby.contains_key(address)
    }

    // Persistent provenance prevents a stale bulk undo from revoking a later opt-in.
    pub fn standby_revision(&self, address: &str) -> Result<(String, String)> {
        if !self.attention || !self.uses_v2() {
            return Err(Error::Unavailable.into());
        }
        Ok(self
            .db
            .query_row(
                "SELECT revision,batch FROM attention.standby_source WHERE address=?",
                [address],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or_default())
    }

    pub fn standby_batch(
        &mut self,
        batch: &str,
        entries: &[(String, String, u64, Option<String>)],
        undo: bool,
    ) -> Result<usize> {
        if !self.attention
            || !self.uses_v2()
            || self.current_mode()? != "open"
            || batch.len() != 64
            || !batch.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(StoreError::Conflict);
        }
        let node = self.node_name().to_owned();
        let rev = to_lower_hex(&random_bytes::<16>().map_err(|_| StoreError::Conflict)?);
        let tx = self.db.transaction()?;
        let mut changes = Vec::new();
        if undo {
            let mut stmt =
                tx.prepare("SELECT address FROM attention.standby_source WHERE batch=?")?;
            for row in stmt.query_map([batch], |r| r.get::<_, String>(0))? {
                changes.push((row?, String::new(), 0, None));
            }
            drop(stmt);
            for (a, _, _, _) in &changes {
                tx.execute("DELETE FROM attention.standby_native WHERE address=?", [a])?;
                tx.execute("DELETE FROM attention.standby WHERE address=?", [a])?;
                tx.execute("DELETE FROM attention.deferred WHERE actor=?", [a])?;
                tx.execute(
                    "UPDATE attention.standby_source SET revision=?,batch='' WHERE address=?",
                    params![rev, a],
                )?;
            }
        } else {
            let count: usize =
                tx.query_row("SELECT count(*) FROM attention.standby", [], |r| r.get(0))?;
            if count + entries.len() > 32 {
                return Err(StoreError::Conflict);
            }
            for (a, b, t, target) in entries {
                if let Some(tid) = target {
                    tx.execute(
                        "INSERT INTO attention.standby_native VALUES(?,?)",
                        params![a, tid],
                    )?;
                }
                if directory::owner(a) != Some(&node) || !directory::valid_role(b) {
                    return Err(StoreError::Conflict);
                }
                tx.execute(
                    "INSERT INTO attention.standby VALUES(?,?,?)",
                    params![a, b, t],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO attention.standby_source VALUES(?,?,?)",
                    params![a, rev, batch],
                )?;
            }
            changes.extend_from_slice(entries);
        }
        tx.commit()?;
        let count = changes.len();
        for (a, b, t, target) in changes {
            if let Some(tid) = target {
                self.directory.standby_native.insert(a.clone(), tid);
            }
            if undo {
                self.directory.standby.remove(&a);
                self.directory.standby_native.remove(&a);
            } else {
                self.directory.standby.insert(a, (b, t));
            }
        }
        self.publish_standby(true)?;
        Ok(count)
    }
    pub fn set_standby(&mut self, address: &str, banner: Option<&str>) -> Result<()> {
        if !self.attention
            || !self.uses_v2()
            || !self.local.contains(address)
            || directory::owner(address) != Some(self.node_name())
            || self.current_mode()? != "open"
        {
            return Err(Error::Unavailable.into());
        }
        let rev = to_lower_hex(&random_bytes::<16>().map_err(|_| StoreError::Conflict)?);
        if let Some(b) = banner {
            if !directory::valid_role(b)
                || (!self.on_standby(address)
                    && self
                        .directory
                        .standby
                        .keys()
                        .filter(|a| directory::owner(a) == Some(self.node_name()))
                        .count()
                        >= 32)
            {
                return Err(StoreError::Conflict);
            }
            let now = (self.clock)() as u64;
            let tx = self.db.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO attention.standby_source VALUES(?,?,'manual')",
                params![address, rev],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO attention.standby VALUES(?,?,?)",
                params![address, b, now],
            )?;
            tx.commit()?;
            self.directory
                .standby
                .insert(address.into(), (b.into(), now));
        } else {
            let tx = self.db.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO attention.standby_source VALUES(?,?,'withdrawn')",
                params![address, rev],
            )?;
            tx.execute(
                "DELETE FROM attention.standby_native WHERE address=?",
                [address],
            )?;
            tx.execute("DELETE FROM attention.standby WHERE address=?", [address])?;
            tx.execute("DELETE FROM attention.deferred WHERE actor=?", [address])?;
            tx.commit()?;
            self.directory.standby.remove(address);
            self.directory.standby_native.remove(address);
        }
        self.publish_standby(true)
    }
    pub fn touch_standby(&mut self, address: &str) -> Result<()> {
        // Persist at most once per minute. Ordinary heartbeats must not
        // trigger a wildcard discovery query or a full directory broadcast.
        let now = (self.clock)() as u64;
        if self
            .directory
            .standby
            .get(address)
            .is_some_and(|(_, t)| now >= t.saturating_add(60))
            && self.current_mode()? == "open"
        {
            self.db.execute(
                "UPDATE attention.standby SET last_seen=? WHERE address=?",
                params![now, address],
            )?;
            if let Some((_, t)) = self.directory.standby.get_mut(address) {
                *t = now;
            }
            self.publish_standby(false)?;
        }
        Ok(())
    }

    pub(crate) fn standby_rows(&self) -> Vec<serde_json::Value> {
        let now = (self.clock)();
        self.directory.standby.iter().map(|(address,(banner,seen))| {
            let live=self.directory.leases.get(address).is_some_and(|end|*end>now);
            let reachability=if live {self.delivery_label(address)}else{"sleeping".to_owned()};
            serde_json::json!({"address":address,"banner":banner,"last_seen":seen,"reachability":reachability})
        }).collect()
    }
    pub fn publish_ipc(&mut self) -> Result<()> {
        let Some(rt) = self.bridge.clone() else {
            return Ok(());
        };
        let mut labels = Vec::new();
        let mut claims = Vec::new();
        for lease in self
            .local_leases()
            .into_iter()
            .filter(|l| l.address.starts_with('~'))
        {
            let mailbox_id = mailbox(self.node_name(), &lease.address)?;
            labels.push(
                self.directory
                    .session_tags
                    .get(&lease.address)
                    .cloned()
                    .unwrap_or_default(),
            );
            let mut banner = lease.role.unwrap_or_default();
            banner.truncate(banner.floor_char_boundary(128));
            claims.push(SessionClaimV2 {
                mailbox_id,
                banner,
                expires_at: lease.expires as u64,
                delivery_mode: if lease.delivery.as_deref() == Some("auto") {
                    DeliveryMode::Auto
                } else {
                    DeliveryMode::InboxOnly
                },
            });
        }
        let mut current = rt.ipc_sessions.write().map_err(|_| StoreError::Conflict)?;
        let announce =
            current.1 != labels || needs_announcement(&current.0, &claims, (self.clock)() as u64);
        *current = (claims, labels);
        drop(current);
        if announce {
            rt.info_changed.notify_one();
        }
        Ok(())
    }

    pub fn owns_ipc_reservation(&self, address: &str, scope: &str) -> Result<bool> {
        let Some(rt) = self.bridge.as_ref() else {
            return Ok(false);
        };
        let id = mailbox(self.node_name(), address)?;
        let digest = sha256(format!("un-agent-link:ipc:v2:{address}:{scope}").as_bytes());
        let s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        Ok(s.resume_mailbox(&digest)
            .map_err(|_| StoreError::Corrupt)?
            .as_ref()
            == Some(&id))
    }

    pub(super) fn reserve_ipc(&self, address: &str, scope: &str, saved: bool) -> Result<()> {
        let Some(rt) = &self.bridge else {
            return Ok(());
        };
        let id = mailbox(self.node_name(), address)?;
        let digest = sha256(format!("un-agent-link:ipc:v2:{address}:{scope}").as_bytes());
        let s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        if saved {
            // Only a matching persisted registration may claim a legacy lease.
            let old = sha256(format!("un-agent-link:ipc:v1:{address}").as_bytes());
            s.db.execute(
                "UPDATE mailbox_history SET resume_digest=? WHERE mailbox=? AND resume_digest=?",
                params![digest, id.as_str(), old],
            )?;
        }
        if s.resume_mailbox(&digest)
            .map_err(|_| StoreError::Corrupt)?
            .as_ref()
            != Some(&id)
            && !s
                .reserve_mailbox(&id, Some(&digest))
                .map_err(|_| StoreError::Conflict)?
        {
            return Err(StoreError::Conflict);
        }
        Ok(())
    }

    pub fn refresh_ipc(&mut self) -> Result<()> {
        let Some(rt) = self.bridge.clone() else {
            return Ok(());
        };
        self.publish_ipc()?;
        let now = (self.clock)() as u64;
        let mut stale = self.cluster_nodes();
        stale.remove(self.node_name());
        let local_node = self.node_name().to_owned();
        self.directory
            .standby
            .retain(|a, _| directory::owner(a) == Some(&local_node));
        for (node, snap, labels) in rt.verified_snapshots(now) {
            for (id, b, t) in snap.standby {
                let addr = address(node.as_str(), id.as_str());
                if directory::owner(&addr) == Some(node.as_str()) && node.as_str() != local_node {
                    self.directory.standby.insert(addr, (b, t));
                }
            }
            let n = node.as_str();
            let boxes = snap
                .fixed_mailboxes
                .iter()
                .map(|b| address(n, b.as_str()))
                .collect();
            let leases = snap
                .active_sessions
                .into_iter()
                .map(|c| directory::Lease {
                    address: address(n, c.mailbox_id.as_str()),
                    expires: c.expires_at as i64,
                    role: Some(
                        c.banner
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(directory::MAX_ROLE_CHARS)
                            .collect::<String>(),
                    )
                    .filter(|s| !s.trim().is_empty()),
                    delivery: Some(
                        if c.delivery_mode == DeliveryMode::Auto {
                            "auto"
                        } else {
                            "inbox_only"
                        }
                        .to_string(),
                    ),
                })
                .collect();
            if self
                .discover_cluster_with_caps(
                    n,
                    boxes,
                    leases,
                    snap.tags,
                    Some(snap.node_description),
                )
                .is_ok()
            {
                for (mb, tags) in labels {
                    self.directory.session_tags.insert(address(n, &mb), tags);
                }
                stale.remove(n);
            }
        }
        for n in stale.keys() {
            self.drop_cluster_peer(n);
        }
        self.project(&rt)
    }

    // Mirror live and registered sleeping mailboxes. An already claimed notice is never reset,
    // including after an unclean shutdown or a replayed request.
    fn project(&mut self, rt: &V2DaemonRuntime) -> Result<()> {
        let now = (self.clock)();
        let local = self.node_name().to_owned();
        let s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let mut query=s.db.prepare("SELECT asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,body_utf8,expires_at,answer_utf8,ask_transfer_id,created_at,answered_at FROM consultations WHERE expires_at>? AND state IN ('open','answered') ORDER BY created_at,request_id")?;
        let mut rows = query.query([now])?;
        let tx = self.db.transaction()?;
        tx.execute("DELETE FROM projected_times WHERE NOT EXISTS(SELECT 1 FROM consultations WHERE id=projected_times.id AND expires>?)",[now])?;
        // Match the original transfer, even if another sender reused the wire ID.
        let mut cancelled=s.db.prepare("SELECT asker_node,request_id,ask_transfer_id,from_mailbox_id,expires_at FROM consultations WHERE state='cancelled'")?;
        let mut closed = cancelled.query([])?;
        while let Some(row) = closed.next()? {
            let asker: String = row.get(0)?;
            let sender = address(&asker, &row.get::<_, String>(3)?);
            let key = format!(
                "v2:{asker}:{}:{}:{}",
                row.get::<_, String>(1)?,
                to_lower_hex(&row.get::<_, Vec<u8>>(2)?),
                un_agent_link_protocol::UNTIL_CLOSED
            );
            tx.execute(
                // Negative closure time keeps cancellation distinct from expiry in the legacy journal.
                "UPDATE consultations SET expires=-? WHERE sender=? AND retry_key=? AND expires>0",
                params![row.get::<_, i64>(4)?, sender, key],
            )?;
        }
        let mut hooks = Vec::new();
        let mut overflow = false;
        let mut enqueue = |event| {
            if self.projected_hooks.len() + hooks.len() < 1024 {
                hooks.push(event);
            } else {
                overflow = true;
            }
        };
        while let Some(r) = rows.next()? {
            let asker: String = r.get(0)?;
            let id: String = r.get(1)?;
            let target: String = r.get(2)?;
            let sender = address(&asker, &r.get::<_, String>(3)?);
            let dest = address(&target, &r.get::<_, String>(4)?);
            let live = self.local.contains(&dest);
            let inbound = target == local && (live || self.directory.standby.contains_key(&dest));
            let outbound = asker == local && self.local.contains(&sender);
            if !inbound && !outbound {
                continue;
            }
            let answer: Option<String> = r.get(7)?;
            let expires: i64 = r.get(6)?;
            let body: String = r.get(5)?;
            if sender == dest {
                continue;
            }
            let (id, key) =
                projection_id(&tx, &asker, &id, &sender, &r.get::<_, Vec<u8>>(8)?, expires)?;
            tx.execute(
                "INSERT OR IGNORE INTO projected_times(id,created) VALUES(?,?)",
                params![id, r.get::<_, i64>(9)?],
            )?;
            let inserted=tx.execute("INSERT INTO consultations(id,sender,dest,body,expires,answer,retry_key) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",params![id,sender,dest,body,expires,answer,key])?;
            let matches: bool = tx.query_row(
                "SELECT sender=? AND dest=? AND body=? AND expires=? FROM consultations WHERE id=?",
                params![sender, dest, body, expires, id],
                |x| x.get(0),
            )?;
            if !matches {
                return Err(StoreError::Conflict);
            }
            if self.attention && inserted > 0 {
                tx.execute(
                    "INSERT INTO attention.ask_timing(id,created) VALUES(?,?)",
                    params![id, r.get::<_, i64>(9)?],
                )?;
            }
            if inserted == 0 {
                tx.execute(
                    "UPDATE consultations SET retry_key=? WHERE id=? AND retry_key IS NULL",
                    params![key, id],
                )?;
            }
            if answer.is_some() {
                let changed = tx.execute(
                    "UPDATE consultations SET answer=? WHERE id=? AND answer IS NULL",
                    params![answer, id],
                )?;
                if self.attention
                    && (inserted > 0 || changed > 0)
                    && expires == un_agent_link_protocol::UNTIL_CLOSED as i64
                {
                    tx.execute(
                        "UPDATE attention.ask_timing SET answered=? WHERE id=?",
                        params![r.get::<_, Option<i64>>(10)?, id],
                    )?;
                }
                tx.execute("UPDATE outbox SET state='fetched' WHERE request_id=? AND kind='ask' AND state!='fetched'",[&id])?;
                if outbound {
                    let first = tx.execute(
                        "INSERT OR IGNORE INTO outbox(request_id,kind) VALUES(?,'reply')",
                        [&id],
                    )?;
                    if first == 1 {
                        enqueue(("reply", id.clone(), dest, sender));
                    }
                }
            } else if inbound {
                let wake = !self.attention
                    || inserted == 0
                    || attention::route(&tx, &dest, &body, &id, expires, now)?;
                if inserted > 0 && !live && wake {
                    tx.execute("DELETE FROM attention.deferred WHERE NOT EXISTS
                       (SELECT 1 FROM consultations WHERE id=deferred.id AND expires>? AND answer IS NULL)",[now])?;
                    tx.execute(
                        "INSERT INTO attention.deferred SELECT ?1,?2,?3
                      WHERE NOT EXISTS(SELECT 1 FROM muted WHERE recipient=?2)",
                        params![id, dest, attention::Intent::classify(&body).label()],
                    )?;
                }
                if inserted > 0 && live && wake {
                    enqueue(("ask", id.clone(), sender, dest));
                }
                tx.execute(
                    "INSERT OR IGNORE INTO outbox(request_id,kind,state) VALUES(?,'ask',?)",
                    params![id, if live && wake { "pending" } else { "muted" }],
                )?;
            }
        }
        tx.commit()?;
        self.projected_hooks.extend(hooks);
        if overflow {
            self.record_adapter_issue("ipc", "hook", "optional hook queue full; check inbox");
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn ask_v2(
        &mut self,
        rt: &V2DaemonRuntime,
        sender: &str,
        dest: &str,
        text: &str,
        key: Option<&str>,
        selected: bool,
        ttl_secs: u64,
    ) -> Result<String> {
        if self.current_mode()? != "open" {
            return Err(StoreError::IntakePaused);
        }
        let n = self.owner_of(dest).ok_or(Error::UnknownSession)?;
        let target = NodeName::parse(n).map_err(|_| StoreError::Conflict)?;
        let from = mailbox(self.node_name(), sender)?;
        let to = mailbox(n, dest)?;
        let rid = RequestId::parse(&to_lower_hex(
            &random_bytes::<16>().map_err(|_| StoreError::Corrupt)?,
        ))
        .map_err(|_| StoreError::Conflict)?;
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM consultations WHERE id=?)",
            [rid.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(StoreError::Conflict);
        }
        let tid = random_bytes().map_err(|_| StoreError::Corrupt)?;
        let now = (self.clock)() as u64;
        if ttl_secs == un_agent_link_protocol::UNTIL_CLOSED
            && n != self.node_name()
            && !rt.supports_durable(&target, now)
            && !key.is_some_and(|k| self.has_retry_key(sender, k))
        {
            return Err(StoreError::Exchange(
                "peer has not advertised durable requests; specify ttl_secs (1..14400) or update the peer",
            ));
        }
        let req = AskRetryRequest {
            profile: "signed-ipc",
            agent: sender,
            retry_key: key,
            request_id: &rid,
            transfer_id: tid,
            target_node: &target,
            from_mailbox_id: &from,
            to_mailbox_id: &to,
            body_utf8: text,
            from_banner: self
                .directory
                .roles
                .get(sender)
                .map(String::as_str)
                .filter(|s| s.len() <= 128),
            ttl_secs,
            now_unix: now,
        };
        let outcome = rt
            .with_mailboxes(now, |s, live| {
                s.create_checked_ask(
                    req,
                    selected && (s.local_node() != &target || live.contains(to.as_str())),
                )
            })
            .map_err(|e| match e {
                V2StoreError::RetryKeyConflict => StoreError::Conflict,
                V2StoreError::InvalidInput("inactive local mailbox") if !selected => {
                    StoreError::SelectionChanged
                }
                _ => StoreError::Rule(Error::Unavailable),
            })?;
        let id = match outcome {
            RetryOutcome::Created { request_id, .. } => {
                if n == self.node_name() {
                    rt.notify_delivery(
                        &to,
                        un_agent_link_protocol::payloads::DeliverKind::Ask,
                        &request_id,
                        &target,
                    );
                }
                request_id
            }
            RetryOutcome::Replayed { request_id, .. } => request_id,
        };
        self.project(rt)?;
        Ok(id.as_str().to_string())
    }

    fn projection_scope(
        &self,
        actor: &str,
        id: &str,
    ) -> Result<(NodeName, RequestId, MailboxId, [u8; 16])> {
        let rt = self.bridge.as_ref().ok_or(Error::Unavailable)?;
        let (sender,dest,key):(String,String,String)=self.db.query_row("SELECT sender,dest,retry_key FROM consultations WHERE id=? AND (dest=? OR sender=?) AND expires>?",params![id,actor,actor,(self.clock)()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?.ok_or(Error::Unavailable)?;
        let mut parts = key.splitn(4, ':');
        if parts.next() != Some("v2") {
            return Err(StoreError::Conflict);
        }
        let asker = NodeName::parse(parts.next().ok_or(StoreError::Conflict)?)
            .map_err(|_| StoreError::Conflict)?;
        let request = RequestId::parse(parts.next().ok_or(StoreError::Conflict)?)
            .map_err(|_| StoreError::Conflict)?;
        let db = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let c = db
            .get_consultation(&asker, &request)
            .map_err(|_| StoreError::Conflict)?
            .ok_or(Error::Unavailable)?;
        let generation = format!("{}:{}", to_lower_hex(&c.ask_transfer_id), c.expires_at);
        if parts.next() != Some(generation.as_str())
            || address(asker.as_str(), c.from_mailbox_id.as_str()) != sender
            || address(c.target_node.as_str(), c.to_mailbox_id.as_str()) != dest
        {
            return Err(StoreError::Conflict);
        }
        Ok((
            asker,
            request,
            mailbox(self.node_name(), actor)?,
            c.ask_transfer_id,
        ))
    }

    // A node-level delivery is not an agent acknowledgement. Bind receipts
    // to this ask generation, independently of changes to its deadline.
    fn ack_id(generation: &[u8; 16]) -> [u8; 16] {
        let mut bytes = b"ual/ack/v2/".to_vec();
        bytes.extend_from_slice(generation);
        sha256(&bytes)[..16].try_into().expect("digest prefix")
    }
    pub(super) fn queue_ack(&self, actor: &str, id: &str) -> Result<()> {
        let Some(rt) = &self.bridge else {
            return Ok(());
        };
        let Some((sender, expires)) = self
            .db
            .query_row(
                "SELECT sender,expires FROM consultations
             WHERE id=? AND dest=? AND expires>? AND answer IS NULL AND sender!='@job'",
                params![id, actor, (self.clock)()],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )
            .optional()?
        else {
            return Ok(());
        };
        let (asker, req, worker, generation) = self.projection_scope(actor, id)?;
        if asker.as_str() == self.node_name() {
            return Ok(());
        }
        let tid = Self::ack_id(&generation);
        let payload = serde_json::json!({
            "from_mailbox_id":worker.as_str(),
            "to_mailbox_id":mailbox(asker.as_str(),&sender)?.as_str(),
            "body_utf8":"",
            "consultation_expires_at":expires
        })
        .to_string();
        let mut db = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let tx = db
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists = tx
            .prepare(
                "SELECT 1 FROM outbox WHERE kind='receipt'
            AND transfer_id=? AND asker_node=? AND request_id=?",
            )?
            .exists(params![tid.as_slice(), asker.as_str(), req.as_str()])?;
        if !exists {
            crate::v2::store::check_outbox_capacity_tx(&tx, payload.len() as u64)
                .map_err(|_| StoreError::Exchange("receipt outbox unavailable"))?;
            tx.execute(
                "INSERT INTO outbox(kind,target_node,asker_node,request_id,transfer_id,
                    payload_json,state,attempts,next_attempt_at,created_at,updated_at)
                 VALUES('receipt',?1,?1,?2,?3,?4,'pending',0,?5,?5,?5)",
                params![
                    asker.as_str(),
                    req.as_str(),
                    tid.as_slice(),
                    payload,
                    (self.clock)()
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
    pub(crate) fn request_state(&self, actor: &str, id: &str) -> Result<Option<&'static str>> {
        use crate::v2::store::DeliveryState;
        let Some(rt) = &self.bridge else {
            return Ok(None);
        };
        let Some((answered,expired,fetched))=self.db.query_row(
            "SELECT answer IS NOT NULL,expires<=?,
                EXISTS(SELECT 1 FROM outbox WHERE request_id=c.id AND kind='ask' AND state='fetched')
             FROM consultations c WHERE id=? AND sender=?",
             params![(self.clock)(),id,actor],
             |r|Ok((r.get::<_,bool>(0)?,r.get::<_,bool>(1)?,r.get::<_,bool>(2)?))
        ).optional()? else{return Ok(None)};
        if answered {
            return Ok(Some("answered"));
        }
        if expired {
            return Ok(Some("expired"));
        }
        let (asker, req, _, generation) = self.projection_scope(actor, id)?;
        let db = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let c = db
            .get_consultation(&asker, &req)
            .map_err(|_| StoreError::Conflict)?
            .ok_or(Error::Unavailable)?;
        let ack = if c.target_node == asker {
            fetched
        } else {
            db.db.prepare("SELECT 1 FROM transfer_dedup WHERE kind=3 AND sender_node=? AND transfer_id=? AND asker_node=? AND request_id=?")?.exists(params![c.target_node.as_str(),Self::ack_id(&generation).as_slice(),asker.as_str(),req.as_str()])?
        };
        Ok(Some(if ack {
            "acknowledged"
        } else {
            match c.delivery_state {
                DeliveryState::Queued => "stored",
                DeliveryState::AwaitingAck => "in_transit",
                DeliveryState::Delivered => "delivered",
                DeliveryState::Uncertain => "uncertain",
                DeliveryState::Failed => "failed",
            }
        }))
    }

    pub(crate) fn change_deadline(
        &mut self,
        actor: &str,
        id: &str,
        until: Option<u64>,
    ) -> Result<serde_json::Value> {
        self.participants(actor)?;
        if self.current_mode()? != "open" {
            return Err(StoreError::IntakePaused);
        }
        let (asker, request, owner, _) = self.projection_scope(actor, id)?;
        if asker.as_str() != self.node_name() {
            return Err(Error::Unavailable.into());
        }
        let rt = self.bridge.clone().ok_or(Error::Unavailable)?;
        let now = (self.clock)() as u64;
        let v = {
            let mut db = rt.store.lock().map_err(|_| StoreError::Conflict)?;
            match until {
                Some(t) => db.extend_request(&owner, &request, t, now),
                None => db.cancel_request(&owner, &request, now),
            }
            .map_err(StoreError::Exchange)?
        };
        self.project(&rt)?;
        Ok(v)
    }
    pub(super) fn progress_v2(
        &self,
        actor: &str,
        id: &str,
        msg: &str,
        percent: Option<u8>,
    ) -> Result<()> {
        let (asker, request, worker, generation) = self.projection_scope(actor, id)?;
        self.bridge
            .as_ref()
            .ok_or(Error::Unavailable)?
            .report_hint(
                &worker,
                &asker,
                (&request, Some(generation)),
                msg,
                percent.map(u64::from),
                (self.clock)() as u64,
            )
            .map_err(|_| Error::Unavailable)?;
        Ok(())
    }

    pub(crate) fn exchange_v2(
        &mut self,
        actor: &str,
        op: &str,
        args: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.participants(actor)?;
        let id = args["request_id"].as_str().ok_or(Error::InvalidBody)?;
        let fields = args.as_object().ok_or(Error::InvalidBody)?;
        for key in fields.keys() {
            let allowed = match (op, key.as_str()) {
                (_, "request_id") => true,
                ("artifact_get" | "artifact_send", "safe_filename") => args[key].is_string(),
                ("artifact_send", "content_utf8" | "content_base64") => args[key].is_string(),
                ("artifact_get", "offset" | "max_bytes") => args[key].is_u64(),
                _ => false,
            };
            if !allowed {
                return Err(Error::InvalidBody.into());
            }
        }
        if op == "artifact_send"
            && (args["content_base64"].is_string() == args["content_utf8"].is_string()
                || serde_json::to_vec(args).map_or(true, |v| v.len() > 100_000))
        {
            return Err(Error::InvalidBody.into());
        }
        let (asker, request, worker, generation) = self.projection_scope(actor, id)?;
        let mut args = args.clone();
        args["asker_node"] = serde_json::json!(asker.as_str());
        args["request_id"] = serde_json::json!(request.as_str());
        let mut response = crate::v2::mcp_http::ipc_exchange(
            self.bridge.as_ref().ok_or(Error::Unavailable)?,
            &worker,
            generation,
            op,
            &args,
            (self.clock)() as u64,
        );
        if response["isError"] != false {
            // Do not forward file paths or SQLite detail to the client.
            return Err(StoreError::Exchange(
                match response["content"][0]["text"].as_str() {
                    Some("consultation not found") => "unknown or expired request",
                    Some("invalid safe_filename") => "invalid safe filename",
                    Some("invalid content_base64") => "invalid base64 content",
                    Some("artifact conflict: differing digest for same filename") => {
                        "filename already used for different content"
                    }
                    Some("artifact transfer already in progress") => {
                        "artifact transfer in progress"
                    }
                    Some("artifact digest verification failed") => {
                        "artifact digest verification failed"
                    }
                    Some("max_bytes must be between 1 and 65536") => "invalid artifact range",
                    _ => "exchange unavailable; check metadata, limits and local storage",
                },
            ));
        }
        let mut result = response["structuredContent"].take();
        if result.get("request_id").is_some() {
            result["request_id"] = serde_json::json!(id);
        }
        Ok(result)
    }

    pub(super) fn reply_v2(
        &mut self,
        rt: &V2DaemonRuntime,
        actor: &str,
        id: &str,
        text: &str,
    ) -> Result<()> {
        let (sender,key):(String,String)=self.db.query_row("SELECT sender,retry_key FROM consultations WHERE id=? AND dest=? AND answer IS NULL AND expires>?",params![id,actor,(self.clock)()],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(Error::Unavailable)?;
        let (node, wire) = key
            .strip_prefix("v2:")
            .and_then(|s| s.split_once(':'))
            .ok_or(StoreError::Conflict)?;
        let asker = NodeName::parse(node).map_err(|_| StoreError::Conflict)?;
        let (wire, generation) = wire.split_once(':').ok_or(StoreError::Conflict)?;
        let rid = RequestId::parse(wire).map_err(|_| StoreError::Conflict)?;
        let mut s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let rec = s
            .get_consultation(&asker, &rid)
            .map_err(|_| StoreError::Conflict)?
            .ok_or(Error::Unavailable)?;
        if format!("{}:{}", to_lower_hex(&rec.ask_transfer_id), rec.expires_at) != generation
            || address(rec.asker_node.as_str(), rec.from_mailbox_id.as_str()) != sender
        {
            return Err(StoreError::Conflict);
        }
        s.reply_local_consultation(
            &mailbox(self.node_name(), actor)?,
            &rec.asker_node,
            &rid,
            text,
            random_bytes().map_err(|_| StoreError::Corrupt)?,
            (self.clock)() as u64,
        )
        .map_err(|_| Error::Unavailable)?;
        drop(s);
        self.project(rt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn staggered_heartbeats_do_not_trigger_discovery() {
        let mut claims = (0..20)
            .map(|i| SessionClaimV2 {
                mailbox_id: mailbox("alpha", &format!("~alpha/codex/{i:08x}")).unwrap(),
                banner: String::new(),
                delivery_mode: DeliveryMode::Auto,
                expires_at: 90,
            })
            .collect::<Vec<_>>();
        assert!(needs_announcement(&[], &claims, 0));
        for i in 0..600 {
            let old = claims.clone();
            let now = i / 2 + 1;
            claims[i as usize % 20].expires_at = now + 90;
            assert!(!needs_announcement(&old, &claims, now));
        }
        let old = claims.clone();
        assert!(needs_announcement(&old, &claims, 390));
        assert!(needs_announcement(&old, &claims[1..], 301));
        claims[0].expires_at -= 1;
        assert!(needs_announcement(&old, &claims, 301));
        claims[0].expires_at += 1;
        claims[0].delivery_mode = DeliveryMode::InboxOnly;
        assert!(needs_announcement(&old, &claims, 301));
        claims[0].delivery_mode = DeliveryMode::Auto;
        claims[0].banner = "ready".into();
        assert!(needs_announcement(&old, &claims, 301));
    }

    #[test]
    fn same_wire_id_has_stable_distinct_local_routes() {
        let store = Store::open(":memory:", ["here"], || 0).unwrap();
        let db = &store.db;
        let wire = "0123456789abcdef0123456789abcdef";
        let mut ids = Vec::new();
        for node in ["alpha", "beta"] {
            let sender = format!("{node}-agent");
            let (id, key) = projection_id(db, node, wire, &sender, &[1; 16], 100).unwrap();
            db.execute("INSERT INTO consultations(id,sender,dest,body,expires,retry_key) VALUES(?,?,'here','x',100,?)",params![id,sender,key]).unwrap();
            assert_eq!(
                projection_id(db, node, wire, &sender, &[1; 16], 100).unwrap(),
                (
                    id.clone(),
                    format!("v2:{node}:{wire}:{}:100", "01".repeat(16))
                )
            );
            let (next, _) = projection_id(db, node, wire, &sender, &[2; 16], 200).unwrap();
            assert_ne!(next, id);
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1]);
    }
}
