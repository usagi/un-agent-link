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

fn address(node: &str, id: &str) -> String {
    match id.strip_prefix('~') {
        Some(s) => format!("~{node}/{s}"),
        None => format!("{node}-{id}"),
    }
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
        Ok(())
    }

    pub fn publish_ipc(&mut self) -> Result<()> {
        let Some(rt) = self.bridge.clone() else {
            return Ok(());
        };
        let mut claims = Vec::new();
        for lease in self
            .local_leases()
            .into_iter()
            .filter(|l| l.address.starts_with('~'))
        {
            let mailbox_id = mailbox(self.node_name(), &lease.address)?;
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
        if *current != claims {
            *current = claims;
            rt.info_changed.notify_one();
        }
        Ok(())
    }

    pub(super) fn reserve_ipc(&self, address: &str) -> Result<()> {
        let Some(rt) = &self.bridge else {
            return Ok(());
        };
        let id = mailbox(self.node_name(), address)?;
        let digest = sha256(format!("un-agent-link:ipc:v1:{address}").as_bytes());
        let s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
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
        for (node, snap) in rt.verified_snapshots(now) {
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
                    role: (!c.banner.is_empty()).then_some(c.banner),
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
                stale.remove(n);
            }
        }
        for n in stale.keys() {
            self.drop_cluster_peer(n);
        }
        self.project(&rt)
    }

    // Mirror live IPC records only. An already claimed notice is never reset,
    // including after an unclean shutdown or a replayed request.
    fn project(&mut self, rt: &V2DaemonRuntime) -> Result<()> {
        let now = (self.clock)();
        let local = self.node_name().to_owned();
        let s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let mut query=s.db.prepare("SELECT asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,body_utf8,expires_at,answer_utf8 FROM consultations WHERE expires_at>? AND state IN ('open','answered') ORDER BY created_at,request_id")?;
        let mut rows = query.query([now])?;
        let tx = self.db.transaction()?;
        while let Some(r) = rows.next()? {
            let asker: String = r.get(0)?;
            let id: String = r.get(1)?;
            let target: String = r.get(2)?;
            let sender = address(&asker, &r.get::<_, String>(3)?);
            let dest = address(&target, &r.get::<_, String>(4)?);
            let inbound = target == local && self.local.contains(&dest);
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
            tx.execute("INSERT INTO consultations(id,sender,dest,body,expires,answer) VALUES(?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",params![id,sender,dest,body,expires,answer])?;
            let matches: bool = tx.query_row(
                "SELECT sender=? AND dest=? AND body=? AND expires=? FROM consultations WHERE id=?",
                params![sender, dest, body, expires, id],
                |x| x.get(0),
            )?;
            if !matches {
                continue;
            }
            if answer.is_some() {
                tx.execute(
                    "UPDATE consultations SET answer=? WHERE id=? AND answer IS NULL",
                    params![answer, id],
                )?;
                tx.execute("UPDATE outbox SET state='fetched' WHERE request_id=? AND kind='ask' AND state!='fetched'",[&id])?;
                if outbound {
                    tx.execute(
                        "INSERT OR IGNORE INTO outbox(request_id,kind) VALUES(?,'reply')",
                        [&id],
                    )?;
                }
            } else if inbound {
                tx.execute(
                    "INSERT OR IGNORE INTO outbox(request_id,kind) VALUES(?,'ask')",
                    [&id],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn ask_v2(
        &mut self,
        rt: &V2DaemonRuntime,
        sender: &str,
        dest: &str,
        text: &str,
        key: Option<&str>,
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
        let tid = random_bytes().map_err(|_| StoreError::Corrupt)?;
        let now = (self.clock)() as u64;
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
            ttl_secs: LIFETIME.as_secs(),
            now_unix: now,
        };
        let outcome = rt
            .with_mailboxes(now, |s, live| {
                s.create_checked_ask(req, s.local_node() != &target || live.contains(to.as_str()))
            })
            .map_err(|e| match e {
                V2StoreError::RetryKeyConflict => StoreError::Conflict,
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

    pub(super) fn reply_v2(
        &mut self,
        rt: &V2DaemonRuntime,
        actor: &str,
        id: &str,
        text: &str,
    ) -> Result<()> {
        let sender:String=self.db.query_row("SELECT sender FROM consultations WHERE id=? AND dest=? AND answer IS NULL AND expires>?",params![id,actor,(self.clock)()],|r|r.get(0)).optional()?.ok_or(Error::Unavailable)?;
        let mut s = rt.store.lock().map_err(|_| StoreError::Conflict)?;
        let rid = RequestId::parse(id).map_err(|_| StoreError::Conflict)?;
        let rec = s
            .get_consultation_by_request_id(&rid)
            .map_err(|_| StoreError::Conflict)?
            .ok_or(Error::Unavailable)?;
        if address(rec.asker_node.as_str(), rec.from_mailbox_id.as_str()) != sender {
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
