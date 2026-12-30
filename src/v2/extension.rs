//! Expiry changes are distinct signed deliveries. Receipt rows carry control
//! traffic; older workers cannot decode this payload as an ordinary receipt.
use super::store::{ConsultationState, DeliveryState, V2Store};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use un_agent_link_protocol::{
    MAX_CONSULTATION_TTL_SECS, Purpose,
    crypto::random_bytes,
    identity::{MailboxId, RequestId, to_lower_hex},
    payloads::{DeliverKind, DeliverV2},
};

#[derive(Serialize, Deserialize)]
pub(super) struct Extension {
    pub extend_generation: String,
    pub previous: u64,
    pub until: u64,
    origin: String,
    recipient: String,
}
impl Extension {
    pub fn delivery(self, request_id: RequestId, transfer_id: [u8; 16]) -> Option<DeliverV2> {
        Some(DeliverV2 {
            kind: if self.until == 0 {
                DeliverKind::Cancel
            } else {
                DeliverKind::Extend
            },
            transfer_id,
            request_id,
            from_mailbox_id: MailboxId::parse(&self.origin).ok()?,
            to_mailbox_id: MailboxId::parse(&self.recipient).ok()?,
            body_utf8: format!("{}:{}", self.extend_generation, self.previous),
            consultation_expires_at: if self.until == 0 {
                self.previous
            } else {
                self.until
            },
            from_banner: None,
        })
    }
}

pub(super) fn commit(
    db: &Connection,
    node: &str,
    id: &str,
    e: &Extension,
    now: u64,
) -> rusqlite::Result<bool> {
    if e.until == 0 {
        return Ok(db.execute("UPDATE consultations SET state='cancelled',expires_at=?1 WHERE asker_node=?2 AND request_id=?3
            AND lower(hex(ask_transfer_id))=?4 AND expires_at=?5 AND state='open'
            AND from_mailbox_id=?6 AND to_mailbox_id=?7",
            params![now,node,id,e.extend_generation,e.previous,e.origin,e.recipient])? == 1);
    }
    let changed = db.execute(
        "UPDATE consultations SET expires_at=?1 WHERE asker_node=?2 AND request_id=?3
        AND lower(hex(ask_transfer_id))=?4 AND expires_at=?5 AND expires_at>?6 AND state='open'
        AND expires_at<?1 AND ?1-created_at<=?7 AND from_mailbox_id=?8 AND to_mailbox_id=?9",
        params![
            e.until,
            node,
            id,
            e.extend_generation,
            e.previous,
            now,
            MAX_CONSULTATION_TTL_SECS,
            e.origin,
            e.recipient
        ],
    )?;
    if changed == 1 {
        db.execute("UPDATE retry_keys SET expires_at=?1,original_result_json=json_set(original_result_json,'$.expires_at',?1)
            WHERE request_id=?2 AND operation='ask' AND lower(hex(transfer_id))=?3 AND expires_at=?4",
            params![e.until,id,e.extend_generation,e.previous])?;
    }
    Ok(changed == 1)
}

impl V2Store {
    pub(crate) fn cancel_request(
        &mut self,
        actor: &MailboxId,
        id: &RequestId,
        now: u64,
    ) -> Result<Value, &'static str> {
        self.change_request(actor, id, 0, now)
    }

    pub(crate) fn extend_request(
        &mut self,
        actor: &MailboxId,
        id: &RequestId,
        until: u64,
        now: u64,
    ) -> Result<Value, &'static str> {
        if until == 0 {
            return Err("expected positive deadline");
        }
        self.change_request(actor, id, until, now)
    }

    fn change_request(
        &mut self,
        actor: &MailboxId,
        id: &RequestId,
        until: u64,
        now: u64,
    ) -> Result<Value, &'static str> {
        let node = self.local_node().clone();
        let c = self
            .get_consultation(&node, id)
            .map_err(|_| "storage error")?
            .ok_or("open request not found")?;
        if c.from_mailbox_id != *actor
            || c.effective_state(now) != ConsultationState::Open
            || c.delivery_state != DeliveryState::Delivered
            || !self.trust_state().allows_outbound(Purpose::Deliver)
        {
            return Err("open delivered request required");
        }
        if until == 0 && c.expires_at != un_agent_link_protocol::UNTIL_CLOSED {
            return Err("cancel requires a request without a deadline");
        }
        if until == c.expires_at && until != un_agent_link_protocol::UNTIL_CLOSED {
            return Ok(json!({"status":"confirmed","expires_at":until}));
        }
        if until != 0
            && (until < c.expires_at
                || until > c.created_at.saturating_add(MAX_CONSULTATION_TTL_SECS))
        {
            return Err("new expiry must be later and within four hours of creation");
        }
        let e = Extension {
            extend_generation: to_lower_hex(&c.ask_transfer_id),
            previous: c.expires_at,
            until,
            origin: actor.as_str().to_owned(),
            recipient: c.to_mailbox_id.as_str().to_owned(),
        };
        let tx = self.db.transaction().map_err(|_| "storage error")?;
        let local = c.target_node == node;
        if local {
            if !commit(&tx, node.as_str(), id.as_str(), &e, now).map_err(|_| "storage error")? {
                return Err("request changed");
            }
        } else {
            let last: Option<(String, u64)> = tx.query_row(
                "SELECT state,json_extract(payload_json,'$.until') FROM outbox WHERE kind='receipt'
                AND asker_node=? AND request_id=? AND json_extract(payload_json,'$.extend_generation')=? ORDER BY id DESC LIMIT 1",
                params![node.as_str(), id.as_str(), e.extend_generation],
                |r| Ok((r.get(0)?,r.get(1)?)),
            ).optional().map_err(|_| "storage error")?;
            if let Some((state, target)) = last
                && state != "delivered"
            {
                if state == "failed" {
                    return Err("change unconfirmed; reconcile with recipient");
                }
                if target != until {
                    return Err("another extension is pending");
                }
            } else {
                let payload = serde_json::to_string(&e).map_err(|_| "storage error")?;
                super::store::check_outbox_capacity_tx(&tx, payload.len() as u64)
                    .map_err(|_| "extension outbox unavailable")?;
                let tid = random_bytes::<16>().map_err(|_| "random source unavailable")?;
                tx.execute("INSERT INTO outbox(kind,target_node,asker_node,request_id,transfer_id,payload_json,state,attempts,next_attempt_at,created_at,updated_at)
                    VALUES('receipt',?1,?2,?3,?4,?5,'pending',0,?6,?6,?6)",
                    params![c.target_node.as_str(),node.as_str(),id.as_str(),tid.as_slice(),payload,now]).map_err(|_|"storage error")?;
            }
        }
        tx.commit().map_err(|_| "storage error")?;
        if until == 0 {
            return Ok(
                json!({"status":if local {"cancelled"} else {"pending"},"request_id":id.as_str()}),
            );
        }
        Ok(if local {
            json!({"status":"confirmed","expires_at":until})
        } else {
            json!({"status":"pending","expires_at":c.expires_at,"requested_until":until})
        })
    }
}

pub(super) fn accept(
    db: &Connection,
    sender: &str,
    target: &str,
    d: &DeliverV2,
    now: u64,
) -> rusqlite::Result<bool> {
    if d.body_utf8.len() > 53 || d.from_banner.is_some() {
        return Ok(false);
    }
    let Some((generation, prior)) = d.body_utf8.split_once(':') else {
        return Ok(false);
    };
    let Ok(previous) = prior.parse::<u64>() else {
        return Ok(false);
    };
    if d.kind == DeliverKind::Cancel {
        if previous != un_agent_link_protocol::UNTIL_CLOSED
            || d.consultation_expires_at != previous
            || prior != previous.to_string()
            || previous <= now
        {
            return Ok(false);
        }
        return Ok(db.execute("UPDATE consultations SET state='cancelled',expires_at=?1 WHERE asker_node=?2 AND request_id=?3 AND target_node=?4
            AND from_mailbox_id=?5 AND to_mailbox_id=?6 AND lower(hex(ask_transfer_id))=?7 AND expires_at=?8 AND state='open'",
            params![now,sender,d.request_id.as_str(),target,d.from_mailbox_id.as_str(),d.to_mailbox_id.as_str(),generation,previous])?==1);
    }
    if generation.len() != 32
        || prior != previous.to_string()
        || previous <= now
        || previous >= d.consultation_expires_at
    {
        return Ok(false);
    }
    Ok(db.execute("UPDATE consultations SET expires_at=?1 WHERE asker_node=?2 AND request_id=?3 AND target_node=?4
        AND from_mailbox_id=?5 AND to_mailbox_id=?6 AND lower(hex(ask_transfer_id))=?7 AND expires_at=?8
        AND state='open' AND ?1-created_at<=?9",params![d.consultation_expires_at,sender,d.request_id.as_str(),target,
        d.from_mailbox_id.as_str(),d.to_mailbox_id.as_str(),generation,previous,MAX_CONSULTATION_TTL_SECS])?==1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_is_bound_to_original_path_generation_and_live_deadline() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("v2_schema.sql")).unwrap();
        let id = RequestId::parse(&"a".repeat(32)).unwrap();
        db.execute(
            "INSERT INTO consultations(asker_node,request_id,target_node,from_mailbox_id,
            to_mailbox_id,ask_transfer_id,body_utf8,state,delivery_state,created_at,expires_at)
            VALUES('oak',?,'ash','codex','claude',zeroblob(16),'q','open','delivered',100,200)",
            [id.as_str()],
        )
        .unwrap();
        let change = Extension {
            extend_generation: "0".repeat(32),
            previous: 200,
            until: 300,
            origin: "codex".into(),
            recipient: "claude".into(),
        };
        let d = change.delivery(id, [5; 16]).unwrap();
        assert!(!accept(&db, "elm", "ash", &d, 150).unwrap());
        assert!(!accept(&db, "oak", "elm", &d, 150).unwrap());
        assert!(!accept(&db, "oak", "ash", &d, 200).unwrap());
        let check = |d: &DeliverV2| accept(&db, "oak", "ash", d, 150).unwrap();
        let mut bad = d.clone();
        bad.body_utf8 = format!("{}:200", "1".repeat(32));
        assert!(!check(&bad));
        bad.body_utf8 = format!("{}:199", "0".repeat(32));
        assert!(!check(&bad));
        bad = d.clone();
        bad.to_mailbox_id = MailboxId::parse("other").unwrap();
        assert!(!check(&bad));
        bad = d.clone();
        bad.consultation_expires_at = 101 + MAX_CONSULTATION_TTL_SECS;
        assert!(!check(&bad));
        assert!(check(&d));
        assert!(!check(&d));
    }
    #[test]
    fn durable_delivery_survives_restart_and_serializes_cancel_with_reply() {
        use crate::v2::store::{AskRetryRequest, DeliverApplyOutcome};
        use un_agent_link_protocol::{
            UNTIL_CLOSED,
            identity::{ClusterId, NodeName},
            state::DaemonTrustState,
        };
        let dir = tempfile::tempdir().unwrap();
        let oak = NodeName::parse("oak").unwrap();
        let ash = NodeName::parse("ash").unwrap();
        let open = |node: &NodeName| {
            let root = dir.path().join(node.as_str());
            let mut s = V2Store::open(
                root.join("v2.sqlite3"),
                root.join("floor"),
                ClusterId([7; 16]),
                node.clone(),
                [1; 32],
                DaemonTrustState::Healthy,
            )
            .unwrap();
            s.mark_initialized().unwrap();
            s
        };
        let mut a = open(&oak);
        let mut b = open(&ash);
        let from = MailboxId::parse("codex").unwrap();
        let to = MailboxId::parse("claude").unwrap();
        let mailboxes = std::collections::BTreeSet::from([to.as_str().to_string()]);
        let later = 100 + 86400;
        for i in 1..=2 {
            let id = RequestId::parse(&format!("{i:032x}")).unwrap();
            let ask = DeliverV2 {
                kind: DeliverKind::Ask,
                transfer_id: [i; 16],
                request_id: id.clone(),
                from_mailbox_id: from.clone(),
                to_mailbox_id: to.clone(),
                body_utf8: "review".into(),
                consultation_expires_at: UNTIL_CLOSED,
                from_banner: None,
            };
            a.create_local_ask_with_retry(AskRetryRequest {
                profile: "test",
                agent: "codex",
                retry_key: Some(id.as_str()),
                request_id: &id,
                transfer_id: ask.transfer_id,
                target_node: &ash,
                from_mailbox_id: &from,
                to_mailbox_id: &to,
                body_utf8: "review",
                from_banner: None,
                ttl_secs: UNTIL_CLOSED,
                now_unix: 100,
            })
            .unwrap();
            let item = a.claim_due_outbox(1, 100).unwrap().remove(0);
            assert_eq!(
                b.apply_inbound_deliver(&oak, &ash, &ask, &mailboxes, 100, 100)
                    .unwrap(),
                DeliverApplyOutcome::Applied
            );
            a.mark_outbox_delivered(item.id, item.attempts, 101)
                .unwrap();
            drop(b);
            b = open(&ash);
            assert_eq!(b.list_inbox_for_mailbox(&to, later).unwrap().len(), 1);
            assert_eq!(
                b.apply_inbound_deliver(&oak, &ash, &ask, &mailboxes, later, later)
                    .unwrap(),
                DeliverApplyOutcome::Duplicate
            );
            assert!(a.cancel_request(&to, &id, later).is_err());
            assert_eq!(
                a.cancel_request(&from, &id, later).unwrap()["status"],
                "pending"
            );
            assert_eq!(
                a.cancel_request(&from, &id, later).unwrap()["status"],
                "pending"
            );
            let mut items = a.claim_due_outbox(5, later).unwrap();
            assert_eq!(items.len(), 1);
            let item = items.pop().unwrap();
            let change: Extension = serde_json::from_str(&item.payload_json).unwrap();
            let wire = change
                .delivery(id.clone(), item.transfer_id.unwrap())
                .unwrap();
            let cancel = DeliverV2::decode(&wire.encode().unwrap()).unwrap();
            let mut wrong = cancel.clone();
            wrong.body_utf8 = format!("{}:{}", "0".repeat(32), UNTIL_CLOSED);
            assert_eq!(
                b.apply_inbound_deliver(&oak, &ash, &wrong, &mailboxes, later, later)
                    .unwrap(),
                DeliverApplyOutcome::Closed
            );
            if i == 2 {
                b.reply_local_consultation(&to, &oak, &id, "done", [7; 16], later)
                    .unwrap();
                assert_eq!(
                    b.apply_inbound_deliver(&oak, &ash, &cancel, &mailboxes, later, later)
                        .unwrap(),
                    DeliverApplyOutcome::Closed
                );
            } else {
                assert_eq!(
                    b.apply_inbound_deliver(&oak, &ash, &cancel, &mailboxes, later, later)
                        .unwrap(),
                    DeliverApplyOutcome::Applied
                );
                assert_eq!(
                    b.apply_inbound_deliver(&oak, &ash, &cancel, &mailboxes, later, later)
                        .unwrap(),
                    DeliverApplyOutcome::Duplicate
                );
                assert!(
                    b.reply_local_consultation(&to, &oak, &id, "late", [7; 16], later)
                        .is_err()
                );
                assert!(
                    a.mark_outbox_delivered(item.id, item.attempts, later)
                        .unwrap()
                );
                assert_eq!(
                    a.get_consultation(&oak, &id).unwrap().unwrap().state,
                    ConsultationState::Cancelled
                );
            }
            assert!(b.list_inbox_for_mailbox(&to, later).unwrap().is_empty());
        }
    }
}
