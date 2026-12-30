//! The worker keeps a durable sequence, but live hints never delay a reply or
//! enter the consultation retry queue. An accepted update is not a receipt.
use super::{
    runtime::V2DaemonRuntime,
    store::{ConsultationState, ProgressApplyOutcome},
};
use un_agent_link_protocol::{
    Purpose,
    identity::{MailboxId, NodeName, RequestId},
    payloads::ProgressV2,
};

pub(super) struct Hint {
    pub target: NodeName,
    pub generation: [u8; 16],
    pub progress: ProgressV2,
}
impl V2DaemonRuntime {
    pub(crate) fn report_hint(
        &self,
        worker: &MailboxId,
        asker: &NodeName,
        scope: (&RequestId, Option<[u8; 16]>),
        message: &str,
        percent: Option<u64>,
        now: u64,
    ) -> Result<u64, &'static str> {
        let (request, expected) = scope;
        let mut db = self.store.lock().map_err(|_| "store unavailable")?;
        let local = db.local_node().clone();
        let c = db
            .get_consultation(asker, request)
            .map_err(|_| "store unavailable")?
            .ok_or("consultation not found")?;
        if expected.is_some_and(|g| g != c.ask_transfer_id)
            || c.target_node != local
            || &c.to_mailbox_id != worker
            || c.effective_state(now) != ConsultationState::Open
        {
            return Err("open consultation not found");
        }
        let seq = db
            .get_active_progress(asker, request)
            .map_err(|_| "store unavailable")?
            .map_or(1, |p| p.last_seq.saturating_add(1));
        if seq > 64 {
            return Err("progress limit reached");
        }
        let progress = ProgressV2 {
            request_id: request.clone(),
            seq,
            percent,
            message: message.trim().to_owned(),
        };
        if progress.message.is_empty() || progress.validate().is_err() {
            return Err("invalid progress (1–512 bytes, percent 0–100)");
        }
        let permit = if *asker != local {
            if !db.trust_state().allows_outbound(Purpose::Progress) {
                return Err("progress paused");
            }
            let tx = self
                .hints
                .lock()
                .map_err(|_| "worker unavailable")?
                .clone()
                .ok_or("worker unavailable")?;
            Some(
                tx.try_reserve_owned()
                    .map_err(|_| "progress queue unavailable")?,
            )
        } else {
            None
        };
        if !matches!(
            db.apply_inbound_progress(&local, asker, &progress, now),
            Ok(ProgressApplyOutcome::Accepted)
        ) {
            return Err("progress rejected");
        }
        if let Some(p) = permit {
            p.send(Hint {
                target: asker.clone(),
                generation: c.ask_transfer_id,
                progress,
            });
        }
        Ok(seq)
    }
}
