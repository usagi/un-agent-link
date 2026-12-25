//! Live TLS reload and auto-renewal threshold orchestrator
//! (`docs/zenoh-transport.md` §3.4, `docs/protocol.md` §7.4).

#![forbid(unsafe_code)]

use crate::v2::store::{V2Store, V2StoreError};
use serde::{Deserialize, Serialize};
use un_agent_link_zenoh::{ReloadBackoffSnapshot, ReloadBackoffState};

const DAY_SECS: u64 = 86_400;

/// Compute whether a leaf certificate should begin auto-renewal (§7.4):
/// - If `validity <= 14d`, renew when `remaining <= validity / 2`.
/// - Otherwise, renew when `remaining <= min(30d, validity / 3)`.
pub fn should_auto_renew(not_before: u64, not_after: u64, now_unix: u64) -> bool {
    if not_after <= now_unix {
        return true;
    }
    let validity = not_after.saturating_sub(not_before);
    let remaining = not_after.saturating_sub(now_unix);
    if validity <= 14 * DAY_SECS {
        remaining <= validity / 2
    } else {
        remaining <= (30 * DAY_SECS).min(validity / 3)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedBackoff {
    active_cert_sha256: Option<[u8; 32]>,
    persisted_cert_sha256: [u8; 32],
    active_acl_sha256: Option<[u8; 32]>,
    persisted_acl_sha256: [u8; 32],
    consecutive_failures: u32,
    next_retry_at_ms: Option<u64>,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
}

impl From<ReloadBackoffSnapshot> for PersistedBackoff {
    fn from(s: ReloadBackoffSnapshot) -> Self {
        Self {
            active_cert_sha256: s.active_cert_sha256,
            persisted_cert_sha256: s.persisted_cert_sha256,
            active_acl_sha256: s.active_acl_sha256,
            persisted_acl_sha256: s.persisted_acl_sha256,
            consecutive_failures: s.consecutive_failures,
            next_retry_at_ms: s.next_retry_at_ms,
            base_backoff_ms: s.base_backoff_ms,
            max_backoff_ms: s.max_backoff_ms,
        }
    }
}

impl From<PersistedBackoff> for ReloadBackoffSnapshot {
    fn from(s: PersistedBackoff) -> Self {
        Self {
            active_cert_sha256: s.active_cert_sha256,
            persisted_cert_sha256: s.persisted_cert_sha256,
            active_acl_sha256: s.active_acl_sha256,
            persisted_acl_sha256: s.persisted_acl_sha256,
            consecutive_failures: s.consecutive_failures,
            next_retry_at_ms: s.next_retry_at_ms,
            base_backoff_ms: s.base_backoff_ms,
            max_backoff_ms: s.max_backoff_ms,
        }
    }
}

/// Load persisted reload backoff state from `V2Store`, returning `Err` if storage fails
/// or the persisted JSON is corrupt/unreadable so callers can surface a diagnostic warning.
pub fn load_reload_backoff(
    store: &V2Store,
    now_ms: u64,
) -> Result<Option<ReloadBackoffState>, V2StoreError> {
    let Some(raw) = store.reload_backoff_json()? else {
        return Ok(None);
    };
    let parsed: PersistedBackoff = serde_json::from_str(&raw)
        .map_err(|_| V2StoreError::Corrupt("corrupt reload_backoff_json"))?;
    Ok(Some(ReloadBackoffState::from_snapshot_for_restart(
        parsed.into(),
        now_ms,
    )))
}

/// Persist reload backoff state into `V2Store` outside ephemeral TLS session memory.
pub fn save_reload_backoff(
    store: &mut V2Store,
    state: &ReloadBackoffState,
) -> Result<(), V2StoreError> {
    let dto: PersistedBackoff = state.snapshot().into();
    let json = serde_json::to_string(&dto)
        .map_err(|_| V2StoreError::InvalidInput("failed to serialize reload backoff snapshot"))?;
    store.set_reload_backoff_json(Some(&json))
}

/// Error returned by `execute_live_reload`, preserving the live replacement controller
/// and `InboundReceivers` whenever `commit_hook` fails after the session swap.
#[cfg(feature = "zenoh")]
pub struct LiveReloadError {
    pub controller: Option<un_agent_link_zenoh::TransportController>,
    pub receivers: Option<un_agent_link_zenoh::InboundReceivers>,
    pub source: un_agent_link_zenoh::TransportError,
}

#[cfg(feature = "zenoh")]
impl std::fmt::Debug for LiveReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveReloadError")
            .field("has_controller", &self.controller.is_some())
            .field("has_receivers", &self.receivers.is_some())
            .field("source", &self.source)
            .finish()
    }
}

/// Execute a live TLS credential reload using the strategy dictated by `new_cfg.mode` (§3.4).
#[cfg(feature = "zenoh")]
pub async fn execute_live_reload<F, Fut>(
    controller: un_agent_link_zenoh::TransportController,
    new_cfg: &un_agent_link_zenoh::TransportConfig,
    now_unix: u64,
    now_ms: u64,
    drain_timeout: std::time::Duration,
    backoff: &mut ReloadBackoffState,
    commit_hook: F,
) -> Result<
    (
        un_agent_link_zenoh::TransportController,
        un_agent_link_zenoh::InboundReceivers,
        un_agent_link_zenoh::DrainOutcome,
    ),
    Box<LiveReloadError>,
>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(), un_agent_link_zenoh::TransportError>>,
{
    execute_live_reload_with_outbound(
        controller,
        new_cfg,
        now_unix,
        now_ms,
        drain_timeout,
        backoff,
        |_out| async move { commit_hook().await },
    )
    .await
}

/// Variant of `execute_live_reload` that supplies the replacement session's `OutboundClient`
/// to `commit_hook` BEFORE closing the old TLS session during `DualSessionSwap` (§3.4).
#[cfg(feature = "zenoh")]
pub async fn execute_live_reload_with_outbound<F, Fut>(
    controller: un_agent_link_zenoh::TransportController,
    new_cfg: &un_agent_link_zenoh::TransportConfig,
    now_unix: u64,
    now_ms: u64,
    drain_timeout: std::time::Duration,
    backoff: &mut ReloadBackoffState,
    commit_hook: F,
) -> Result<
    (
        un_agent_link_zenoh::TransportController,
        un_agent_link_zenoh::InboundReceivers,
        un_agent_link_zenoh::DrainOutcome,
    ),
    Box<LiveReloadError>,
>
where
    F: FnOnce(un_agent_link_zenoh::OutboundClient) -> Fut,
    Fut: std::future::Future<Output = Result<(), un_agent_link_zenoh::TransportError>>,
{
    use un_agent_link_zenoh::{PreparedReload, ReloadStrategy, reload_stop_then_rebind};

    match new_cfg.mode.reload_strategy() {
        ReloadStrategy::DualSessionSwap => {
            let (prepared, new_rx) =
                match PreparedReload::prepare(controller, new_cfg, now_unix, backoff, now_ms).await
                {
                    Ok(pair) => pair,
                    Err(boxed) => {
                        let (old_ctrl, err) = *boxed;
                        return Err(Box::new(LiveReloadError {
                            controller: Some(old_ctrl),
                            receivers: None,
                            source: err,
                        }));
                    }
                };
            let (swapped, drain_outcome, _drain_err) = prepared.swap_and_drain(drain_timeout).await;
            let new_outbound = swapped.replacement().outbound();
            if let Err(err) = commit_hook(new_outbound).await {
                // Record the swapped controller's actual active cert/ACL fingerprints,
                // then restore pre-swap failure count and record this commit failure.
                let prev_failures = backoff.consecutive_failures();
                let finished = swapped.finish(backoff).await;
                let mut snap = backoff.snapshot();
                snap.consecutive_failures = prev_failures;
                *backoff = ReloadBackoffState::from_snapshot(snap);
                backoff.record_failure(now_ms);
                return Err(Box::new(LiveReloadError {
                    controller: Some(finished.controller),
                    receivers: Some(new_rx),
                    source: err,
                }));
            }
            let finished = swapped.finish(backoff).await;
            Ok((finished.controller, new_rx, drain_outcome))
        }
        ReloadStrategy::StopThenRebind => {
            let prev_failures = backoff.consecutive_failures();
            match reload_stop_then_rebind(
                controller,
                new_cfg,
                now_unix,
                drain_timeout,
                backoff,
                now_ms,
            )
            .await
            {
                Ok((ctrl, new_rx, outcome)) => {
                    let new_outbound = ctrl.outbound();
                    if let Err(err) = commit_hook(new_outbound).await {
                        // Preserve pre-swap consecutive_failures across commit_hook failure.
                        let mut restored = backoff.snapshot();
                        restored.consecutive_failures = prev_failures;
                        *backoff = ReloadBackoffState::from_snapshot(restored);
                        backoff.record_failure(now_ms);
                        return Err(Box::new(LiveReloadError {
                            controller: Some(ctrl),
                            receivers: Some(new_rx),
                            source: err,
                        }));
                    }
                    Ok((ctrl, new_rx, outcome))
                }
                Err(stop_err) => Err(Box::new(LiveReloadError {
                    controller: None,
                    receivers: None,
                    source: stop_err.source,
                })),
            }
        }
    }
}
