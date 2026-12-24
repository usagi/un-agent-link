//! Outbound per-destination concurrency scheduler and active-issuer reply classification
//! (`docs/zenoh-transport.md` §2.2, §4.3).

use crate::error::{RediscoveryReason, TransportError};
use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use un_agent_link_protocol::{AckStatus, AckSubcode, NodeName, SignedAckV2};

/// Default maximum in-flight queries per destination node (§4.3).
pub const DEFAULT_MAX_IN_FLIGHT_PER_DEST: usize = 2;
/// Default global maximum in-flight queries across all destinations (§4.3).
pub const DEFAULT_MAX_GLOBAL_IN_FLIGHT: usize = 32;

/// Configuration for `OutboundScheduler`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundSchedulerConfig {
    pub max_in_flight_per_dest: usize,
    pub max_global_in_flight: usize,
    pub queue_wait_timeout: Duration,
    pub default_rpc_timeout: Duration,
    pub max_tracked_destinations: usize,
}

impl Default for OutboundSchedulerConfig {
    fn default() -> Self {
        Self {
            max_in_flight_per_dest: DEFAULT_MAX_IN_FLIGHT_PER_DEST,
            max_global_in_flight: DEFAULT_MAX_GLOBAL_IN_FLIGHT,
            queue_wait_timeout: Duration::from_secs(2),
            default_rpc_timeout: Duration::from_secs(4),
            max_tracked_destinations: 256,
        }
    }
}

impl OutboundSchedulerConfig {
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_in_flight_per_dest == 0
            || self.max_global_in_flight == 0
            || self.max_tracked_destinations == 0
        {
            return Err(TransportError::InvalidConfig(
                "outbound concurrency caps must be non-zero",
            ));
        }
        if self.queue_wait_timeout.is_zero() || self.default_rpc_timeout.is_zero() {
            return Err(TransportError::InvalidConfig(
                "outbound timeouts must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Snapshot of outbound scheduler metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboundMetrics {
    pub global_in_flight: usize,
    pub destinations_tracked: usize,
    pub queue_wait_timeouts: u64,
    pub rpc_timeouts: u64,
    pub completed: u64,
}

/// Enforces per-destination concurrency caps, a global concurrency cap,
/// and separates outbound queue wait time from dispatch-measured RPC timeout.
pub struct OutboundScheduler {
    config: OutboundSchedulerConfig,
    global: Arc<Semaphore>,
    per_dest: Mutex<HashMap<NodeName, Arc<Semaphore>>>,
    global_in_flight: AtomicUsize,
    queue_wait_timeouts: AtomicU64,
    rpc_timeouts: AtomicU64,
    completed: AtomicU64,
}

impl OutboundScheduler {
    pub fn new(config: OutboundSchedulerConfig) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            global: Arc::new(Semaphore::new(config.max_global_in_flight)),
            per_dest: Mutex::new(HashMap::new()),
            global_in_flight: AtomicUsize::new(0),
            queue_wait_timeouts: AtomicU64::new(0),
            rpc_timeouts: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            config,
        })
    }

    pub const fn config(&self) -> OutboundSchedulerConfig {
        self.config
    }

    fn dest_semaphore(&self, dest: &NodeName) -> Arc<Semaphore> {
        let mut map = self.per_dest.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(sem) = map.get(dest) {
            return Arc::clone(sem);
        }
        if map.len() >= self.config.max_tracked_destinations {
            let max_permits = self.config.max_in_flight_per_dest;
            map.retain(|_, sem| sem.available_permits() < max_permits);
        }
        let sem = Arc::new(Semaphore::new(self.config.max_in_flight_per_dest));
        map.insert(dest.clone(), Arc::clone(&sem));
        sem
    }

    /// Executes `dispatch` only after acquiring both a per-destination permit and
    /// a global permit within `queue_wait_timeout`. The `rpc_timeout` starts only
    /// once both permits are held (measured from dispatch attempt, §4.3).
    pub async fn execute<F, Fut, T>(
        &self,
        dest: &NodeName,
        queue_wait_timeout: Option<Duration>,
        rpc_timeout: Option<Duration>,
        dispatch: F,
    ) -> Result<T, TransportError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<T, TransportError>>,
    {
        let wait_budget = queue_wait_timeout.unwrap_or(self.config.queue_wait_timeout);
        let rpc_budget = rpc_timeout.unwrap_or(self.config.default_rpc_timeout);
        let wait_deadline = Instant::now() + wait_budget;

        let dest_sem = self.dest_semaphore(dest);
        // Acquire per-destination slot first so a stalled peer cannot hoard global slots.
        let Ok(Ok(_dest_permit)) = tokio::time::timeout_at(
            tokio::time::Instant::from_std(wait_deadline),
            dest_sem.acquire_owned(),
        )
        .await
        else {
            self.queue_wait_timeouts.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::QueueWaitTimeout);
        };

        let Ok(Ok(_global_permit)) = tokio::time::timeout_at(
            tokio::time::Instant::from_std(wait_deadline),
            Arc::clone(&self.global).acquire_owned(),
        )
        .await
        else {
            self.queue_wait_timeouts.fetch_add(1, Ordering::Relaxed);
            return Err(TransportError::QueueWaitTimeout);
        };

        let _inflight_guard = InFlightGuard::acquire(&self.global_in_flight);
        match tokio::time::timeout(rpc_budget, dispatch()).await {
            Ok(res) => {
                self.completed.fetch_add(1, Ordering::Relaxed);
                res
            }
            Err(_) => {
                self.rpc_timeouts.fetch_add(1, Ordering::Relaxed);
                Err(TransportError::RpcTimeout)
            }
        }
    }

    pub fn metrics(&self) -> OutboundMetrics {
        let tracked = self
            .per_dest
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        OutboundMetrics {
            global_in_flight: self.global_in_flight.load(Ordering::Acquire),
            destinations_tracked: tracked,
            queue_wait_timeouts: self.queue_wait_timeouts.load(Ordering::Relaxed),
            rpc_timeouts: self.rpc_timeouts.load(Ordering::Relaxed),
            completed: self.completed.load(Ordering::Relaxed),
        }
    }
}

struct InFlightGuard<'a>(&'a AtomicUsize);

impl<'a> InFlightGuard<'a> {
    fn acquire(counter: &'a AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self(counter)
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Classifies a renewal reply or transport error for active-issuer rediscovery (§2.2).
///
/// Both `SignedAckV2 { status: Rejected, subcode: NotActiveIssuer }` and timeouts /
/// missing responders trigger `RediscoveryRequired`.
pub fn classify_active_issuer_reply(
    result: Result<SignedAckV2, TransportError>,
) -> Result<SignedAckV2, TransportError> {
    match result {
        Ok(ack)
            if ack.status == AckStatus::Rejected && ack.subcode == AckSubcode::NotActiveIssuer =>
        {
            Err(TransportError::RediscoveryRequired {
                reason: RediscoveryReason::NotActiveIssuer,
            })
        }
        Ok(ack) => Ok(ack),
        Err(TransportError::NotActiveIssuer) => Err(TransportError::RediscoveryRequired {
            reason: RediscoveryReason::NotActiveIssuer,
        }),
        Err(TransportError::RpcTimeout) => Err(TransportError::RediscoveryRequired {
            reason: RediscoveryReason::Timeout,
        }),
        Err(TransportError::NoResponder) => Err(TransportError::RediscoveryRequired {
            reason: RediscoveryReason::NoResponder,
        }),
        Err(other) => Err(other),
    }
}
