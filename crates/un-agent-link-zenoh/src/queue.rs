//! Four separated bounded inbound queues, byte budgets, and two-stage fairness
//! (`docs/zenoh-transport.md` §4.1–§4.2).

use crate::error::TransportError;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Notify;
use un_agent_link_protocol::{NodeName, Purpose};

/// Normative default item cap for `deliver` queue (§4.1).
pub const DEFAULT_DELIVER_CAP: usize = 128;
/// Normative default byte budget for `deliver` queue (10 MiB, §4.1).
pub const DEFAULT_DELIVER_BYTES: usize = 10 * 1024 * 1024;

/// Normative default item cap for `control` (`info`, `progress`) queue (§4.1).
pub const DEFAULT_CONTROL_CAP: usize = 128;
/// Normative default byte budget for `control` queue (4 MiB, §4.1).
pub const DEFAULT_CONTROL_BYTES: usize = 4 * 1024 * 1024;

/// Normative default item cap for `admin_and_sync` queue (§4.1).
pub const DEFAULT_ADMIN_SYNC_CAP: usize = 64;
/// Normative default byte budget for `admin_and_sync` queue (4 MiB, §4.1).
pub const DEFAULT_ADMIN_SYNC_BYTES: usize = 4 * 1024 * 1024;
/// Reserved minimum item slots for `state_sync` inside `admin_and_sync`.
pub const DEFAULT_ADMIN_SYNC_RESERVED_SYNC_CAP: usize = 16;
/// Reserved minimum byte budget for `state_sync` inside `admin_and_sync` (1 MiB).
pub const DEFAULT_ADMIN_SYNC_RESERVED_SYNC_BYTES: usize = 1024 * 1024;
/// Reserved minimum item slots for `ca_renew`/`ca_renew_commit` inside `admin_and_sync`.
pub const DEFAULT_ADMIN_SYNC_RESERVED_RENEW_CAP: usize = 16;
/// Reserved minimum byte budget for `ca_renew`/`ca_renew_commit` inside `admin_and_sync` (1 MiB).
pub const DEFAULT_ADMIN_SYNC_RESERVED_RENEW_BYTES: usize = 1024 * 1024;

/// Normative default item cap for `artifact` queue (§4.1).
pub const DEFAULT_ARTIFACT_CAP: usize = 16;
/// Normative default byte budget for `artifact` queue (32 MiB, §4.1).
pub const DEFAULT_ARTIFACT_BYTES: usize = 32 * 1024 * 1024;

/// Monotonic millisecond clock abstraction for deterministic testing.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Production monotonic clock anchored at creation time.
#[derive(Debug)]
pub struct SystemClock {
    origin: Instant,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

/// Deterministic manually controlled clock for unit and simulation tests.
#[derive(Debug, Clone)]
pub struct ManualClock {
    now_ms: Arc<AtomicU64>,
}

impl ManualClock {
    pub fn new(initial_ms: u64) -> Self {
        Self {
            now_ms: Arc::new(AtomicU64::new(initial_ms)),
        }
    }

    pub fn set_ms(&self, ms: u64) {
        self.now_ms.store(ms, Ordering::Release);
    }

    pub fn advance_ms(&self, delta_ms: u64) {
        let _ = self
            .now_ms
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(delta_ms))
            });
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::Acquire)
    }
}

/// One of the four isolated inbound queues (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueueKind {
    Deliver,
    Control,
    AdminAndSync,
    Artifact,
}

impl QueueKind {
    /// Maps a Protocol v2 `Purpose` to its dedicated inbound queue.
    pub const fn for_purpose(purpose: Purpose) -> Self {
        match purpose {
            Purpose::Deliver => Self::Deliver,
            Purpose::Info | Purpose::Progress => Self::Control,
            Purpose::CaRenew | Purpose::CaRenewCommit | Purpose::StateSync => Self::AdminAndSync,
            Purpose::Artifact => Self::Artifact,
        }
    }
}

/// Capacity and byte budget limits for a standard FIFO inbound queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueLimits {
    pub max_items: usize,
    pub max_bytes: usize,
}

impl QueueLimits {
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_items == 0 || self.max_bytes == 0 {
            return Err(TransportError::InvalidConfig(
                "queue max_items and max_bytes must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Capacity, byte budget, and mutual lane reservations for `admin_and_sync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminSyncQueueLimits {
    pub max_items: usize,
    pub max_bytes: usize,
    pub reserved_sync_items: usize,
    pub reserved_sync_bytes: usize,
    pub reserved_renew_items: usize,
    pub reserved_renew_bytes: usize,
}

impl Default for AdminSyncQueueLimits {
    fn default() -> Self {
        Self {
            max_items: DEFAULT_ADMIN_SYNC_CAP,
            max_bytes: DEFAULT_ADMIN_SYNC_BYTES,
            reserved_sync_items: DEFAULT_ADMIN_SYNC_RESERVED_SYNC_CAP,
            reserved_sync_bytes: DEFAULT_ADMIN_SYNC_RESERVED_SYNC_BYTES,
            reserved_renew_items: DEFAULT_ADMIN_SYNC_RESERVED_RENEW_CAP,
            reserved_renew_bytes: DEFAULT_ADMIN_SYNC_RESERVED_RENEW_BYTES,
        }
    }
}

impl AdminSyncQueueLimits {
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_items == 0 || self.max_bytes == 0 {
            return Err(TransportError::InvalidConfig(
                "admin_and_sync max_items and max_bytes must be non-zero",
            ));
        }
        if self.reserved_sync_items == 0
            || self.reserved_sync_bytes == 0
            || self.reserved_renew_items == 0
            || self.reserved_renew_bytes == 0
        {
            return Err(TransportError::InvalidConfig(
                "admin_and_sync lane reservations must be non-zero",
            ));
        }
        if self
            .reserved_sync_items
            .saturating_add(self.reserved_renew_items)
            > self.max_items
        {
            return Err(TransportError::InvalidConfig(
                "admin_and_sync reserved item slots exceed max_items",
            ));
        }
        if self
            .reserved_sync_bytes
            .saturating_add(self.reserved_renew_bytes)
            > self.max_bytes
        {
            return Err(TransportError::InvalidConfig(
                "admin_and_sync reserved byte budgets exceed max_bytes",
            ));
        }
        Ok(())
    }
}

/// Combined limits for all four inbound queues (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InboundQueuesConfig {
    pub deliver: QueueLimits,
    pub control: QueueLimits,
    pub admin_and_sync: AdminSyncQueueLimits,
    pub artifact: QueueLimits,
}

impl Default for InboundQueuesConfig {
    fn default() -> Self {
        Self {
            deliver: QueueLimits {
                max_items: DEFAULT_DELIVER_CAP,
                max_bytes: DEFAULT_DELIVER_BYTES,
            },
            control: QueueLimits {
                max_items: DEFAULT_CONTROL_CAP,
                max_bytes: DEFAULT_CONTROL_BYTES,
            },
            admin_and_sync: AdminSyncQueueLimits::default(),
            artifact: QueueLimits {
                max_items: DEFAULT_ARTIFACT_CAP,
                max_bytes: DEFAULT_ARTIFACT_BYTES,
            },
        }
    }
}

impl InboundQueuesConfig {
    pub fn validate(&self) -> Result<(), TransportError> {
        self.deliver.validate()?;
        self.control.validate()?;
        self.admin_and_sync.validate()?;
        self.artifact.validate()?;
        Ok(())
    }
}

/// Operational metrics exposed per inbound queue for `doctor` (§4.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QueueMetrics {
    pub dropped_full: u64,
    pub dropped_closed: u64,
    pub dropped_oversize: u64,
    pub dropped_rate_limited: u64,
    pub current_depth: usize,
    pub max_depth: usize,
    pub bytes_used: usize,
    pub max_bytes_used: usize,
    pub last_queue_wait_ms: u64,
    pub max_queue_wait_ms: u64,
}

/// Snapshot of metrics for all four inbound queues.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InboundMetricsSnapshot {
    pub deliver: QueueMetrics,
    pub control: QueueMetrics,
    pub admin_and_sync: QueueMetrics,
    pub artifact: QueueMetrics,
}

/// Dequeued inbound item annotated with queue wait timing.
#[derive(Debug)]
pub struct QueuedItem<T> {
    pub purpose: Purpose,
    pub raw_bytes: usize,
    pub enqueued_at_ms: u64,
    pub queue_wait_ms: u64,
    pub item: T,
}

struct StoredItem<T> {
    purpose: Purpose,
    raw_bytes: usize,
    enqueued_at_ms: u64,
    item: T,
}

enum LaneStorage<T> {
    Fifo {
        limits: QueueLimits,
        items: VecDeque<StoredItem<T>>,
    },
    AdminSync {
        limits: AdminSyncQueueLimits,
        sync_items: VecDeque<StoredItem<T>>,
        sync_bytes: usize,
        /// `CaRenewCommit` prioritized ahead of `CaRenew` inside the renew turn.
        renew_commit_items: VecDeque<StoredItem<T>>,
        renew_items: VecDeque<StoredItem<T>>,
        renew_bytes: usize,
        prefer_sync_next: bool,
    },
}

struct QueueState<T> {
    closed: bool,
    metrics: QueueMetrics,
    storage: LaneStorage<T>,
}

/// Single bounded inbound queue enforcing raw size cap, item cap, byte budget,
/// multi-consumer safe notification, and `Full` vs `Closed` distinction.
pub struct InboundQueue<T> {
    kind: QueueKind,
    clock: Arc<dyn Clock>,
    state: Mutex<QueueState<T>>,
    notify: Notify,
}

impl<T> InboundQueue<T> {
    pub fn new(kind: QueueKind, limits: QueueLimits, clock: Arc<dyn Clock>) -> Self {
        Self {
            kind,
            clock,
            state: Mutex::new(QueueState {
                closed: false,
                metrics: QueueMetrics::default(),
                storage: LaneStorage::Fifo {
                    limits,
                    items: VecDeque::new(),
                },
            }),
            notify: Notify::new(),
        }
    }

    pub fn new_admin_and_sync(limits: AdminSyncQueueLimits, clock: Arc<dyn Clock>) -> Self {
        Self {
            kind: QueueKind::AdminAndSync,
            clock,
            state: Mutex::new(QueueState {
                closed: false,
                metrics: QueueMetrics::default(),
                storage: LaneStorage::AdminSync {
                    limits,
                    sync_items: VecDeque::new(),
                    sync_bytes: 0,
                    renew_commit_items: VecDeque::new(),
                    renew_items: VecDeque::new(),
                    renew_bytes: 0,
                    prefer_sync_next: true,
                },
            }),
            notify: Notify::new(),
        }
    }

    pub const fn kind(&self) -> QueueKind {
        self.kind
    }

    /// Validates raw payload size before enqueueing and enforces capacity/byte budgets.
    pub fn try_enqueue(
        &self,
        purpose: Purpose,
        raw_bytes: usize,
        item: T,
    ) -> Result<(), TransportError> {
        let max_allowed = purpose.max_encoded_envelope_bytes();
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if raw_bytes > max_allowed {
            guard.metrics.dropped_oversize = guard.metrics.dropped_oversize.saturating_add(1);
            return Err(TransportError::SizeLimit {
                purpose,
                actual: raw_bytes,
                max: max_allowed,
            });
        }
        if guard.closed {
            guard.metrics.dropped_closed = guard.metrics.dropped_closed.saturating_add(1);
            return Err(TransportError::QueueClosed { queue: self.kind });
        }
        let now_ms = self.clock.now_ms();
        let current_depth = guard.metrics.current_depth;
        let bytes_used = guard.metrics.bytes_used;
        let stored = StoredItem {
            purpose,
            raw_bytes,
            enqueued_at_ms: now_ms,
            item,
        };
        let pushed = match &mut guard.storage {
            LaneStorage::Fifo { limits, items } => {
                if current_depth >= limits.max_items
                    || bytes_used.saturating_add(raw_bytes) > limits.max_bytes
                {
                    false
                } else {
                    items.push_back(stored);
                    true
                }
            }
            LaneStorage::AdminSync {
                limits,
                sync_items,
                sync_bytes,
                renew_commit_items,
                renew_items,
                renew_bytes,
                ..
            } => {
                let is_sync = purpose == Purpose::StateSync;
                let total_after_items = current_depth.saturating_add(1);
                let total_after_bytes = bytes_used.saturating_add(raw_bytes);
                let renew_count = renew_commit_items.len().saturating_add(renew_items.len());
                if total_after_items > limits.max_items || total_after_bytes > limits.max_bytes {
                    false
                } else if is_sync {
                    let needed_renew_items =
                        limits.reserved_renew_items.saturating_sub(renew_count);
                    let needed_renew_bytes =
                        limits.reserved_renew_bytes.saturating_sub(*renew_bytes);
                    if total_after_items.saturating_add(needed_renew_items) > limits.max_items
                        || total_after_bytes.saturating_add(needed_renew_bytes) > limits.max_bytes
                    {
                        false
                    } else {
                        *sync_bytes = sync_bytes.saturating_add(raw_bytes);
                        sync_items.push_back(stored);
                        true
                    }
                } else {
                    let needed_sync_items =
                        limits.reserved_sync_items.saturating_sub(sync_items.len());
                    let needed_sync_bytes = limits.reserved_sync_bytes.saturating_sub(*sync_bytes);
                    if total_after_items.saturating_add(needed_sync_items) > limits.max_items
                        || total_after_bytes.saturating_add(needed_sync_bytes) > limits.max_bytes
                    {
                        false
                    } else {
                        *renew_bytes = renew_bytes.saturating_add(raw_bytes);
                        if purpose == Purpose::CaRenewCommit {
                            renew_commit_items.push_back(stored);
                        } else {
                            renew_items.push_back(stored);
                        }
                        true
                    }
                }
            }
        };
        if !pushed {
            guard.metrics.dropped_full = guard.metrics.dropped_full.saturating_add(1);
            return Err(TransportError::QueueFull { queue: self.kind });
        }
        guard.metrics.current_depth = current_depth.saturating_add(1);
        guard.metrics.max_depth = guard.metrics.max_depth.max(guard.metrics.current_depth);
        guard.metrics.bytes_used = bytes_used.saturating_add(raw_bytes);
        guard.metrics.max_bytes_used = guard.metrics.max_bytes_used.max(guard.metrics.bytes_used);
        drop(guard);
        self.notify.notify_one();
        Ok(())
    }

    /// Non-blocking receive; returns `None` when empty.
    pub fn try_recv(&self) -> Option<QueuedItem<T>> {
        let (queued, has_more) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let stored = pop_locked(&mut guard.storage)?;
            let now_ms = self.clock.now_ms();
            let wait_ms = now_ms.saturating_sub(stored.enqueued_at_ms);
            guard.metrics.current_depth = guard.metrics.current_depth.saturating_sub(1);
            guard.metrics.bytes_used = guard.metrics.bytes_used.saturating_sub(stored.raw_bytes);
            guard.metrics.last_queue_wait_ms = wait_ms;
            guard.metrics.max_queue_wait_ms = guard.metrics.max_queue_wait_ms.max(wait_ms);
            let more = guard.metrics.current_depth > 0;
            (
                QueuedItem {
                    purpose: stored.purpose,
                    raw_bytes: stored.raw_bytes,
                    enqueued_at_ms: stored.enqueued_at_ms,
                    queue_wait_ms: wait_ms,
                    item: stored.item,
                },
                more,
            )
        };
        if has_more {
            // Ensure another concurrently parked consumer is woken when backlog remains.
            self.notify.notify_one();
        }
        Some(queued)
    }

    /// Waits asynchronously for the next item; returns `None` only after close and drain.
    /// Uses `enable()` before checking queue state to avoid multi-consumer lost wakeups.
    pub async fn recv(&self) -> Option<QueuedItem<T>> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(item) = self.try_recv() {
                return Some(item);
            }
            {
                let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if guard.closed && guard.metrics.current_depth == 0 {
                    return None;
                }
            }
            notified.await;
        }
    }

    /// Marks the queue closed so subsequent enqueues fail with `QueueClosed`.
    /// Existing queued items remain drainable by consumers.
    pub fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        drop(guard);
        self.notify.notify_waiters();
    }

    /// Increments the pre-auth rate-limited drop counter for this queue.
    pub fn record_rate_limited(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.metrics.dropped_rate_limited = guard.metrics.dropped_rate_limited.saturating_add(1);
    }

    /// Increments the pre-enqueue oversize drop counter without copying payload bytes.
    pub fn record_oversize(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.metrics.dropped_oversize = guard.metrics.dropped_oversize.saturating_add(1);
    }

    pub fn metrics(&self) -> QueueMetrics {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).metrics
    }
}

fn pop_locked<T>(storage: &mut LaneStorage<T>) -> Option<StoredItem<T>> {
    match storage {
        LaneStorage::Fifo { items, .. } => items.pop_front(),
        LaneStorage::AdminSync {
            sync_items,
            sync_bytes,
            renew_commit_items,
            renew_items,
            renew_bytes,
            prefer_sync_next,
            ..
        } => {
            let renew_empty = renew_commit_items.is_empty() && renew_items.is_empty();
            let take_sync = match (sync_items.is_empty(), renew_empty) {
                (true, true) => return None,
                (false, true) => true,
                (true, false) => false,
                (false, false) => {
                    let choice = *prefer_sync_next;
                    *prefer_sync_next = !choice;
                    choice
                }
            };
            if take_sync {
                let item = sync_items.pop_front()?;
                *sync_bytes = sync_bytes.saturating_sub(item.raw_bytes);
                Some(item)
            } else {
                // Prioritize CaRenewCommit ahead of CaRenew inside the renew turn.
                let item = renew_commit_items
                    .pop_front()
                    .or_else(|| renew_items.pop_front())?;
                *renew_bytes = renew_bytes.saturating_sub(item.raw_bytes);
                Some(item)
            }
        }
    }
}

/// Set of all four isolated inbound queues routed by Protocol v2 `Purpose`.
pub struct InboundQueueSet<T> {
    pub deliver: Arc<InboundQueue<T>>,
    pub control: Arc<InboundQueue<T>>,
    pub admin_and_sync: Arc<InboundQueue<T>>,
    pub artifact: Arc<InboundQueue<T>>,
}

impl<T> Clone for InboundQueueSet<T> {
    fn clone(&self) -> Self {
        Self {
            deliver: Arc::clone(&self.deliver),
            control: Arc::clone(&self.control),
            admin_and_sync: Arc::clone(&self.admin_and_sync),
            artifact: Arc::clone(&self.artifact),
        }
    }
}

impl<T> InboundQueueSet<T> {
    pub fn new(
        config: &InboundQueuesConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            deliver: Arc::new(InboundQueue::new(
                QueueKind::Deliver,
                config.deliver,
                Arc::clone(&clock),
            )),
            control: Arc::new(InboundQueue::new(
                QueueKind::Control,
                config.control,
                Arc::clone(&clock),
            )),
            admin_and_sync: Arc::new(InboundQueue::new_admin_and_sync(
                config.admin_and_sync,
                Arc::clone(&clock),
            )),
            artifact: Arc::new(InboundQueue::new(
                QueueKind::Artifact,
                config.artifact,
                clock,
            )),
        })
    }

    pub fn queue_for(&self, purpose: Purpose) -> &Arc<InboundQueue<T>> {
        match QueueKind::for_purpose(purpose) {
            QueueKind::Deliver => &self.deliver,
            QueueKind::Control => &self.control,
            QueueKind::AdminAndSync => &self.admin_and_sync,
            QueueKind::Artifact => &self.artifact,
        }
    }

    pub fn try_enqueue(
        &self,
        purpose: Purpose,
        raw_bytes: usize,
        item: T,
    ) -> Result<(), TransportError> {
        self.queue_for(purpose)
            .try_enqueue(purpose, raw_bytes, item)
    }

    pub fn close_all(&self) {
        self.deliver.close();
        self.control.close();
        self.admin_and_sync.close();
        self.artifact.close();
    }

    pub fn metrics_snapshot(&self) -> InboundMetricsSnapshot {
        InboundMetricsSnapshot {
            deliver: self.deliver.metrics(),
            control: self.control.metrics(),
            admin_and_sync: self.admin_and_sync.metrics(),
            artifact: self.artifact.metrics(),
        }
    }
}

/// Opaque transport-layer peer identifier used for pre-verification fairness (§4.2).
/// Never populated from an unverified `sender_node` envelope field.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TransportPeerId(pub String);

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    last_refill_ms: u64,
    last_seen_ms: u64,
}

impl TokenBucket {
    fn new(burst: u32, now_ms: u64) -> Self {
        Self {
            tokens: f64::from(burst),
            last_refill_ms: now_ms,
            last_seen_ms: now_ms,
        }
    }

    fn take(&mut self, tokens_per_sec: u32, burst: u32, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.last_refill_ms);
        if elapsed_ms > 0 {
            let added = (elapsed_ms as f64 / 1000.0) * f64::from(tokens_per_sec);
            self.tokens = (self.tokens + added).min(f64::from(burst));
            self.last_refill_ms = now_ms;
        }
        self.last_seen_ms = now_ms;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Pre-verification rate limiter configuration (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreAuthRateLimitConfig {
    pub tokens_per_sec: u32,
    pub burst: u32,
    pub max_tracked_peers: usize,
}

impl Default for PreAuthRateLimitConfig {
    fn default() -> Self {
        Self {
            tokens_per_sec: 100,
            burst: 200,
            max_tracked_peers: 1024,
        }
    }
}

impl PreAuthRateLimitConfig {
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.tokens_per_sec == 0 || self.burst == 0 || self.max_tracked_peers == 0 {
            return Err(TransportError::InvalidConfig(
                "pre-auth rate limit parameters must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Bounded per-key token bucket applied before signature verification (§4.2).
///
/// When used with a backend that exposes per-peer transport IDs (such as `InMemoryBus`),
/// enforces per-peer fairness. On stable Zenoh 1.10.2 callbacks where peer identity is
/// not exposed, acts as a global per-purpose ingress cap.
pub struct PreAuthPeerLimiter {
    config: PreAuthRateLimitConfig,
    clock: Arc<dyn Clock>,
    buckets: Mutex<HashMap<TransportPeerId, TokenBucket>>,
}

impl PreAuthPeerLimiter {
    pub fn new(
        config: PreAuthRateLimitConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            config,
            clock,
            buckets: Mutex::new(HashMap::new()),
        })
    }

    /// Returns `true` if `peer` is allowed to enqueue another unverified frame.
    pub fn allow(&self, peer: &TransportPeerId) -> bool {
        let now_ms = self.clock.now_ms();
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        if !buckets.contains_key(peer) {
            if buckets.len() >= self.config.max_tracked_peers
                && let Some(evict_key) = buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen_ms)
                    .map(|(k, _)| k.clone())
            {
                buckets.remove(&evict_key);
            }
            buckets.insert(peer.clone(), TokenBucket::new(self.config.burst, now_ms));
        }
        let Some(bucket) = buckets.get_mut(peer) else {
            return false;
        };
        bucket.take(self.config.tokens_per_sec, self.config.burst, now_ms)
    }
}

/// Post-verification per-`sender_node` fairness configuration (§4.2).
/// Enforced by the daemon after `un-agent-link-protocol` signature verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PostAuthSenderConfig {
    pub max_concurrent_per_sender: usize,
    pub overloaded_ack_per_sec: u32,
    pub overloaded_ack_burst: u32,
    pub max_tracked_senders: usize,
}

impl Default for PostAuthSenderConfig {
    fn default() -> Self {
        Self {
            max_concurrent_per_sender: 4,
            overloaded_ack_per_sec: 5,
            overloaded_ack_burst: 10,
            max_tracked_senders: 1024,
        }
    }
}

impl PostAuthSenderConfig {
    pub fn validate(&self) -> Result<(), TransportError> {
        if self.max_concurrent_per_sender == 0
            || self.overloaded_ack_per_sec == 0
            || self.overloaded_ack_burst == 0
            || self.max_tracked_senders == 0
        {
            return Err(TransportError::InvalidConfig(
                "post-auth sender limit parameters must be non-zero",
            ));
        }
        Ok(())
    }
}

struct SenderState {
    in_flight: usize,
    ack_bucket: TokenBucket,
    last_seen_ms: u64,
}

/// Post-verification per-verified-`sender_node` concurrency and overloaded-ACK limiter (§4.2).
pub struct PostAuthSenderLimiter {
    config: PostAuthSenderConfig,
    clock: Arc<dyn Clock>,
    senders: Arc<Mutex<HashMap<NodeName, SenderState>>>,
}

impl PostAuthSenderLimiter {
    pub fn new(
        config: PostAuthSenderConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        Ok(Self {
            config,
            clock,
            senders: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Acquires a concurrency slot for a verified `sender_node`.
    /// The slot is automatically released when the returned permit is dropped.
    pub fn try_acquire_sender(&self, sender: &NodeName) -> Option<SenderConcurrencyPermit> {
        let now_ms = self.clock.now_ms();
        let mut senders = self.senders.lock().unwrap_or_else(|e| e.into_inner());
        if !senders.contains_key(sender) {
            if senders.len() >= self.config.max_tracked_senders {
                let evict_key = senders
                    .iter()
                    .filter(|(_, s)| s.in_flight == 0)
                    .min_by_key(|(_, s)| s.last_seen_ms)
                    .map(|(k, _)| k.clone())?;
                senders.remove(&evict_key);
            }
            senders.insert(
                sender.clone(),
                SenderState {
                    in_flight: 0,
                    ack_bucket: TokenBucket::new(self.config.overloaded_ack_burst, now_ms),
                    last_seen_ms: now_ms,
                },
            );
        }
        let state = senders.get_mut(sender)?;
        state.last_seen_ms = now_ms;
        if state.in_flight >= self.config.max_concurrent_per_sender {
            return None;
        }
        state.in_flight += 1;
        Some(SenderConcurrencyPermit {
            sender: sender.clone(),
            senders: Arc::clone(&self.senders),
        })
    }

    /// Rate-limits signed `SignedAckV2 { status: Overloaded }` replies per verified sender (§4.2).
    pub fn allow_overloaded_ack(&self, sender: &NodeName) -> bool {
        let now_ms = self.clock.now_ms();
        let mut senders = self.senders.lock().unwrap_or_else(|e| e.into_inner());
        if !senders.contains_key(sender) {
            if senders.len() >= self.config.max_tracked_senders {
                let Some(evict_key) = senders
                    .iter()
                    .filter(|(_, s)| s.in_flight == 0)
                    .min_by_key(|(_, s)| s.last_seen_ms)
                    .map(|(k, _)| k.clone())
                else {
                    return false;
                };
                senders.remove(&evict_key);
            }
            senders.insert(
                sender.clone(),
                SenderState {
                    in_flight: 0,
                    ack_bucket: TokenBucket::new(self.config.overloaded_ack_burst, now_ms),
                    last_seen_ms: now_ms,
                },
            );
        }
        let Some(state) = senders.get_mut(sender) else {
            return false;
        };
        state.last_seen_ms = now_ms;
        state.ack_bucket.take(
            self.config.overloaded_ack_per_sec,
            self.config.overloaded_ack_burst,
            now_ms,
        )
    }

    /// Returns current in-flight count for `sender` (useful for tests/diagnostics).
    pub fn in_flight_for(&self, sender: &NodeName) -> usize {
        self.senders
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(sender)
            .map_or(0, |s| s.in_flight)
    }
}

/// RAII permit releasing a verified sender's concurrency slot on drop.
#[must_use]
pub struct SenderConcurrencyPermit {
    sender: NodeName,
    senders: Arc<Mutex<HashMap<NodeName, SenderState>>>,
}

impl Drop for SenderConcurrencyPermit {
    fn drop(&mut self) {
        let mut senders = self.senders.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(state) = senders.get_mut(&self.sender) {
            state.in_flight = state.in_flight.saturating_sub(1);
        }
    }
}

/// Bounded in-flight byte budget guarding simultaneous decrypt/decompress buffers (§4.1).
/// Enforced by the daemon during post-dequeue payload processing.
pub struct InFlightByteBudget {
    max_bytes: usize,
    used_bytes: Arc<Mutex<usize>>,
}

impl InFlightByteBudget {
    pub fn new(max_bytes: usize) -> Result<Self, TransportError> {
        if max_bytes == 0 {
            return Err(TransportError::InvalidConfig(
                "in-flight byte budget must be non-zero",
            ));
        }
        Ok(Self {
            max_bytes,
            used_bytes: Arc::new(Mutex::new(0)),
        })
    }

    pub fn try_acquire(&self, bytes: usize) -> Option<ByteBudgetPermit> {
        let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
        let next = used.checked_add(bytes)?;
        if next > self.max_bytes {
            return None;
        }
        *used = next;
        Some(ByteBudgetPermit {
            bytes,
            used_bytes: Arc::clone(&self.used_bytes),
        })
    }

    pub fn used_bytes(&self) -> usize {
        *self.used_bytes.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// RAII permit releasing reserved in-flight bytes on drop.
#[must_use]
pub struct ByteBudgetPermit {
    bytes: usize,
    used_bytes: Arc<Mutex<usize>>,
}

impl Drop for ByteBudgetPermit {
    fn drop(&mut self) {
        let mut used = self.used_bytes.lock().unwrap_or_else(|e| e.into_inner());
        *used = used.saturating_sub(self.bytes);
    }
}
