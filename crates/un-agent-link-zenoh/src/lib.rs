//! Official Zenoh wire binding for U.N. AgentLink Protocol v2 (`docs/zenoh-transport.md`).
//!
//! By default this crate compiles with zero Zenoh dependency and provides:
//! - Strict `ual/v2/c/<cluster_id_hex>/...` key expression builders and parsers
//! - Four separated bounded inbound queues with byte budgets and mutual `admin_and_sync` reservations
//! - Two-stage fairness limiters (pre-auth rate limit + post-auth per-sender concurrency/ACK limit)
//! - Outbound per-destination concurrency scheduling and active-issuer rediscovery classification
//! - `InMemoryBackend` for deterministic, socket-free fault-injection testing
//!
//! Enable feature `zenoh-transport` to build the real mTLS `TransportController`.

#![forbid(unsafe_code)]

pub mod backend;
pub mod error;
pub mod keys;
pub mod queue;
pub mod scheduler;
#[cfg(feature = "zenoh-transport")]
pub mod zenoh_backend;

pub use backend::{
    ArtifactSendRoute, ConnectionMode, FaultAction, FaultPlan, InMemoryBus, InMemoryNode,
    InboundItem, InboundPublication, InboundQuery, IpcProbeResult, MAX_WILDCARD_REPLIES,
    ReloadBackoffSnapshot, ReloadBackoffState, ReloadStrategy, ReplyHandle, TlsCredentials,
    TransportConfig, WildcardReply, decide_artifact_transport, validate_tls_endpoint,
};
pub use error::{RebindPhase, RediscoveryReason, StopRebindError, TransportError};
pub use keys::{EndpointKind, KeyExprV2, V2_PREFIX, max_reply_bytes};
pub use queue::{
    AdminSyncQueueLimits, ByteBudgetPermit, Clock, DEFAULT_ADMIN_SYNC_BYTES,
    DEFAULT_ADMIN_SYNC_CAP, DEFAULT_ADMIN_SYNC_RESERVED_RENEW_BYTES,
    DEFAULT_ADMIN_SYNC_RESERVED_RENEW_CAP, DEFAULT_ADMIN_SYNC_RESERVED_SYNC_BYTES,
    DEFAULT_ADMIN_SYNC_RESERVED_SYNC_CAP, DEFAULT_ARTIFACT_BYTES, DEFAULT_ARTIFACT_CAP,
    DEFAULT_CONTROL_BYTES, DEFAULT_CONTROL_CAP, DEFAULT_DELIVER_BYTES, DEFAULT_DELIVER_CAP,
    InFlightByteBudget, InboundMetricsSnapshot, InboundQueue, InboundQueueSet, InboundQueuesConfig,
    ManualClock, PostAuthSenderConfig, PostAuthSenderLimiter, PreAuthPeerLimiter,
    PreAuthRateLimitConfig, QueueKind, QueueLimits, QueueMetrics, QueuedItem,
    SenderConcurrencyPermit, SystemClock, TransportPeerId,
};
pub use scheduler::{
    DEFAULT_MAX_GLOBAL_IN_FLIGHT, DEFAULT_MAX_IN_FLIGHT_PER_DEST, GlobalPermit, OutboundMetrics,
    OutboundScheduler, OutboundSchedulerConfig, classify_active_issuer_reply,
};
#[cfg(feature = "zenoh-transport")]
pub use zenoh_backend::{
    DrainOutcome, FinishedReload, InboundReceivers, MAX_UNICAST_VERIFY_CANDIDATES,
    MAX_ZENOH_ACCEPT_PENDING, MAX_ZENOH_RX_MESSAGE_SIZE, MAX_ZENOH_SESSIONS, OutboundClient,
    PreparedReload, SwappedReload, TransportController, TransportDiagnostics, build_zenoh_config,
    reload_stop_then_rebind,
};
