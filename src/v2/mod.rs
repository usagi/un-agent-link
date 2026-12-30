//! Protocol v2 isolated persistence layer, loopback Streamable HTTP MCP server,
//! per-agent Bearer token store, saved-sessions v2, client config dialects,
//! daemon runtime dispatcher, TCP onboarding, live TLS reload, and CLI contract.

pub mod admin_ipc;
pub mod artifact_journal;
pub mod cli;
pub mod cli_contract;
pub mod daemon;
mod extension;
pub mod floor;
mod live_progress;
pub mod mcp_dialects;
pub mod mcp_http;
pub mod onboarding;
pub mod outbox_worker;
pub mod reload;
pub mod runtime;
pub mod saved_sessions;
pub mod store;
pub mod tokens;

pub use admin_ipc::{
    ADMIN_IPC_IO_TIMEOUT, ADMIN_IPC_VERSION, AdminIpcCommand, AdminIpcEndpoint, AdminIpcHandler,
    AdminIpcReplySink, AdminIpcRequest, AdminIpcResponse, AdminIpcRevokeScope, AdminIpcServer,
    MAX_ADMIN_IPC_FRAME, call_admin_ipc, call_admin_ipc_invite,
};
pub use artifact_journal::{
    ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig, ArtifactReconcileReport,
    ArtifactStoreOutcome, DEFAULT_GLOBAL_ARTIFACT_QUOTA, DEFAULT_PER_SENDER_ARTIFACT_QUOTA,
    DEFAULT_STALE_ARTIFACT_SECS, StagedArtifactHandle, reconcile_artifacts_on_startup,
    reconcile_stale_artifacts_periodic, stage_and_commit_artifact,
    stage_and_commit_artifact_shared, stage_and_commit_artifact_with_outbox_shared,
    stage_artifact_up_to_rename,
};
pub use cli::run_v2_cli;
pub use cli_contract::{
    CLI_CONTRACT_VERSION, DoctorV2Report, QueueMetricsSummary, TransportDiagSummary,
    WorkerJsonError, WorkerJsonResponse, build_doctor_v2_report,
};
#[cfg(feature = "zenoh")]
pub use daemon::start_v2_daemon;
pub use daemon::{
    DEFAULT_CA_BACKUP_ITERATIONS, MAX_INVITE_MINUTES, ProfileAccess, ProfileLock,
    V2_CONFIG_VERSION, V2_X25519_VERSION, V2DaemonError, V2DaemonHandle, V2DaemonOptions,
    V2InitOptions, V2InitSummary, V2NodeConfig, V2ProfileDir, acquire_profile_access, decode_pem,
    default_v2_dir, encode_pem, export_v2_ca_backup, import_v2_ca_backup, init_v2_cluster,
    is_profile_daemon_running, load_known_peers, load_v2_identity_and_store, load_x25519_keys,
    override_v2_recovery_single_peer, promote_v2_issuer, revoke_v2_target,
    revoke_v2_target_with_selector, save_enrolled_v2_node, save_known_peers, save_x25519_keys,
    start_v2_daemon_with_in_memory, try_acquire_profile_lock,
};
pub use floor::{
    ExternalFloorMarker, FLOOR_MARKER_VERSION, FloorError, FloorMatch, MAX_FLOOR_DIGESTS,
    PendingFloorMarker, read_floor, write_floor_atomic,
};
pub use mcp_dialects::{
    ChangeKind, ClientDialect, DialectEditResult, DialectError, EditOp, EditOptions, TransportSpec,
    edit_client_config,
};
pub use mcp_http::{
    DEFAULT_ARTIFACT_SLICE_BYTES, DEFAULT_MCP_HTTP_PORT, MAX_ARTIFACT_SLICE_BYTES,
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, McpHttpConfig, McpHttpError, McpHttpHandle,
    McpHttpServer, OutboundMcpEvent, system_now_unix,
};
pub use onboarding::{
    ApproveAdminParams, EnrolledNodeArtifacts, InviteIssuerParams, InviteJoinerParams,
    ONBOARDING_IO_TIMEOUT, OnboardingTransportError, SAS_CONFIRM_TIMEOUT, read_frame,
    read_frame_after_wait, run_approve_admin_tcp_offline, run_approve_admin_tcp_with_hook,
    run_approve_waiter_tcp, run_invite_issuer_tcp, run_invite_issuer_tcp_with_hook,
    run_invite_joiner_tcp, run_invite_joiner_tcp_with_artifacts, run_invite_joiner_tcp_with_hook,
    run_invite_joiner_tcp_with_hooks, write_frame,
};
pub use outbox_worker::{
    OutboxDispatchStats, OutboxWorkerConfig, OutboxWorkerHandle, SwappableOutboundTransport,
    V2OutboundTransport, process_due_outbox_once, spawn_outbox_worker,
};
#[cfg(feature = "zenoh")]
pub use reload::{LiveReloadError, execute_live_reload, execute_live_reload_with_outbound};
pub use reload::{load_reload_backoff, save_reload_backoff, should_auto_renew};
#[cfg(feature = "zenoh")]
pub use runtime::spawn_zenoh_workers;
pub use runtime::{
    DaemonIdentity, InboundAction, IssuerReadinessCheck, MaintenanceReport, PeerDirectory,
    PeerSnapshotRecord, SseNotifier, StateSyncStepOutcome, V2DaemonRuntime, WorkerHandles,
    spawn_in_memory_workers,
};
pub use saved_sessions::{
    DEFAULT_SAVED_SESSION_TTL_SECS, MAX_SAVED_SESSIONS, MAX_SLOT_HINT_LEN, MAX_THREAD_ID_LEN,
    SAVED_SESSIONS_VERSION, SavedSessionEntry, SavedSessionsError, SavedSessionsStore,
};
pub use store::{
    ApproveEnrollmentRecord, ArtifactMetadataRecord, AskRetryRequest, ConsultationRecord,
    ConsultationState, DEFAULT_OUTBOX_IN_FLIGHT_LEASE_SECS, DEFAULT_RECORD_RETENTION_SECS,
    DeliverApplyOutcome, DeliveryState, ExistingRenewalRecord, InboxPage, InboxPageCursor,
    InviteEnrollmentRecord, InviteRecord, IssuerRenewalOutcome, MAX_INBOX_LIST_LIMIT,
    MAX_OPEN_CONSULTATIONS_PER_SENDER, MAX_OUTBOX_LIFETIME_SECS, MAX_PENDING_OUTBOX_BYTES,
    MAX_PENDING_OUTBOX_ROWS, MAX_PERSISTENT_REPLAY_PER_SENDER, NodeRenewalRecord, NodeRenewalStage,
    OutboxItem, OutboxKind, OutboxState, PeerSyncRecord, PendingRenewalRevocation,
    PersistedReplayOutcome, ProgressApplyOutcome, ProgressRecord, PruneReport, RecoveryAuditRecord,
    RecoveryCompletion, ReplayCheckResult, RetryOutcome, V2_APPLICATION_ID, V2_SCHEMA_VERSION,
    V2Store, V2StoreError, VerifiedSyncEvidence,
};
pub use tokens::{
    AuthenticatedToken, RotationPhase, RotationRecord, TOKEN_STORE_VERSION, TokenError,
    TokenRecord, TokenStatus, TokenStore, valid_agent_name,
};
