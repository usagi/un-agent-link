//! Protocol v2 isolated persistence layer, loopback Streamable HTTP MCP server,
//! per-agent Bearer token store, saved-sessions v2, and client config dialects.

pub mod artifact_journal;
pub mod floor;
pub mod mcp_dialects;
pub mod mcp_http;
pub mod saved_sessions;
pub mod store;
pub mod tokens;

pub use artifact_journal::{
    ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig, ArtifactReconcileReport,
    ArtifactStoreOutcome, DEFAULT_GLOBAL_ARTIFACT_QUOTA, DEFAULT_PER_SENDER_ARTIFACT_QUOTA,
    StagedArtifactHandle, reconcile_artifacts_on_startup, stage_and_commit_artifact,
    stage_artifact_up_to_rename,
};
pub use floor::{ExternalFloorMarker, FloorError, read_floor, write_floor_atomic};
pub use mcp_dialects::{
    ChangeKind, ClientDialect, DialectEditResult, DialectError, EditOp, EditOptions, TransportSpec,
    edit_client_config,
};
pub use mcp_http::{
    DEFAULT_ARTIFACT_SLICE_BYTES, DEFAULT_MCP_HTTP_PORT, MAX_ARTIFACT_SLICE_BYTES,
    MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES, McpHttpConfig, McpHttpError, McpHttpHandle,
    McpHttpServer, system_now_unix,
};
pub use saved_sessions::{
    DEFAULT_SAVED_SESSION_TTL_SECS, MAX_SAVED_SESSIONS, SAVED_SESSIONS_VERSION, SavedSessionEntry,
    SavedSessionsError, SavedSessionsStore,
};
pub use store::{
    ArtifactMetadataRecord, AskRetryRequest, ConsultationRecord, ConsultationState,
    DeliverApplyOutcome, DeliveryState, IssuerRenewalOutcome, NodeRenewalRecord, NodeRenewalStage,
    PendingRenewalRevocation, ProgressApplyOutcome, ProgressRecord, ReplayCheckResult,
    RetryOutcome, V2_APPLICATION_ID, V2_SCHEMA_VERSION, V2Store, V2StoreError,
};
pub use tokens::{
    AuthenticatedToken, RotationPhase, RotationRecord, TOKEN_STORE_VERSION, TokenError,
    TokenRecord, TokenStatus, TokenStore, valid_agent_name,
};
