//! Protocol v2 isolated persistence layer: SQLite state store, external trust floor,
//! durable `retry_key` idempotency, two-phase renewal state, and crash-safe artifact journal.

pub mod artifact_journal;
pub mod floor;
pub mod store;

pub use artifact_journal::{
    ARTIFACT_POST_ANSWER_WINDOW_SECS, ArtifactJournalConfig, ArtifactReconcileReport,
    ArtifactStoreOutcome, DEFAULT_GLOBAL_ARTIFACT_QUOTA, DEFAULT_PER_SENDER_ARTIFACT_QUOTA,
    StagedArtifactHandle, reconcile_artifacts_on_startup, stage_and_commit_artifact,
    stage_artifact_up_to_rename,
};
pub use floor::{ExternalFloorMarker, FloorError, read_floor, write_floor_atomic};
pub use store::{
    AskRetryRequest, ConsultationRecord, ConsultationState, DeliverApplyOutcome, DeliveryState,
    IssuerRenewalOutcome, NodeRenewalRecord, NodeRenewalStage, PendingRenewalRevocation,
    ProgressApplyOutcome, ProgressRecord, ReplayCheckResult, RetryOutcome, V2_APPLICATION_ID,
    V2_SCHEMA_VERSION, V2Store, V2StoreError,
};
