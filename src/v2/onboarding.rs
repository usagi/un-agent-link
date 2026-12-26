//! Async TCP onboarding framing and flow drivers for RFC 9382 SPAKE2 invite
//! and 3-stage attempt-capped SAS approval (`docs/protocol.md` §7.0–§7.3).

#![forbid(unsafe_code)]

use crate::v2::store::{V2Store, V2StoreError};
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use un_agent_link_protocol::ProtocolError;
use un_agent_link_protocol::cert::{LeafExtV2, LeafIssueParams, issue_leaf_cert, verify_leaf_cert};
use un_agent_link_protocol::crypto::{Ed25519Keypair, sha256};
use un_agent_link_protocol::identity::{ClusterId, NodeName, pubkey_sha256};
use un_agent_link_protocol::onboarding::{
    ApproveAdmin, ApproveWaiterSession, CertBundlePlaintextV2, EnrollmentExpectation,
    InviteAttemptLimiter, InviteMode, MAX_CERT_FRAME_BYTES, MAX_PREAUTH_FRAME_BYTES,
    OnboardingErrorCode, OnboardingFrame, OnboardingFrameStage, Spake2Issuer, Spake2Joiner,
    VerifiedEnrollment, verify_enrolled_bundle,
};
use un_agent_link_protocol::state::{IssuanceEventV2, IssuanceKind, generate_unique_serial};

pub const ONBOARDING_IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const SAS_CONFIRM_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_ISSUED_LEAF_TTL_SECS: u64 = 90 * 86_400;

#[derive(Debug)]
pub enum OnboardingTransportError {
    Io(io::Error),
    Timeout(&'static str),
    Protocol(ProtocolError),
    Store(V2StoreError),
    RemoteError {
        code: OnboardingErrorCode,
        message: String,
    },
    Rejected(&'static str),
}

impl std::fmt::Display for OnboardingTransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "onboarding TCP I/O error: {e}"),
            Self::Timeout(stage) => write!(f, "onboarding timeout during {stage}"),
            Self::Protocol(e) => write!(f, "onboarding protocol error: {e}"),
            Self::Store(e) => write!(f, "onboarding store error: {e}"),
            Self::RemoteError { code, message } => {
                write!(f, "remote onboarding error ({code:?}): {message}")
            }
            Self::Rejected(msg) => write!(f, "onboarding rejected: {msg}"),
        }
    }
}

impl std::error::Error for OnboardingTransportError {}

impl From<io::Error> for OnboardingTransportError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<ProtocolError> for OnboardingTransportError {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<V2StoreError> for OnboardingTransportError {
    fn from(e: V2StoreError) -> Self {
        Self::Store(e)
    }
}

/// Write a single `u32_be(cbor_len) || canonical_cbor(frame)` TCP message (§7.0).
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame: &OnboardingFrame,
    io_timeout: Duration,
) -> Result<(), OnboardingTransportError> {
    let bytes = frame.encode_framed()?;
    tokio::time::timeout(io_timeout, async {
        w.write_all(&bytes).await?;
        w.flush().await
    })
    .await
    .map_err(|_| OnboardingTransportError::Timeout("write_frame"))??;
    Ok(())
}

/// Read a single TCP onboarding frame waiting up to `first_byte_wait` for the first byte
/// (e.g. while the remote operator performs SAS confirmation), then enforcing a strict
/// `io_timeout` deadline for reading the rest of the frame.
pub async fn read_frame_after_wait<R: AsyncRead + Unpin>(
    r: &mut R,
    stage: OnboardingFrameStage,
    first_byte_wait: Duration,
    io_timeout: Duration,
) -> Result<OnboardingFrame, OnboardingTransportError> {
    let max_len = match stage {
        OnboardingFrameStage::PreAuth => MAX_PREAUTH_FRAME_BYTES,
        OnboardingFrameStage::CertResponse => MAX_CERT_FRAME_BYTES,
    };
    let mut first = [0u8; 1];
    tokio::time::timeout(first_byte_wait, r.read_exact(&mut first))
        .await
        .map_err(|_| OnboardingTransportError::Timeout("read_frame_first_byte"))??;
    let framed = tokio::time::timeout(io_timeout, async {
        let mut len_buf = [0u8; 4];
        len_buf[0] = first[0];
        r.read_exact(&mut len_buf[1..]).await?;
        let cbor_len = u32::from_be_bytes(len_buf) as usize;
        if cbor_len == 0 || cbor_len > max_len {
            return Err(OnboardingTransportError::Protocol(
                ProtocolError::SizeLimit("onboarding TCP frame length out of bounds"),
            ));
        }
        let mut buf = Vec::with_capacity(4 + cbor_len);
        buf.extend_from_slice(&len_buf);
        buf.resize(4 + cbor_len, 0);
        r.read_exact(&mut buf[4..]).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| OnboardingTransportError::Timeout("read_frame"))??;
    let frame = OnboardingFrame::decode_framed_for_stage(&framed, stage)?;
    if let OnboardingFrame::Error { code, message } = frame {
        return Err(OnboardingTransportError::RemoteError { code, message });
    }
    Ok(frame)
}

/// Read a single TCP onboarding frame under one total deadline covering both the
/// length prefix and payload, checking `cbor_len <= stage.max_cbor_bytes()` before allocation (§7.0).
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    stage: OnboardingFrameStage,
    io_timeout: Duration,
) -> Result<OnboardingFrame, OnboardingTransportError> {
    let max_len = match stage {
        OnboardingFrameStage::PreAuth => MAX_PREAUTH_FRAME_BYTES,
        OnboardingFrameStage::CertResponse => MAX_CERT_FRAME_BYTES,
    };
    let framed = tokio::time::timeout(io_timeout, async {
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf).await?;
        let cbor_len = u32::from_be_bytes(len_buf) as usize;
        if cbor_len == 0 || cbor_len > max_len {
            return Err(OnboardingTransportError::Protocol(
                ProtocolError::SizeLimit("onboarding TCP frame length out of bounds"),
            ));
        }
        let mut buf = Vec::with_capacity(4 + cbor_len);
        buf.extend_from_slice(&len_buf);
        buf.resize(4 + cbor_len, 0);
        r.read_exact(&mut buf[4..]).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| OnboardingTransportError::Timeout("read_frame"))??;
    let frame = OnboardingFrame::decode_framed_for_stage(&framed, stage)?;
    if let OnboardingFrame::Error { code, message } = frame {
        return Err(OnboardingTransportError::RemoteError { code, message });
    }
    Ok(frame)
}

#[allow(clippy::too_many_arguments)]
fn build_enrollment_bundle(
    store: &V2Store,
    ca_cert_der: &[u8],
    ca_pem: &[u8],
    ca_key: &Ed25519Keypair,
    cluster_description: &str,
    joiner_node: &NodeName,
    joiner_ed25519_pub: &[u8; 32],
    joiner_enc_x25519_pub: [u8; 32],
    now_unix: u64,
) -> Result<(CertBundlePlaintextV2, Vec<u8>, IssuanceEventV2), OnboardingTransportError> {
    if !store.can_issue() {
        return Err(OnboardingTransportError::Rejected(
            "node is not the active issuer",
        ));
    }
    store.check_enroll_name_available(joiner_node, joiner_ed25519_pub)?;
    let issuer_epoch = store
        .issuer_epochs()
        .current_active()?
        .cloned()
        .ok_or(OnboardingTransportError::Rejected("missing issuer epoch"))?;
    let cert_epoch = store
        .latest_cert_epoch()
        .cloned()
        .ok_or(OnboardingTransportError::Rejected("missing cert epoch"))?;
    let serial = generate_unique_serial(store.revocations(), store.issuances())?;
    let init_pk_hash = pubkey_sha256(joiner_ed25519_pub);
    let not_after = now_unix.saturating_add(DEFAULT_ISSUED_LEAF_TTL_SECS);
    let ext = LeafExtV2 {
        cert_seq: 0,
        enc_x25519_pub: joiner_enc_x25519_pub,
        initial_pubkey_sha256: init_pk_hash,
    };
    let node_cert_der = issue_leaf_cert(LeafIssueParams {
        ca_cert_der,
        ca_key,
        node_name: joiner_node,
        leaf_ed25519_pub: joiner_ed25519_pub,
        ext: &ext,
        serial,
        not_before_unix: now_unix.saturating_sub(60),
        not_after_unix: not_after,
    })?;
    let leaf = verify_leaf_cert(ca_cert_der, &node_cert_der, joiner_node, now_unix)?;
    let issuance_event = IssuanceEventV2::sign(
        ca_key,
        store.cluster_id(),
        joiner_node.clone(),
        init_pk_hash,
        leaf.ed25519_pubkey_sha256,
        leaf.serial,
        0,
        IssuanceKind::Enroll,
        leaf.not_after,
        store.local_node().clone(),
        issuer_epoch.issuer_epoch,
        now_unix,
    )?;

    let bundle = CertBundlePlaintextV2 {
        cluster_id: store.cluster_id(),
        admin_node: store.local_node().clone(),
        ca_pem: ca_pem.to_vec(),
        node_cert_der: node_cert_der.clone(),
        issuer_epoch,
        cert_epoch,
        revocation_entry_count: store.revocations().len() as u64,
        revocation_set_hash: store.revocations().set_hash(),
        // Include the newly issued event in the bundle count; exact hash is updated after persist.
        issuance_event_count: store.issuances().len() as u64,
        issuance_set_hash: store.issuances().set_hash(),
        cluster_description: cluster_description.to_owned(),
    };
    Ok((bundle, node_cert_der, issuance_event))
}

fn error_code_for_store(err: &V2StoreError) -> (OnboardingErrorCode, &'static str) {
    match err {
        V2StoreError::NameUnavailable(msg) => (OnboardingErrorCode::NameUnavailable, msg),
        V2StoreError::InviteUnavailable(msg) => (OnboardingErrorCode::Expired, msg),
        V2StoreError::TrustStateViolation(_) | V2StoreError::EpochConflict => {
            (OnboardingErrorCode::NotActiveIssuer, "issuer unavailable")
        }
        _ => (OnboardingErrorCode::Internal, "enrollment failed"),
    }
}

pub struct InviteIssuerParams<'a> {
    pub invite_id: [u8; 16],
    pub ca_cert_der: &'a [u8],
    pub ca_pem: &'a [u8],
    pub ca_key: &'a Ed25519Keypair,
    pub cluster_description: &'a str,
    pub readiness_check: crate::v2::runtime::IssuerReadinessCheck,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Run the issuer side of RFC 9382 SPAKE2 invite onboarding over an async TCP stream (§7.1).
/// Never holds the `V2Store` lock across network I/O. Enforces persisted invite expiry,
/// `max_uses`, node-name availability (only after `cA` verifies), and idempotent cert replay.
pub async fn run_invite_issuer_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    store: Arc<Mutex<V2Store>>,
    limiter: Arc<Mutex<InviteAttemptLimiter>>,
    p: InviteIssuerParams<'_>,
) -> Result<NodeName, OnboardingTransportError> {
    run_invite_issuer_tcp_with_hook(stream, store, limiter, p, |_| async { Ok(()) }).await
}

/// Variant of `run_invite_issuer_tcp` that invokes `before_ack` after enrollment is persisted
/// and confirmed, and BEFORE writing `EnrollCommitAck` (e.g., to reload live Zenoh ACL first).
pub async fn run_invite_issuer_tcp_with_hook<S, F, Fut>(
    stream: &mut S,
    store: Arc<Mutex<V2Store>>,
    limiter: Arc<Mutex<InviteAttemptLimiter>>,
    p: InviteIssuerParams<'_>,
    before_ack: F,
) -> Result<NodeName, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&NodeName) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    issue_to_peer(stream, store, limiter, p, before_ack, None).await
}

/// Bind issuance to an independently authenticated peer before signing any leaf.
pub async fn issue_to_peer<S, F, Fut>(
    stream: &mut S,
    store: Arc<Mutex<V2Store>>,
    limiter: Arc<Mutex<InviteAttemptLimiter>>,
    p: InviteIssuerParams<'_>,
    before_ack: F,
    expected: Option<&NodeName>,
) -> Result<NodeName, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&NodeName) -> Fut,
    Fut: Future<Output = Result<(), String>>,
{
    let ca_pubkey_hash = pubkey_sha256(&p.ca_key.public_bytes());
    let req = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    if !matches!(req, OnboardingFrame::InviteInfoReq { .. }) {
        return Err(OnboardingTransportError::Rejected("expected InviteInfoReq"));
    }

    let (cluster_id, local_node, invite) = {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        let inv = s.get_invite(p.invite_id)?;
        (s.cluster_id(), s.local_node().clone(), inv)
    };
    let Some(invite) = invite else {
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::Expired,
                message: "invite not found".to_owned(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::Rejected("invite not found"));
    };
    if invite.expires_at <= (p.clock)() {
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::Expired,
                message: "invite expired".to_owned(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::Rejected("invite expired"));
    }

    let info_resp = OnboardingFrame::InviteInfoResp {
        cluster_id,
        invite_id: invite.invite_id,
        admin_node: local_node.clone(),
        expires_at: invite.expires_at,
        max_uses: invite.max_uses,
    };
    write_frame(stream, &info_resp, ONBOARDING_IO_TIMEOUT).await?;

    let hello = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let permit_res = {
        let mut lim = limiter.lock().unwrap_or_else(|e| e.into_inner());
        lim.reserve()
    };
    let permit = match permit_res {
        Ok(perm) => perm,
        Err(err) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code: OnboardingErrorCode::RateLimited,
                    message: "attempt limit reached".to_owned(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(err.into());
        }
    };

    let (issuer, reply) = match Spake2Issuer::accept_hello(
        cluster_id,
        invite.invite_id,
        &local_node,
        ca_pubkey_hash,
        &invite.normalized_code,
        &hello,
        permit,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code: OnboardingErrorCode::AuthFailed,
                    message: "authentication failed".to_owned(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(err.into());
        }
    };
    write_frame(stream, &reply, ONBOARDING_IO_TIMEOUT).await?;

    let confirm = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let (auth_invite, refundable) = match issuer.verify_confirm(&confirm) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code: OnboardingErrorCode::AuthFailed,
                    message: "confirmation failed".to_owned(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(err.into());
        }
    };
    // Refund failure slot only after cA authenticates (§7.1).
    limiter
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .refund(refundable);

    let joiner_node = auth_invite.joiner_node().clone();
    if expected.is_some_and(|node| node != &joiner_node) {
        return Err(OnboardingTransportError::Rejected(
            "migration identity mismatch",
        ));
    }
    let joiner_ed_pub = *auth_invite.joiner_ed25519_pub();
    let joiner_enc_pub = *auth_invite.joiner_enc_x25519_pub();

    // Check for idempotent retry or issue & persist a new enrollment (only after cA verifies).
    let issue_result: Result<(CertBundlePlaintextV2, Vec<u8>), (OnboardingErrorCode, String)> = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        match s.lookup_invite_enrollment(
            invite.invite_id,
            &joiner_node,
            &joiner_ed_pub,
            &joiner_enc_pub,
        ) {
            Ok(Some(existing)) => match CertBundlePlaintextV2::decode(&existing.bundle_cbor) {
                Ok(bundle) => Ok((bundle, existing.node_cert_der)),
                Err(_) => Err((
                    OnboardingErrorCode::Internal,
                    "corrupt cached bundle".to_owned(),
                )),
            },
            Ok(None) => {
                let issue_now = (p.clock)();
                if !s.can_issue() || !(p.readiness_check)(&s, issue_now) {
                    Err((
                        OnboardingErrorCode::NotActiveIssuer,
                        "issuer unavailable".to_owned(),
                    ))
                } else {
                    match build_enrollment_bundle(
                        &s,
                        p.ca_cert_der,
                        p.ca_pem,
                        p.ca_key,
                        p.cluster_description,
                        &joiner_node,
                        &joiner_ed_pub,
                        joiner_enc_pub,
                        issue_now,
                    ) {
                        Ok((mut bundle, node_cert_der, issuance_event)) => {
                            // Compute final issuance count/hash after insertion so the joiner receives accurate state.
                            let mut preview = s.issuances().clone();
                            let _ = preview.insert_verified(
                                issuance_event.clone(),
                                &p.ca_key.public_bytes(),
                                cluster_id,
                            );
                            bundle.issuance_event_count = preview.len() as u64;
                            bundle.issuance_set_hash = preview.set_hash();
                            match bundle.encode() {
                                Ok(bundle_cbor) => match s.persist_invite_enrollment(
                                    invite.invite_id,
                                    &joiner_node,
                                    joiner_ed_pub,
                                    joiner_enc_pub,
                                    issuance_event,
                                    &node_cert_der,
                                    &bundle_cbor,
                                    issue_now,
                                ) {
                                    Ok(()) => Ok((bundle, node_cert_der)),
                                    Err(e) => {
                                        let (code, msg) = error_code_for_store(&e);
                                        Err((code, msg.to_owned()))
                                    }
                                },
                                Err(_) => Err((
                                    OnboardingErrorCode::Internal,
                                    "failed to encode bundle".to_owned(),
                                )),
                            }
                        }
                        Err(OnboardingTransportError::Store(e)) => {
                            let (code, msg) = error_code_for_store(&e);
                            Err((code, msg.to_owned()))
                        }
                        Err(OnboardingTransportError::Rejected(msg)) => {
                            Err((OnboardingErrorCode::NotActiveIssuer, msg.to_owned()))
                        }
                        Err(_) => Err((
                            OnboardingErrorCode::Internal,
                            "enrollment failed".to_owned(),
                        )),
                    }
                }
            }
            Err(e) => {
                let (code, msg) = error_code_for_store(&e);
                Err((code, msg.to_owned()))
            }
        }
    };

    let (bundle, node_cert_der) = match issue_result {
        Ok(pair) => pair,
        Err((code, message)) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code,
                    message: message.clone(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(OnboardingTransportError::RemoteError { code, message });
        }
    };

    let (issued, cert_resp) = auth_invite.seal_bundle(&bundle, (p.clock)())?;
    write_frame(stream, &cert_resp, ONBOARDING_IO_TIMEOUT).await?;

    let commit = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let ack = issued.verify_enroll_commit(&commit, &node_cert_der)?;
    let confirm_res = {
        let cert_sha = sha256(&node_cert_der);
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        s.confirm_invite_enrollment(invite.invite_id, cert_sha, (p.clock)())
    };
    if let Err(err) = confirm_res {
        let (code, msg) = error_code_for_store(&err);
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code,
                message: msg.to_owned(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::Store(err));
    }
    if let Err(msg) = before_ack(&joiner_node).await {
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::Internal,
                message: msg.clone(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::RemoteError {
            code: OnboardingErrorCode::Internal,
            message: msg,
        });
    }
    write_frame(stream, &ack, ONBOARDING_IO_TIMEOUT).await?;
    Ok(joiner_node)
}

pub struct InviteJoinerParams<'a> {
    pub invite_id: Option<[u8; 16]>,
    pub mode: InviteMode,
    pub code: &'a str,
    pub joiner_node: NodeName,
    pub joiner_ed_key: &'a Ed25519Keypair,
    pub joiner_enc_x25519_pub: [u8; 32],
    pub now_unix: u64,
}

/// Verified enrollment outcome paired with the signed leaf cert DER and cluster ID
/// needed to persist a joined node profile on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledNodeArtifacts {
    pub verified: VerifiedEnrollment,
    pub cluster_id: ClusterId,
    pub admin_node: NodeName,
    pub leaf_cert_der: Vec<u8>,
}

/// Run the joiner side of RFC 9382 SPAKE2 invite onboarding over an async TCP stream (§7.1, §7.3).
pub async fn run_invite_joiner_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    p: InviteJoinerParams<'_>,
) -> Result<VerifiedEnrollment, OnboardingTransportError> {
    Ok(run_invite_joiner_tcp_with_artifacts(stream, p)
        .await?
        .verified)
}

/// Run the joiner side of SPAKE2 invite onboarding and return the enrolled leaf certificate
/// DER and `ClusterId` alongside `VerifiedEnrollment`.
pub async fn run_invite_joiner_tcp_with_artifacts<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    p: InviteJoinerParams<'_>,
) -> Result<EnrolledNodeArtifacts, OnboardingTransportError> {
    run_invite_joiner_tcp_with_hook(stream, p, |_| Ok(())).await
}

/// Run the joiner side of SPAKE2 invite onboarding, invoking `before_commit` after
/// verifying the issued certificate bundle and BEFORE transmitting `EnrollCommit`.
pub async fn run_invite_joiner_tcp_with_hook<S, F>(
    stream: &mut S,
    p: InviteJoinerParams<'_>,
    before_commit: F,
) -> Result<EnrolledNodeArtifacts, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&EnrolledNodeArtifacts) -> Result<(), String>,
{
    run_invite_joiner_tcp_with_hooks(stream, p, before_commit, || Ok(())).await
}

/// Variant of `run_invite_joiner_tcp_with_hook` that additionally invokes `before_commit_send`
/// immediately BEFORE sending `EnrollCommit` so callers can durably mark the commit uncertain
/// before any bytes leave the host (and abort cleanly if persistence fails).
pub async fn run_invite_joiner_tcp_with_hooks<S, F, C>(
    stream: &mut S,
    p: InviteJoinerParams<'_>,
    before_commit: F,
    before_commit_send: C,
) -> Result<EnrolledNodeArtifacts, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(&EnrolledNodeArtifacts) -> Result<(), String>,
    C: FnOnce() -> Result<(), String>,
{
    write_frame(
        stream,
        &OnboardingFrame::InviteInfoReq {
            invite_id: p.invite_id,
        },
        ONBOARDING_IO_TIMEOUT,
    )
    .await?;
    let info_resp =
        read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let validated_info = Spake2Joiner::validate_invite_info(p.mode, &info_resp)?;
    let (joiner, hello) = Spake2Joiner::start(
        &validated_info,
        p.joiner_node.clone(),
        p.joiner_ed_key,
        p.joiner_enc_x25519_pub,
        p.code,
    )?;
    write_frame(stream, &hello, ONBOARDING_IO_TIMEOUT).await?;

    let reply = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let OnboardingFrame::PakeReply {
        pb,
        ca_pubkey_hash,
        server_nonce,
    } = reply
    else {
        return Err(OnboardingTransportError::Rejected("expected PakeReply"));
    };
    let (confirm, keys) = joiner.handle_reply(pb, ca_pubkey_hash, server_nonce)?;
    write_frame(stream, &confirm, ONBOARDING_IO_TIMEOUT).await?;

    let cert_resp = read_frame(
        stream,
        OnboardingFrameStage::CertResponse,
        ONBOARDING_IO_TIMEOUT,
    )
    .await?;
    let OnboardingFrame::PakeCertResponse { cb, blob } = cert_resp else {
        return Err(OnboardingTransportError::Rejected(
            "expected PakeCertResponse",
        ));
    };
    let bundle = Spake2Joiner::open_cert_response(&keys, cb, &blob)?;
    let joiner_ed_pub = p.joiner_ed_key.public_bytes();
    let verified = verify_enrolled_bundle(
        &bundle,
        &EnrollmentExpectation {
            cluster_id: validated_info.cluster_id,
            admin_node: &validated_info.admin_node,
            ca_pubkey_hash,
            joiner_node: &p.joiner_node,
            joiner_ed25519_pub: &joiner_ed_pub,
            joiner_enc_x25519_pub: &p.joiner_enc_x25519_pub,
            expected_cert_seq: 0,
            expected_initial_pubkey_sha256: pubkey_sha256(&joiner_ed_pub),
            now_unix: p.now_unix,
        },
    )?;

    let leaf_cert_der = bundle.node_cert_der.clone();
    let artifacts = EnrolledNodeArtifacts {
        verified,
        cluster_id: validated_info.cluster_id,
        admin_node: validated_info.admin_node,
        leaf_cert_der,
    };
    before_commit(&artifacts).map_err(|_| {
        OnboardingTransportError::Rejected("failed to persist pending enrollment before commit")
    })?;

    let commit = Spake2Joiner::build_enroll_commit(&keys, &bundle.node_cert_der);
    before_commit_send().map_err(|_| {
        OnboardingTransportError::Rejected("failed to persist commit-uncertain state before commit")
    })?;
    write_frame(stream, &commit, ONBOARDING_IO_TIMEOUT).await?;
    let ack = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let expected_sha = sha256(&bundle.node_cert_der);
    if !matches!(ack, OnboardingFrame::EnrollCommitAck { cert_sha256 } if cert_sha256 == expected_sha)
    {
        return Err(OnboardingTransportError::Rejected(
            "EnrollCommitAck hash mismatch",
        ));
    }
    Ok(artifacts)
}

/// RAII guard guaranteeing `waiter.abort_active()` runs on any error or early drop
/// after `accept_commit`, without refunding the operator session's attempt counter.
struct WaiterActiveGuard<'a> {
    waiter: &'a mut ApproveWaiterSession,
    armed: bool,
}

impl<'a> WaiterActiveGuard<'a> {
    fn new(waiter: &'a mut ApproveWaiterSession) -> Self {
        Self {
            waiter,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WaiterActiveGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.waiter.abort_active();
        }
    }
}

/// Run the joiner (waiter) side of 3-stage attempt-capped LAN SAS approval over TCP (§7.2).
pub async fn run_approve_waiter_tcp<S, F, Fut>(
    stream: &mut S,
    waiter: &mut ApproveWaiterSession,
    joiner_ed_key: &Ed25519Keypair,
    joiner_enc_x25519_pub: [u8; 32],
    now_unix: u64,
    confirm_sas: F,
) -> Result<VerifiedEnrollment, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, NodeName, [u8; 32]) -> Fut,
    Fut: Future<Output = bool>,
{
    let commit = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let committed_cluster_id: ClusterId = match &commit {
        OnboardingFrame::ApproveCommit { cluster_id, .. } => *cluster_id,
        _ => {
            return Err(OnboardingTransportError::Rejected("expected ApproveCommit"));
        }
    };
    let (pending, reply) = waiter.accept_commit(&commit, joiner_ed_key, joiner_enc_x25519_pub)?;
    let mut guard = WaiterActiveGuard::new(waiter);

    write_frame(stream, &reply, ONBOARDING_IO_TIMEOUT).await?;
    let open = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let sas = guard.waiter.verify_open(pending, &open)?;

    let approved = tokio::time::timeout(
        SAS_CONFIRM_TIMEOUT,
        confirm_sas(
            sas.sas_code.clone(),
            sas.admin_node.clone(),
            sas.ca_pubkey_hash,
        ),
    )
    .await
    .map_err(|_| OnboardingTransportError::Timeout("sas_confirmation"))?;
    if !approved {
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::SasMismatch,
                message: "sas rejected".to_owned(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::Rejected("operator rejected SAS"));
    }

    let jconf = guard.waiter.build_joiner_confirm(&sas)?;
    write_frame(stream, &jconf, ONBOARDING_IO_TIMEOUT).await?;

    let cert_resp = read_frame_after_wait(
        stream,
        OnboardingFrameStage::CertResponse,
        SAS_CONFIRM_TIMEOUT,
        ONBOARDING_IO_TIMEOUT,
    )
    .await?;
    let bundle = ApproveWaiterSession::open_cert_response(&sas, &cert_resp)?;
    let joiner_ed_pub = joiner_ed_key.public_bytes();
    let verified = verify_enrolled_bundle(
        &bundle,
        &EnrollmentExpectation {
            // Use cluster_id committed in Stage 1 ApproveCommit, never the untrusted bundle field.
            cluster_id: committed_cluster_id,
            admin_node: &sas.admin_node,
            ca_pubkey_hash: sas.ca_pubkey_hash,
            joiner_node: &guard.waiter.joiner_node,
            joiner_ed25519_pub: &joiner_ed_pub,
            joiner_enc_x25519_pub: &joiner_enc_x25519_pub,
            expected_cert_seq: 0,
            expected_initial_pubkey_sha256: pubkey_sha256(&joiner_ed_pub),
            now_unix,
        },
    )?;

    let commit_frame = ApproveWaiterSession::build_enroll_commit(&sas, &bundle.node_cert_der);
    write_frame(stream, &commit_frame, ONBOARDING_IO_TIMEOUT).await?;
    let ack = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let expected_sha = sha256(&bundle.node_cert_der);
    if !matches!(ack, OnboardingFrame::EnrollCommitAck { cert_sha256 } if cert_sha256 == expected_sha)
    {
        return Err(OnboardingTransportError::Rejected(
            "EnrollCommitAck hash mismatch",
        ));
    }
    guard.waiter.complete(&sas)?;
    guard.disarm();
    Ok(verified)
}

pub struct ApproveAdminParams<'a> {
    pub request_id: [u8; 16],
    pub expected_joiner: NodeName,
    pub ca_cert_der: &'a [u8],
    pub ca_pem: &'a [u8],
    pub ca_key: &'a Ed25519Keypair,
    pub cluster_description: &'a str,
    pub readiness_check: crate::v2::runtime::IssuerReadinessCheck,
    pub clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// Offline / test-only variant of `run_approve_admin_tcp_with_hook` with a no-op ACL hook.
/// Callers must hold an exclusive offline `ProfileLock` belonging to the target store's profile
/// directory. Live daemons MUST use `run_approve_admin_tcp_with_hook` so pre-ACK ACL reload is
/// enforced.
pub async fn run_approve_admin_tcp_offline<S, F, Fut>(
    stream: &mut S,
    store: Arc<Mutex<V2Store>>,
    offline_lock: &crate::v2::daemon::ProfileLock,
    p: ApproveAdminParams<'_>,
    confirm_sas: F,
) -> Result<NodeName, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, NodeName) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let db_path = {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        s.db_path().to_path_buf()
    };
    let lock_root = std::fs::canonicalize(offline_lock.profile_root()).map_err(|_| {
        OnboardingTransportError::Rejected(
            "failed to canonicalize offline profile lock or store path",
        )
    })?;
    let db_parent_raw = db_path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let db_parent = std::fs::canonicalize(db_parent_raw).map_err(|_| {
        OnboardingTransportError::Rejected(
            "failed to canonicalize offline profile lock or store path",
        )
    })?;
    if db_parent != lock_root {
        return Err(OnboardingTransportError::Rejected(
            "offline profile lock does not match target store",
        ));
    }
    run_approve_admin_tcp_with_hook(stream, store, p, confirm_sas, |_| async { Ok(()) }).await
}

/// Variant of `run_approve_admin_tcp` that invokes `before_ack` after enrollment is confirmed
/// and BEFORE writing `EnrollCommitAck` (e.g., to reload live Zenoh ACL first).
pub async fn run_approve_admin_tcp_with_hook<S, F, Fut, H, HFut>(
    stream: &mut S,
    store: Arc<Mutex<V2Store>>,
    p: ApproveAdminParams<'_>,
    confirm_sas: F,
    before_ack: H,
) -> Result<NodeName, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, NodeName) -> Fut,
    Fut: Future<Output = Option<String>>,
    H: FnOnce(&NodeName) -> HFut,
    HFut: Future<Output = Result<(), String>>,
{
    let ca_pubkey_hash = pubkey_sha256(&p.ca_key.public_bytes());
    let (local_node, cluster_id) = {
        let s = store.lock().unwrap_or_else(|e| e.into_inner());
        (s.local_node().clone(), s.cluster_id())
    };
    let (committed, commit_frame) = ApproveAdmin::start(
        p.request_id,
        local_node,
        p.expected_joiner.clone(),
        cluster_id,
        ca_pubkey_hash,
    )?;
    write_frame(stream, &commit_frame, ONBOARDING_IO_TIMEOUT).await?;

    let reply = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let (opened, admin_sas, open_frame) = committed.handle_reply(&reply)?;
    write_frame(stream, &open_frame, ONBOARDING_IO_TIMEOUT).await?;

    let entered_sas = tokio::time::timeout(
        SAS_CONFIRM_TIMEOUT,
        confirm_sas(admin_sas, p.expected_joiner.clone()),
    )
    .await
    .map_err(|_| OnboardingTransportError::Timeout("admin_sas_confirmation"))?
    .ok_or(OnboardingTransportError::Rejected("admin cancelled SAS"))?;

    let joiner_confirm = read_frame_after_wait(
        stream,
        OnboardingFrameStage::PreAuth,
        SAS_CONFIRM_TIMEOUT,
        ONBOARDING_IO_TIMEOUT,
    )
    .await?;
    let approved =
        opened.verify_dual_confirmation(&p.expected_joiner, &entered_sas, &joiner_confirm)?;

    let joiner_node = approved.joiner_node().clone();
    let joiner_ed_pub = *approved.joiner_ed25519_pub();
    let joiner_enc_pub = *approved.joiner_enc_x25519_pub();

    let issue_result: Result<(CertBundlePlaintextV2, Vec<u8>), (OnboardingErrorCode, String)> = {
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        match s.lookup_approve_enrollment(
            p.request_id,
            &joiner_node,
            &joiner_ed_pub,
            &joiner_enc_pub,
        ) {
            Ok(Some(existing)) => match CertBundlePlaintextV2::decode(&existing.bundle_cbor) {
                Ok(bundle) => Ok((bundle, existing.node_cert_der)),
                Err(_) => Err((
                    OnboardingErrorCode::Internal,
                    "corrupt cached bundle".to_owned(),
                )),
            },
            Ok(None) => {
                let issue_now = (p.clock)();
                if !s.can_issue() || !(p.readiness_check)(&s, issue_now) {
                    Err((
                        OnboardingErrorCode::NotActiveIssuer,
                        "issuer unavailable".to_owned(),
                    ))
                } else {
                    match build_enrollment_bundle(
                        &s,
                        p.ca_cert_der,
                        p.ca_pem,
                        p.ca_key,
                        p.cluster_description,
                        &joiner_node,
                        &joiner_ed_pub,
                        joiner_enc_pub,
                        issue_now,
                    ) {
                        Ok((mut bundle, node_cert_der, issuance_event)) => {
                            let mut preview = s.issuances().clone();
                            let _ = preview.insert_verified(
                                issuance_event.clone(),
                                &p.ca_key.public_bytes(),
                                cluster_id,
                            );
                            bundle.issuance_event_count = preview.len() as u64;
                            bundle.issuance_set_hash = preview.set_hash();
                            match bundle.encode() {
                                Ok(bundle_cbor) => match s.persist_approve_enrollment(
                                    p.request_id,
                                    &joiner_node,
                                    joiner_ed_pub,
                                    joiner_enc_pub,
                                    issuance_event,
                                    &node_cert_der,
                                    &bundle_cbor,
                                    issue_now,
                                ) {
                                    Ok(()) => Ok((bundle, node_cert_der)),
                                    Err(e) => {
                                        let (code, msg) = error_code_for_store(&e);
                                        Err((code, msg.to_owned()))
                                    }
                                },
                                Err(_) => Err((
                                    OnboardingErrorCode::Internal,
                                    "failed to encode bundle".to_owned(),
                                )),
                            }
                        }
                        Err(OnboardingTransportError::Store(e)) => {
                            let (code, msg) = error_code_for_store(&e);
                            Err((code, msg.to_owned()))
                        }
                        Err(OnboardingTransportError::Rejected(msg)) => {
                            Err((OnboardingErrorCode::NotActiveIssuer, msg.to_owned()))
                        }
                        Err(_) => Err((
                            OnboardingErrorCode::Internal,
                            "enrollment failed".to_owned(),
                        )),
                    }
                }
            }
            Err(e) => {
                let (code, msg) = error_code_for_store(&e);
                Err((code, msg.to_owned()))
            }
        }
    };

    let (bundle, node_cert_der) = match issue_result {
        Ok(pair) => pair,
        Err((code, message)) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code,
                    message: message.clone(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(OnboardingTransportError::RemoteError { code, message });
        }
    };

    let (issued, cert_resp) = approved.seal_bundle(&bundle, (p.clock)())?;
    write_frame(stream, &cert_resp, ONBOARDING_IO_TIMEOUT).await?;

    let commit = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let ack = issued.verify_enroll_commit(&commit, &node_cert_der)?;
    let confirm_res = {
        let cert_sha = sha256(&node_cert_der);
        let mut s = store.lock().unwrap_or_else(|e| e.into_inner());
        s.confirm_enrollment_by_cert_sha256(cert_sha, (p.clock)())
    };
    if let Err(err) = confirm_res {
        let (code, msg) = error_code_for_store(&err);
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code,
                message: msg.to_owned(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::Store(err));
    }
    if let Err(msg) = before_ack(&joiner_node).await {
        let _ = write_frame(
            stream,
            &OnboardingFrame::Error {
                code: OnboardingErrorCode::Internal,
                message: msg.clone(),
            },
            ONBOARDING_IO_TIMEOUT,
        )
        .await;
        return Err(OnboardingTransportError::RemoteError {
            code: OnboardingErrorCode::Internal,
            message: msg,
        });
    }
    write_frame(stream, &ack, ONBOARDING_IO_TIMEOUT).await?;
    Ok(joiner_node)
}
