//! Async TCP onboarding framing and flow drivers for RFC 9382 SPAKE2 invite
//! and 3-stage attempt-capped SAS approval (`docs/protocol.md` §7.0–§7.3).

#![forbid(unsafe_code)]

use crate::v2::store::{V2Store, V2StoreError};
use std::future::Future;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use un_agent_link_protocol::ProtocolError;
use un_agent_link_protocol::cert::{LeafExtV2, LeafIssueParams, issue_leaf_cert, verify_leaf_cert};
use un_agent_link_protocol::crypto::{Ed25519Keypair, sha256};
use un_agent_link_protocol::identity::{NodeName, pubkey_sha256};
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

/// Read a single TCP onboarding frame, checking `cbor_len <= stage.max_cbor_bytes()`
/// BEFORE allocating the payload buffer (§7.0).
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    stage: OnboardingFrameStage,
    io_timeout: Duration,
) -> Result<OnboardingFrame, OnboardingTransportError> {
    let max_len = match stage {
        OnboardingFrameStage::PreAuth => MAX_PREAUTH_FRAME_BYTES,
        OnboardingFrameStage::CertResponse => MAX_CERT_FRAME_BYTES,
    };
    let mut len_buf = [0u8; 4];
    tokio::time::timeout(io_timeout, r.read_exact(&mut len_buf))
        .await
        .map_err(|_| OnboardingTransportError::Timeout("read_frame_len"))??;
    let cbor_len = u32::from_be_bytes(len_buf) as usize;
    if cbor_len == 0 || cbor_len > max_len {
        return Err(OnboardingTransportError::Protocol(
            ProtocolError::SizeLimit("onboarding TCP frame length out of bounds"),
        ));
    }
    let mut framed = Vec::with_capacity(4 + cbor_len);
    framed.extend_from_slice(&len_buf);
    framed.resize(4 + cbor_len, 0);
    tokio::time::timeout(io_timeout, r.read_exact(&mut framed[4..]))
        .await
        .map_err(|_| OnboardingTransportError::Timeout("read_frame_body"))??;
    let frame = OnboardingFrame::decode_framed_for_stage(&framed, stage)?;
    if let OnboardingFrame::Error { code, message } = frame {
        return Err(OnboardingTransportError::RemoteError { code, message });
    }
    Ok(frame)
}

#[allow(clippy::too_many_arguments)]
fn issue_and_persist_enrollment_bundle(
    store: &mut V2Store,
    ca_cert_der: &[u8],
    ca_pem: &[u8],
    ca_key: &Ed25519Keypair,
    cluster_description: &str,
    joiner_node: &NodeName,
    joiner_ed25519_pub: &[u8; 32],
    joiner_enc_x25519_pub: [u8; 32],
    now_unix: u64,
) -> Result<(CertBundlePlaintextV2, Vec<u8>), OnboardingTransportError> {
    if !store.can_issue() {
        return Err(OnboardingTransportError::Rejected(
            "node is not the active issuer",
        ));
    }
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
    // Persist IssuanceEventV2 BEFORE returning the encrypted certificate response (§7.1, §7.2).
    store.insert_issuance(issuance_event)?;

    let bundle = CertBundlePlaintextV2 {
        cluster_id: store.cluster_id(),
        admin_node: store.local_node().clone(),
        ca_pem: ca_pem.to_vec(),
        node_cert_der: node_cert_der.clone(),
        issuer_epoch,
        cert_epoch,
        revocation_entry_count: store.revocations().len() as u64,
        revocation_set_hash: store.revocations().set_hash(),
        issuance_event_count: store.issuances().len() as u64,
        issuance_set_hash: store.issuances().set_hash(),
        cluster_description: cluster_description.to_owned(),
    };
    Ok((bundle, node_cert_der))
}

pub struct InviteIssuerParams<'a> {
    pub invite_id: [u8; 16],
    pub code: &'a str,
    pub expires_at: u64,
    pub max_uses: u64,
    pub ca_cert_der: &'a [u8],
    pub ca_pem: &'a [u8],
    pub ca_key: &'a Ed25519Keypair,
    pub cluster_description: &'a str,
    pub now_unix: u64,
}

/// Run the issuer side of RFC 9382 SPAKE2 invite onboarding over an async TCP stream (§7.1).
pub async fn run_invite_issuer_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    store: &mut V2Store,
    limiter: &mut InviteAttemptLimiter,
    p: InviteIssuerParams<'_>,
) -> Result<NodeName, OnboardingTransportError> {
    let ca_pubkey_hash = pubkey_sha256(&p.ca_key.public_bytes());
    let req = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    if !matches!(req, OnboardingFrame::InviteInfoReq { .. }) {
        return Err(OnboardingTransportError::Rejected("expected InviteInfoReq"));
    }
    let info_resp = OnboardingFrame::InviteInfoResp {
        cluster_id: store.cluster_id(),
        invite_id: p.invite_id,
        admin_node: store.local_node().clone(),
        expires_at: p.expires_at,
        max_uses: p.max_uses,
    };
    write_frame(stream, &info_resp, ONBOARDING_IO_TIMEOUT).await?;

    let hello = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let permit = match limiter.reserve() {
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
        store.cluster_id(),
        p.invite_id,
        store.local_node(),
        ca_pubkey_hash,
        p.code,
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
    limiter.refund(refundable);

    let joiner_node = auth_invite.joiner_node().clone();
    let (bundle, node_cert_der) = match issue_and_persist_enrollment_bundle(
        store,
        p.ca_cert_der,
        p.ca_pem,
        p.ca_key,
        p.cluster_description,
        &joiner_node,
        auth_invite.joiner_ed25519_pub(),
        *auth_invite.joiner_enc_x25519_pub(),
        p.now_unix,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            let _ = write_frame(
                stream,
                &OnboardingFrame::Error {
                    code: OnboardingErrorCode::NotActiveIssuer,
                    message: "issuer unavailable".to_owned(),
                },
                ONBOARDING_IO_TIMEOUT,
            )
            .await;
            return Err(err);
        }
    };

    let (issued, cert_resp) = auth_invite.seal_bundle(&bundle, p.now_unix)?;
    write_frame(stream, &cert_resp, ONBOARDING_IO_TIMEOUT).await?;

    let commit = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let ack = issued.verify_enroll_commit(&commit, &node_cert_der)?;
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

/// Run the joiner side of RFC 9382 SPAKE2 invite onboarding over an async TCP stream (§7.1, §7.3).
pub async fn run_invite_joiner_tcp<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    p: InviteJoinerParams<'_>,
) -> Result<VerifiedEnrollment, OnboardingTransportError> {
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

    let commit = Spake2Joiner::build_enroll_commit(&keys, &bundle.node_cert_der);
    write_frame(stream, &commit, ONBOARDING_IO_TIMEOUT).await?;
    let ack = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let expected_sha = sha256(&bundle.node_cert_der);
    if !matches!(ack, OnboardingFrame::EnrollCommitAck { cert_sha256 } if cert_sha256 == expected_sha)
    {
        return Err(OnboardingTransportError::Rejected(
            "EnrollCommitAck hash mismatch",
        ));
    }
    Ok(verified)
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
    let (pending, reply) = waiter.accept_commit(&commit, joiner_ed_key, joiner_enc_x25519_pub)?;
    if let Err(e) = write_frame(stream, &reply, ONBOARDING_IO_TIMEOUT).await {
        waiter.abort_active();
        return Err(e);
    }
    let open = match read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await
    {
        Ok(f) => f,
        Err(e) => {
            waiter.abort_active();
            return Err(e);
        }
    };
    let sas = waiter.verify_open(pending, &open)?;

    let approved = tokio::time::timeout(
        SAS_CONFIRM_TIMEOUT,
        confirm_sas(
            sas.sas_code.clone(),
            sas.admin_node.clone(),
            sas.ca_pubkey_hash,
        ),
    )
    .await
    .map_err(|_| {
        waiter.abort_active();
        OnboardingTransportError::Timeout("sas_confirmation")
    })?;
    if !approved {
        waiter.abort_active();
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

    let jconf = waiter.build_joiner_confirm(&sas)?;
    write_frame(stream, &jconf, ONBOARDING_IO_TIMEOUT).await?;

    let cert_resp = read_frame(
        stream,
        OnboardingFrameStage::CertResponse,
        SAS_CONFIRM_TIMEOUT,
    )
    .await?;
    let bundle = ApproveWaiterSession::open_cert_response(&sas, &cert_resp)?;
    let joiner_ed_pub = joiner_ed_key.public_bytes();
    let verified = verify_enrolled_bundle(
        &bundle,
        &EnrollmentExpectation {
            cluster_id: bundle.cluster_id,
            admin_node: &sas.admin_node,
            ca_pubkey_hash: sas.ca_pubkey_hash,
            joiner_node: &waiter.joiner_node,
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
        waiter.abort_active();
        return Err(OnboardingTransportError::Rejected(
            "EnrollCommitAck hash mismatch",
        ));
    }
    waiter.complete(&sas)?;
    Ok(verified)
}

pub struct ApproveAdminParams<'a> {
    pub request_id: [u8; 16],
    pub expected_joiner: NodeName,
    pub ca_cert_der: &'a [u8],
    pub ca_pem: &'a [u8],
    pub ca_key: &'a Ed25519Keypair,
    pub cluster_description: &'a str,
    pub now_unix: u64,
}

/// Run the admin side of 3-stage committed X25519 + dual SAS approval over TCP (§7.2).
pub async fn run_approve_admin_tcp<S, F, Fut>(
    stream: &mut S,
    store: &mut V2Store,
    p: ApproveAdminParams<'_>,
    confirm_sas: F,
) -> Result<NodeName, OnboardingTransportError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnOnce(String, NodeName) -> Fut,
    Fut: Future<Output = Option<String>>,
{
    let ca_pubkey_hash = pubkey_sha256(&p.ca_key.public_bytes());
    let (committed, commit_frame) = ApproveAdmin::start(
        p.request_id,
        store.local_node().clone(),
        p.expected_joiner.clone(),
        store.cluster_id(),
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

    let joiner_confirm =
        read_frame(stream, OnboardingFrameStage::PreAuth, SAS_CONFIRM_TIMEOUT).await?;
    let approved =
        opened.verify_dual_confirmation(&p.expected_joiner, &entered_sas, &joiner_confirm)?;

    let joiner_node = approved.joiner_node().clone();
    let (bundle, node_cert_der) = issue_and_persist_enrollment_bundle(
        store,
        p.ca_cert_der,
        p.ca_pem,
        p.ca_key,
        p.cluster_description,
        &joiner_node,
        approved.joiner_ed25519_pub(),
        *approved.joiner_enc_x25519_pub(),
        p.now_unix,
    )?;

    let (issued, cert_resp) = approved.seal_bundle(&bundle, p.now_unix)?;
    write_frame(stream, &cert_resp, ONBOARDING_IO_TIMEOUT).await?;

    let commit = read_frame(stream, OnboardingFrameStage::PreAuth, ONBOARDING_IO_TIMEOUT).await?;
    let ack = issued.verify_enroll_commit(&commit, &node_cert_der)?;
    write_frame(stream, &ack, ONBOARDING_IO_TIMEOUT).await?;
    Ok(joiner_node)
}
