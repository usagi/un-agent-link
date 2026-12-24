//! Strict Protocol v2 Zenoh key expressions and major-version isolation (`docs/zenoh-transport.md` §2).

use crate::error::TransportError;
use crate::queue::QueueKind;
use un_agent_link_protocol::{ClusterId, MAX_ENCODED_ACK_BYTES, NodeName, Purpose};

/// Key expression root prefix for Protocol v2.
pub const V2_PREFIX: &str = "ual/v2/c";

/// Validated Protocol v2 endpoint variants (§2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    Info { node: NodeName },
    InfoWildcard,
    Deliver { node: NodeName },
    Progress { node: NodeName },
    Artifact { node: NodeName },
    CaRenew { admin_node: NodeName },
    StateSync { node: NodeName },
    CaRenewCommit { admin_node: NodeName },
}

/// Validated Zenoh key expression bound to Protocol v2 (`ual/v2/c/<cluster_id_hex>/...`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyExprV2 {
    pub cluster_id: ClusterId,
    pub endpoint: EndpointKind,
}

impl KeyExprV2 {
    /// `ual/v2/c/<cluster_id_hex>/node/<node>/info`
    pub const fn info(cluster_id: ClusterId, node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::Info { node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/node/*/info`
    pub const fn info_wildcard(cluster_id: ClusterId) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::InfoWildcard,
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/node/<node>/deliver`
    pub const fn deliver(cluster_id: ClusterId, node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::Deliver { node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/node/<node>/progress`
    pub const fn progress(cluster_id: ClusterId, node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::Progress { node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/node/<node>/artifact`
    pub const fn artifact(cluster_id: ClusterId, node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::Artifact { node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/ca/<admin_node>/renew`
    pub const fn ca_renew(cluster_id: ClusterId, admin_node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::CaRenew { admin_node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/node/<node>/sync`
    pub const fn state_sync(cluster_id: ClusterId, node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::StateSync { node },
        }
    }

    /// `ual/v2/c/<cluster_id_hex>/ca/<admin_node>/renew_commit`
    pub const fn ca_renew_commit(cluster_id: ClusterId, admin_node: NodeName) -> Self {
        Self {
            cluster_id,
            endpoint: EndpointKind::CaRenewCommit { admin_node },
        }
    }

    /// Returns the cluster-scoped ACL prefix (`ual/v2/c/<cluster_id_hex>/**`).
    pub fn cluster_acl_prefix(cluster_id: &ClusterId) -> String {
        format!("{V2_PREFIX}/{}/**", cluster_id.to_hex())
    }

    /// Formats the canonical Zenoh key expression string.
    pub fn to_key_string(&self) -> String {
        let cid = self.cluster_id.to_hex();
        match &self.endpoint {
            EndpointKind::Info { node } => format!("{V2_PREFIX}/{cid}/node/{node}/info"),
            EndpointKind::InfoWildcard => format!("{V2_PREFIX}/{cid}/node/*/info"),
            EndpointKind::Deliver { node } => format!("{V2_PREFIX}/{cid}/node/{node}/deliver"),
            EndpointKind::Progress { node } => format!("{V2_PREFIX}/{cid}/node/{node}/progress"),
            EndpointKind::Artifact { node } => format!("{V2_PREFIX}/{cid}/node/{node}/artifact"),
            EndpointKind::CaRenew { admin_node } => {
                format!("{V2_PREFIX}/{cid}/ca/{admin_node}/renew")
            }
            EndpointKind::StateSync { node } => format!("{V2_PREFIX}/{cid}/node/{node}/sync"),
            EndpointKind::CaRenewCommit { admin_node } => {
                format!("{V2_PREFIX}/{cid}/ca/{admin_node}/renew_commit")
            }
        }
    }

    /// Strictly parses a Protocol v2 key expression, rejecting v1 keys (`ual/c/...`),
    /// invalid cluster IDs, wildcards outside `node/*/info`, uppercase characters,
    /// underscores, dots, and non-canonical path segments (§2.1, §2.3).
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        let mut parts = raw.split('/');
        let p0 = parts.next();
        let p1 = parts.next();
        let p2 = parts.next();
        let p3 = parts.next();
        let p4 = parts.next();
        let p5 = parts.next();
        let p6 = parts.next();
        if parts.next().is_some() {
            return Err(TransportError::InvalidKey("too many key segments"));
        }
        let (
            Some("ual"),
            Some("v2"),
            Some("c"),
            Some(cluster_hex),
            Some(area),
            Some(seg),
            Some(op),
        ) = (p0, p1, p2, p3, p4, p5, p6)
        else {
            return Err(TransportError::InvalidKey(
                "expected ual/v2/c/<cluster_id_hex>/<area>/<node>/<op>",
            ));
        };
        let cluster_id = parse_cluster_id_lower_hex(cluster_hex)?;
        let endpoint = match (area, seg, op) {
            ("node", "*", "info") => EndpointKind::InfoWildcard,
            ("node", node_raw, "info") => EndpointKind::Info {
                node: parse_node_segment(node_raw)?,
            },
            ("node", node_raw, "deliver") => EndpointKind::Deliver {
                node: parse_node_segment(node_raw)?,
            },
            ("node", node_raw, "progress") => EndpointKind::Progress {
                node: parse_node_segment(node_raw)?,
            },
            ("node", node_raw, "artifact") => EndpointKind::Artifact {
                node: parse_node_segment(node_raw)?,
            },
            ("node", node_raw, "sync") => EndpointKind::StateSync {
                node: parse_node_segment(node_raw)?,
            },
            ("ca", admin_raw, "renew") => EndpointKind::CaRenew {
                admin_node: parse_node_segment(admin_raw)?,
            },
            ("ca", admin_raw, "renew_commit") => EndpointKind::CaRenewCommit {
                admin_node: parse_node_segment(admin_raw)?,
            },
            _ => return Err(TransportError::InvalidKey("unknown v2 endpoint")),
        };
        Ok(Self {
            cluster_id,
            endpoint,
        })
    }

    /// Returns the normative Protocol v2 `Purpose` for this endpoint.
    pub const fn purpose(&self) -> Purpose {
        match &self.endpoint {
            EndpointKind::Info { .. } | EndpointKind::InfoWildcard => Purpose::Info,
            EndpointKind::Deliver { .. } => Purpose::Deliver,
            EndpointKind::Progress { .. } => Purpose::Progress,
            EndpointKind::Artifact { .. } => Purpose::Artifact,
            EndpointKind::CaRenew { .. } => Purpose::CaRenew,
            EndpointKind::StateSync { .. } => Purpose::StateSync,
            EndpointKind::CaRenewCommit { .. } => Purpose::CaRenewCommit,
        }
    }

    /// Returns the inbound queue assigned to this endpoint (§4.1).
    pub const fn queue_kind(&self) -> QueueKind {
        QueueKind::for_purpose(self.purpose())
    }

    /// Returns `true` for `node/*/info` wildcard discovery queries.
    pub const fn is_wildcard(&self) -> bool {
        matches!(self.endpoint, EndpointKind::InfoWildcard)
    }

    /// Returns the destination node segment from the key expression.
    ///
    /// **Security note (§3.1):** Receivers MUST pass raw bytes directly to
    /// `un-agent-link-protocol` verifiers and MUST NOT trust this segment as
    /// sender identity.
    pub const fn destination_node(&self) -> Option<&NodeName> {
        match &self.endpoint {
            EndpointKind::Info { node }
            | EndpointKind::Deliver { node }
            | EndpointKind::Progress { node }
            | EndpointKind::Artifact { node }
            | EndpointKind::StateSync { node } => Some(node),
            EndpointKind::CaRenew { admin_node } | EndpointKind::CaRenewCommit { admin_node } => {
                Some(admin_node)
            }
            EndpointKind::InfoWildcard => None,
        }
    }
}

/// Returns the maximum permitted encoded reply size in bytes for `purpose` (§3.1).
pub const fn max_reply_bytes(purpose: Purpose) -> usize {
    match purpose {
        Purpose::Info => Purpose::Info.max_encoded_envelope_bytes(),
        Purpose::StateSync => Purpose::StateSync.max_encoded_envelope_bytes(),
        Purpose::Deliver
        | Purpose::Progress
        | Purpose::Artifact
        | Purpose::CaRenew
        | Purpose::CaRenewCommit => MAX_ENCODED_ACK_BYTES,
    }
}

fn parse_cluster_id_lower_hex(raw: &str) -> Result<ClusterId, TransportError> {
    let bytes = raw.as_bytes();
    if bytes.len() != 32 {
        return Err(TransportError::InvalidKey(
            "cluster_id must be 32 lowercase hex chars",
        ));
    }
    let mut out = [0u8; 16];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_lower_hex_nibble(pair[0])?;
        let lo = decode_lower_hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(ClusterId(out))
}

fn decode_lower_hex_nibble(b: u8) -> Result<u8, TransportError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(TransportError::InvalidKey(
            "cluster_id must contain only lowercase hex digits",
        )),
    }
}

fn parse_node_segment(raw: &str) -> Result<NodeName, TransportError> {
    if raw.contains(['*', '.', '_', '/']) {
        return Err(TransportError::InvalidKey("forbidden char in node segment"));
    }
    NodeName::parse(raw).map_err(|_| TransportError::InvalidKey("invalid node segment"))
}
