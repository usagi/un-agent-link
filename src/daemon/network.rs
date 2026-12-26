//! Explicit private IPv4 or loopback mesh with mutual TLS and per-peer, directional ACLs.
use super::Shared;
use crate::{Config, Database, message};
use serde::Deserialize;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::{fs, num::NonZeroU16, path::Path, time::Duration};
use un_agent_link::sqlite::{
    StoreError,
    directory::{self, Lease},
    link::Transfer,
};

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Endpoint {
    Listen(PairAddress),
    Connect(PairAddress),
    Mesh(Mesh),
    Cluster(Cluster),
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Cluster {
    pub id: String,
    pub node: String,
    #[serde(default)]
    pub owners: BTreeMap<String, String>,
    #[serde(default)]
    pub listen: Option<String>,
    #[serde(default)]
    pub connect: Vec<String>,
    #[serde(default = "default_true")]
    pub multicast: bool,
    #[serde(default)]
    pub multicast_address: Option<String>,
    #[serde(default)]
    pub multicast_interface: Option<String>,
}

// A bare port always retains the original loopback-only behavior.
#[derive(Deserialize)]
#[serde(untagged)]
pub enum PairAddress {
    Local(NonZeroU16),
    Explicit(std::net::SocketAddrV4),
}

impl PairAddress {
    fn endpoint(&self) -> Result<String, String> {
        match self {
            Self::Local(port) => Ok(format!("tls/127.0.0.1:{port}")),
            Self::Explicit(addr)
                if addr.port() != 0 && (addr.ip().is_private() || addr.ip().is_loopback()) =>
            {
                Ok(format!("tls/{addr}"))
            }
            _ => Err("expected a private or loopback IPv4 address and nonzero port".into()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Trust {
    ca: String,
    port: NonZeroU16,
    listen: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mesh {
    trust: Option<BTreeMap<String, Trust>>,
    #[serde(default)]
    retired: BTreeSet<String>,
    node: String,
    ports: BTreeMap<String, PairAddress>,
    order: Option<Vec<String>>,
    #[serde(default)]
    pub owners: BTreeMap<String, String>,
}

impl Mesh {
    fn links(&self) -> Result<(String, Vec<String>), String> {
        let endpoints = self
            .ports
            .iter()
            .map(|(n, a)| Ok((n, a.endpoint()?)))
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        let order: Vec<_> = match &self.order {
            Some(order) => order.iter().collect(),
            None => self.ports.keys().collect(),
        };
        if endpoints.len() < 2
            || !endpoints.contains_key(&self.node)
            || endpoints.keys().any(|n| !directory::valid_name(n))
            || endpoints.values().collect::<BTreeSet<_>>().len() != endpoints.len()
            || order.len() != endpoints.len()
            || order.iter().copied().collect::<BTreeSet<_>>() != self.ports.keys().collect()
            || self
                .owners
                .values()
                .any(|owner| !endpoints.contains_key(owner))
        {
            return Err("invalid mesh membership or connection order".into());
        }
        let connect = order
            .into_iter()
            .take_while(|peer| **peer != self.node)
            .map(|peer| endpoints[peer].clone())
            .collect();
        Ok((endpoints[&self.node].clone(), connect))
    }
}

pub enum Network<T> {
    Legacy {
        incoming: BTreeMap<String, String>,
        outgoing: BTreeMap<String, String>,
        owners: BTreeMap<String, String>,
        transport: BTreeMap<String, T>,
    },
    Cluster {
        id: String,
        node: String,
        session: T,
    },
}

#[cfg(all(windows, feature = "zenoh"))]
pub fn protect_node(path: &Path, config: &Config) -> Result<(), String> {
    use std::io::{Read, Write};
    let node = match &config.zenoh {
        Some(Endpoint::Mesh(mesh)) => &mesh.node,
        Some(Endpoint::Cluster(cluster)) => &cluster.node,
        Some(_) if !config.actor.is_empty() => &config.actor,
        _ => return Err("node configuration required".into()),
    };
    let mut pem = zeroize::Zeroizing::new(Vec::with_capacity(32769));
    super::windows::input_pipe()?
        .take(32769)
        .read_to_end(&mut pem)
        .map_err(|_| "key input failed")?;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    if pem.len() > 32768 {
        return Err("node key too large".into());
    }
    let private = PrivateKeyDer::from_pem_slice(&pem).map_err(|_| "expected PEM private key")?;
    let cert = CertificateDer::from_pem_file(path.with_file_name("node.pem"))
        .map_err(|_| "cannot read node certificate")?;
    rustls::crypto::ring::sign::any_supported_type(&private)
        .and_then(|key| rustls::sign::CertifiedKey::new(vec![cert], key).keys_match())
        .map_err(|_| "invalid key or certificate mismatch")?;
    let blob = super::windows::protect(&format!("node/{node}"), &pem)?;
    fs::File::create_new(path.with_file_name("node.key.dpapi"))
        .and_then(|mut f| f.write_all(&blob))
        .map_err(|_| "cannot create protected node key".into())
}

fn credentials(path: &Path, actor: &str, manual: bool) -> Result<serde_json::Value, String> {
    let ca = path.with_file_name("ca.pem");
    let cert = path.with_file_name("node.pem");
    #[cfg(unix)]
    let key = path.with_file_name("node.key");
    #[cfg(windows)]
    let key = path.with_file_name("node.key.dpapi");
    for file in [&cert, &key].into_iter().chain(manual.then_some(&ca)) {
        if !file.is_file() || file.to_str().is_none() {
            return Err("missing or invalid TLS credential path".into());
        }
    }
    let meta = fs::symlink_metadata(&key).map_err(|_| "cannot read node key metadata")?;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 {
        return Err("node.key must be a private regular file (mode 0600 or 0400)".into());
    }
    let bytes = fs::read(&cert).map_err(|_| "cannot read node certificate")?;
    let (_, pem) =
        x509_parser::pem::parse_x509_pem(&bytes).map_err(|_| "invalid certificate PEM")?;
    let leaf = pem.parse_x509().map_err(|_| "invalid X.509 certificate")?;
    let mut names = leaf.subject().iter_common_name();
    if names.next().and_then(|cn| cn.as_str().ok()) != Some(actor) || names.next().is_some() {
        return Err("node certificate CN must match actor".into());
    }
    if !leaf.validity().is_valid() {
        return Err("node certificate outside validity period".into());
    }
    #[cfg(windows)]
    let (listen, connect, key) = {
        if !meta.is_file() || meta.len() > 65536 {
            return Err("invalid protected node key".into());
        }
        let raw = super::windows::unprotect(
            &format!("node/{actor}"),
            &fs::read(key).map_err(|_| "cannot read protected node key")?,
        )?;
        (
            "listen_private_key_base64",
            "connect_private_key_base64",
            base64::engine::general_purpose::STANDARD.encode(&raw),
        )
    };
    #[cfg(unix)]
    let (listen, connect) = ("listen_private_key", "connect_private_key");
    // Zenoh encodes file paths into endpoint parameters. A Windows verbatim
    // path contains a reserved '?' and can fail even for a valid certificate.
    // Give the transport the exact certificate bytes validated above.
    use base64::{Engine, engine::general_purpose::STANDARD};
    let pem = STANDARD.encode(&bytes);
    let mut tls = json!({
        "listen_certificate_base64":pem,(listen):key,
        "connect_certificate_base64":pem,(connect):key,
        "enable_mtls":true,"verify_name_on_connect":true,"close_link_on_expiration":true
    });
    if manual {
        let roots = fs::read(ca).map_err(|_| "cannot read TLS root certificate")?;
        tls["root_ca_certificate_base64"] = json!(STANDARD.encode(roots));
    }
    Ok(tls)
}

fn acl(
    incoming: &BTreeMap<String, String>,
    outgoing: &BTreeMap<String, String>,
) -> serde_json::Value {
    let mut subjects = vec![];
    let mut policies = vec![];
    let mut rules = vec![];
    for (own, peer) in incoming {
        let remote = &outgoing[peer];
        subjects.push(json!({"id":peer,"cert_common_names":[peer],"link_protocols":["tls"]}));
        let mut ids = vec![];
        for (action, flow, messages, key) in [
            ("receive", "ingress", vec!["query"], own),
            ("respond", "egress", vec!["declare_queryable", "reply"], own),
            ("send", "egress", vec!["query"], remote),
            (
                "confirm",
                "ingress",
                vec!["declare_queryable", "reply"],
                remote,
            ),
        ] {
            let id = format!("{action}-{peer}");
            rules.push(json!({"id":id,"permission":"allow","flows":[flow],"messages":messages,"key_exprs":[key,format!("{key}/sessions")]}));
            ids.push(id);
        }
        policies.push(json!({"subjects":[peer],"rules":ids}));
    }
    json!({"enabled":true,"default_permission":"deny","subjects":subjects,"rules":rules,"policies":policies})
}

#[allow(dead_code)]
pub(crate) fn enrollment(
    path: &Path,
    local: &str,
    peer: &str,
    ca: String,
    addr: std::net::SocketAddrV4,
    initiate: bool,
) -> Result<zenoh::Config, String> {
    use base64::Engine;
    let mut cfg = credentials(path, local, false)?;
    cfg["root_ca_certificate_base64"] = json!(base64::engine::general_purpose::STANDARD.encode(ca));
    let endpoint = format!("tls/{addr}");
    let (bind, dial) = if initiate {
        ("tls/127.0.0.1:0".to_owned(), vec![endpoint])
    } else {
        (endpoint, vec![])
    };
    let key = "ual/enroll/v1".to_string();
    let rules = acl(
        &BTreeMap::from([(key.clone(), peer.to_owned())]),
        &BTreeMap::from([(peer.to_owned(), key)]),
    );
    transport(cfg, rules, bind, dial)
}

pub fn prepare(
    path: &Path,
    config: &Config,
    db: &mut Database,
) -> Result<Option<Network<zenoh::Config>>, String> {
    configure(path, config, db, false)
}

fn configure(
    path: &Path,
    config: &Config,
    db: &mut Database,
    refresh: bool,
) -> Result<Option<Network<zenoh::Config>>, String> {
    let bind = |db: &mut Database,
                node: &str,
                owners: &BTreeMap<String, String>,
                retired: &BTreeSet<String>| {
        if refresh {
            db.refresh_mesh(node, owners, retired)
        } else {
            db.bind_profile(node, owners, retired)
        }
    };
    let Some(endpoint) = &config.zenoh else {
        return Ok(None);
    };
    if let Endpoint::Cluster(cluster) = endpoint {
        if !crate::cluster::valid_cluster_id(&cluster.id)
            || !directory::valid_name(&cluster.node)
            || cluster.owners.values().any(|owner| owner != &cluster.node)
        {
            return Err("invalid cluster configuration".into());
        }
        let cfg = build_cluster_config(path, cluster)?;
        let retired =
            crate::cluster::read_retired_mailboxes(path.parent().unwrap_or_else(|| Path::new(".")));
        bind(db, &cluster.node, &cluster.owners, &retired).map_err(message)?;
        return Ok(Some(Network::Cluster {
            id: cluster.id.clone(),
            node: cluster.node.clone(),
            session: cfg,
        }));
    }
    let mut incoming = BTreeMap::new();
    let mut isolated = None;
    let mut retired = BTreeSet::new();
    let mut outgoing = BTreeMap::new();
    let (node, listen, connect, owners) = match endpoint {
        Endpoint::Mesh(mesh) => {
            let node = &mesh.node;
            if mesh.trust.is_none() && !mesh.retired.is_empty() {
                return Err("unexpected retirement list".into());
            }
            if let Some(trust) = &mesh.trust {
                if trust.len() > 32
                    || mesh.order.is_some()
                    || trust.contains_key(node)
                    || trust.len() + 1 != mesh.ports.len()
                    || !mesh.ports.contains_key(node)
                    || trust.keys().any(|peer| !mesh.ports.contains_key(peer))
                {
                    return Err("invalid isolated links".into());
                }
                retired = mesh.retired.clone();
                if trust.is_empty() {
                    if mesh.owners.values().any(|owner| owner != node) {
                        return Err("invalid owner".into());
                    }
                    bind(db, node, &mesh.owners, &retired).map_err(message)?;
                    return Ok(None);
                }
                isolated = Some((trust, &mesh.ports));
            }
            let (listen, connect) = mesh.links()?;
            if !config.actor.is_empty() && mesh.owners.get(&config.actor) != Some(node) {
                return Err("invalid mesh membership".into());
            }
            for peer in mesh.ports.keys() {
                if peer == node {
                    continue;
                }
                incoming.insert(format!("ual/v2/{peer}/{node}/deliver"), peer.clone());
                outgoing.insert(peer.clone(), format!("ual/v2/{node}/{peer}/deliver"));
            }
            (node, listen, connect, mesh.owners.clone())
        }
        Endpoint::Listen(port) | Endpoint::Connect(port) => {
            if config.sessions.len() != 2
                || config.sessions.iter().any(|s| !directory::valid_name(s))
            {
                return Err("invalid node name".into());
            }
            let peer = config
                .sessions
                .iter()
                .find(|s| *s != &config.actor)
                .ok_or("missing peer")?;
            let node = &config.actor;
            incoming.insert(format!("ual/v1/{node}/deliver"), peer.clone());
            outgoing.insert(peer.clone(), format!("ual/v1/{peer}/deliver"));
            let (listen, connect) = if matches!(endpoint, Endpoint::Listen(_)) {
                (port.endpoint()?, vec![])
            } else {
                ("tls/127.0.0.1:0".to_owned(), vec![port.endpoint()?])
            };
            (
                node,
                listen,
                connect,
                config
                    .sessions
                    .iter()
                    .map(|s| (s.clone(), s.clone()))
                    .collect(),
            )
        }
        Endpoint::Cluster(_) => unreachable!("cluster handled above"),
    };
    let tls = credentials(path, node, isolated.is_none())?;
    let mut settings = BTreeMap::new();
    if let Some((trust, ports)) = isolated {
        use base64::Engine;
        // One isolated TLS listener per peer. A CA approved for a peer must
        // never authorize another peer's subject or key expressions.
        for (own, peer) in &incoming {
            let link = &trust[peer];
            let endpoint = |name: &str| -> Result<String, String> {
                let PairAddress::Explicit(addr) = &ports[name] else {
                    return Err("explicit address required".into());
                };
                Ok(format!("tls/{}:{}", addr.ip(), link.port))
            };
            let mut cfg = tls.clone();
            cfg["root_ca_certificate_base64"] =
                json!(base64::engine::general_purpose::STANDARD.encode(&link.ca));
            let (bind, dial) = if link.listen.unwrap_or(node < peer) {
                (endpoint(node)?, vec![])
            } else {
                ("tls/127.0.0.1:0".to_owned(), vec![endpoint(peer)?])
            };
            let rules = acl(&BTreeMap::from([(own.clone(), peer.clone())]), &outgoing);
            settings.insert(peer.clone(), transport(cfg, rules, bind, dial)?);
        }
    } else {
        settings.insert(
            String::new(),
            transport(tls, acl(&incoming, &outgoing), listen, connect)?,
        );
    }
    bind(db, node, &owners, &retired).map_err(message)?;
    Ok(Some(Network::Legacy {
        incoming,
        outgoing,
        owners,
        transport: settings,
    }))
}

fn build_cluster_config(path: &Path, cluster: &Cluster) -> Result<zenoh::Config, String> {
    let listen = cluster
        .listen
        .clone()
        .unwrap_or_else(|| "tls/0.0.0.0:0".to_owned());
    if !listen.starts_with("tls/") || cluster.connect.iter().any(|c| !c.starts_with("tls/")) {
        return Err("cluster endpoints must use tls/".into());
    }
    let mut tls = credentials(path, &cluster.node, true)?;
    // Cluster peers authenticate via the shared cluster CA; IPs may change freely over DHCP.
    tls["verify_name_on_connect"] = json!(false);
    cluster_transport(tls, cluster, listen)
}

fn cluster_transport(
    tls: serde_json::Value,
    cluster: &Cluster,
    listen: String,
) -> Result<zenoh::Config, String> {
    let prefix = format!("ual/c/{}/**", cluster.id);
    let rules = json!({
        "enabled": true,
        "default_permission": "deny",
        "subjects": [{"id": "cluster", "link_protocols": ["tls"]}],
        "rules": [{
            "id": "cluster-rw",
            "permission": "allow",
            "flows": ["ingress", "egress"],
            "messages": ["query", "reply", "declare_queryable"],
            "key_exprs": [prefix]
        }],
        "policies": [{"subjects": ["cluster"], "rules": ["cluster-rw"]}]
    });
    let mut multicast = json!({
        "enabled": cluster.multicast,
        "autoconnect": {"router": [], "peer": ["router", "peer"]}
    });
    if let Some(addr) = &cluster.multicast_address {
        multicast["address"] = json!(addr);
    }
    if let Some(iface) = &cluster.multicast_interface {
        multicast["interface"] = json!(iface);
    }
    zenoh::Config::from_json5(
        &json!({
            "mode": "peer",
            "transport": {"link": {"protocols": ["tls"], "tls": tls}},
            "access_control": rules,
            "listen": {"endpoints": [listen]},
            "connect": {
                "endpoints": cluster.connect,
                "exit_on_failure": false,
                "timeout_ms": -1,
                "retry": {"period_init_ms": 200, "period_max_ms": 1000, "period_increase_factor": 2}
            },
            "scouting": {
                "multicast": multicast,
                "gossip": {"enabled": true}
            },
            "open": {"return_conditions": {"connect_scouted": false, "declares": false}}
        })
        .to_string(),
    )
    .map_err(|_| "invalid Zenoh cluster configuration".into())
}

fn transport(
    tls: serde_json::Value,
    rules: serde_json::Value,
    listen: String,
    connect: Vec<String>,
) -> Result<zenoh::Config, String> {
    zenoh::Config::from_json5(
        &json!({
            "mode":"peer",
            "transport":{"link":{"protocols":["tls"],"tls":tls}},
            "access_control":rules,
            "listen":{"endpoints":[listen]},
            "connect":{"endpoints":connect,"exit_on_failure":false,"timeout_ms":-1,
                "retry":{"period_init_ms":200,"period_max_ms":1000,"period_increase_factor":2}},
            "scouting":{"multicast":{"enabled":false},"gossip":{"enabled":false}},
            "open":{"return_conditions":{"connect_scouted":false,"declares":false}}
        })
        .to_string(),
    )
    .map_err(|_| "invalid Zenoh configuration".into())
}

async fn transaction<T: Send + 'static>(
    db: &Shared,
    op: impl FnOnce(&mut Database) -> Result<T, StoreError> + Send + 'static,
) -> Result<T, String> {
    let db = db.clone();
    tokio::task::spawn_blocking(move || {
        let mut store = db.lock().map_err(|_| "storage lock failed")?;
        op(&mut store).map_err(|e| message(e).to_string())
    })
    .await
    .map_err(|_| "storage worker failed")?
}

// Finish loading the TLS credentials and binding the listener before exposing IPC.
pub async fn open(
    pair: Option<Network<zenoh::Config>>,
) -> Result<Option<Network<zenoh::Session>>, String> {
    let Some(pair) = pair else { return Ok(None) };
    match pair {
        Network::Legacy {
            incoming,
            outgoing,
            owners,
            transport,
        } => {
            let mut session = BTreeMap::new();
            for (peer, config) in transport {
                session.insert(
                    peer,
                    zenoh::open(config).await.map_err(|e| {
                        format!("cannot initialize Zenoh TLS listener or credentials: {e}")
                    })?,
                );
            }
            Ok(Some(Network::Legacy {
                incoming,
                outgoing,
                owners,
                transport: session,
            }))
        }
        Network::Cluster { id, node, session } => {
            let opened = zenoh::open(session)
                .await
                .map_err(|e| format!("cannot initialize Zenoh cluster session: {e}"))?;
            Ok(Some(Network::Cluster {
                id,
                node,
                session: opened,
            }))
        }
    }
}

async fn renew(_dir: &Path, _timer: &mut Option<tokio::time::Interval>) -> Result<(), String> {
    std::future::pending().await
}

pub async fn run(
    path: &Path,
    mut config: Config,
    mut pair: Option<Network<zenoh::Session>>,
    db: Shared,
) -> Result<(), String> {
    if let Some(Network::Cluster {
        id,
        node,
        mut session,
    }) = pair
    {
        let cluster_ep = match &config.zenoh {
            Some(Endpoint::Cluster(c)) => c.clone(),
            _ => return Err("missing cluster endpoint configuration".into()),
        };
        let mut last_auto_check: Option<std::time::Instant> = None;
        let mut last_renew_attempt: Option<std::time::Instant> = None;
        loop {
            match run_cluster_epoch(
                path,
                &id,
                &node,
                &session,
                db.clone(),
                &mut last_auto_check,
                &mut last_renew_attempt,
            )
            .await?
            {
                ClusterLoop::ReloadTls => {
                    let _ = session.close().await;
                    let cfg = build_cluster_config(path, &cluster_ep)?;
                    session = zenoh::open(cfg)
                        .await
                        .map_err(|e| format!("cannot reload Zenoh TLS session: {e}"))?;
                }
            }
        }
    }
    let mut timer = None::<tokio::time::Interval>;
    loop {
        let revision: Option<Revisions> = None;
        let poll = async { std::future::pending::<Result<Config, String>>().await };
        let next = tokio::select! {
            result=epoch(pair.as_ref(),db.clone(),revision)=>return result,
            result=poll=>Some(result?),
            result=renew(path.parent().unwrap(),&mut timer)=>{result?;None},
        };
        if let Some(Network::Legacy { transport, .. }) = pair.take() {
            for session in transport.into_values() {
                session
                    .close()
                    .await
                    .map_err(|_| "cannot close previous TLS session")?;
            }
        }
        if let Some(next) = next {
            config = next;
        }
        let prepared = configure(
            path,
            &config,
            &mut *db.lock().map_err(|_| "storage error")?,
            true,
        )?;
        pair = open(prepared).await?;
    }
}

type Revisions = (Vec<u8>, tokio::sync::mpsc::Sender<Vec<u8>>);
async fn epoch(
    pair: Option<&Network<zenoh::Session>>,
    db: Shared,
    revision: Option<Revisions>,
) -> Result<(), String> {
    let Some(Network::Legacy {
        incoming,
        outgoing,
        owners,
        transport,
    }) = pair
    else {
        return std::future::pending().await;
    };
    let stamp = revision
        .as_ref()
        .map(|(h, _)| ring::digest::digest(&ring::digest::SHA256, h));
    let prefix = stamp.as_ref().map_or(&[][..], |s| s.as_ref());
    let session_for = |name: &str| {
        transport
            .get(name)
            .or_else(|| transport.get(""))
            .expect("prepared route")
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel(128);
    let mut listeners = Vec::new();
    for key in incoming
        .keys()
        .flat_map(|key| [key.clone(), format!("{key}/sessions")])
    {
        let queue = tx.clone();
        let listener = session_for(&incoming[key.strip_suffix("/sessions").unwrap_or(&key)])
            .declare_queryable(key)
            .callback(move |q| {
                // On overload the sender retains the transfer until it gets an ACK.
                let _ = queue.try_send(q);
            })
            .await
            .map_err(|e| e.to_string())?;
        listeners.push(listener);
    }
    drop(tx);
    let receive = async {
        loop {
            let query = rx.recv().await.ok_or("receiver closed")?;
            let key = query.key_expr().as_str();
            if let Some(base) = key.strip_suffix("/sessions") {
                if incoming.contains_key(base) {
                    if let Some((history, _)) = &revision
                        && !query.payload().is_some_and(|p| {
                            p.len() == prefix.len() && p.to_bytes().as_ref() == prefix
                        })
                    {
                        let _ = query.reply(key, history.clone()).await;
                        continue;
                    }
                    let leases = transaction(&db, |s| Ok(s.local_leases())).await?;
                    let snapshot = serde_json::to_vec(&leases).map_err(|_| "invalid directory")?;
                    let _ = query.reply(key, snapshot).await;
                }
                continue;
            }
            let Some(peer) = incoming.get(key) else {
                continue;
            };
            let Some(payload) = query
                .payload()
                .filter(|p| p.len() <= 128 * 1024 + prefix.len())
            else {
                continue;
            };
            let bytes = payload.to_bytes();
            let Some(body) = bytes.strip_prefix(prefix) else {
                let _ = query.reply_err("membership mismatch").await;
                continue;
            };
            let Ok(t) = serde_json::from_slice::<Transfer>(body) else {
                continue;
            };
            if owners
                .get(&t.from)
                .map(String::as_str)
                .or_else(|| directory::owner(&t.from))
                != Some(peer.as_str())
            {
                continue;
            }
            let ack = format!("{}:{}", t.kind, t.id);
            if transaction(&db, move |s| s.receive(&t)).await.is_ok() {
                let _ = query.reply(key, ack).await;
            } else {
                let _ = query.reply_err("rejected").await;
            }
        }
    };
    let send = async {
        loop {
            let Some(t) = transaction(&db, |s| s.next_transfer()).await? else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            let destination = owners
                .get(&t.to)
                .map(String::as_str)
                .or_else(|| directory::owner(&t.to));
            let Some((peer, remote)) = destination.and_then(|n| outgoing.get_key_value(n)) else {
                transaction(&db, move |s| s.transfer_failure(&t, "rejected")).await?;
                continue;
            };
            let session = session_for(peer);
            let mut payload = prefix.to_vec();
            serde_json::to_writer(&mut payload, &t).map_err(|_| "invalid transfer")?;
            let failure = match session
                .get(remote)
                .payload(payload)
                .timeout(Duration::from_secs(1))
                .await
            {
                Err(_) => Some("send_failed"),
                Ok(replies) => match replies.recv_async().await {
                    Err(_) => Some("no_response"),
                    Ok(reply) => match reply.result() {
                        Err(_) => Some("rejected"),
                        Ok(sample)
                            if sample.key_expr().as_str() == remote
                                && sample.payload().to_bytes().as_ref()
                                    == format!("{}:{}", t.kind, t.id).as_bytes() =>
                        {
                            None
                        }
                        Ok(_) => Some("invalid_ack"),
                    },
                },
            };
            transaction(&db, move |s| match failure {
                Some(reason) => s.transfer_failure(&t, reason),
                None => s.acknowledge(&t),
            })
            .await?;
        }
    };
    // Poll peers independently so one offline peer cannot block discovery.
    let mut sync = tokio::task::JoinSet::new();
    for (node, key) in outgoing.clone() {
        let session = session_for(&node).clone();
        let db = db.clone();
        let update = revision
            .as_ref()
            .map(|(_, tx)| (prefix.to_vec(), tx.clone()));
        sync.spawn(async move {
            let key = format!("{key}/sessions");
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            loop {
                interval.tick().await;
                let query = session.get(&key).timeout(Duration::from_secs(1));
                let query = if let Some((head, _)) = &update {
                    query.payload(head.clone())
                } else {
                    query
                };
                let Ok(replies) = query.await else {
                    continue;
                };
                let Ok(reply) = replies.recv_async().await else {
                    continue;
                };
                let Ok(sample) = reply.result() else { continue };
                if sample.key_expr().as_str() != key || sample.payload().len() > 128 * 1024 {
                    continue;
                }
                let Ok(entries) =
                    serde_json::from_slice::<Vec<Lease>>(&sample.payload().to_bytes())
                else {
                    if let Some((_, tx)) = &update {
                        let _ = tx.try_send(sample.payload().to_bytes().to_vec());
                    }
                    continue;
                };
                let peer = node.clone();
                let _ = transaction(&db, move |s| s.discover(&peer, entries)).await;
            }
        });
    }
    tokio::select! {result=receive=>result,result=send=>result,_=sync.join_next()=>Err("directory worker stopped".into())}
}

enum ClusterLoop {
    ReloadTls,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ClusterPeerInfo {
    node: String,
    mailboxes: Vec<String>,
    leases: Vec<Lease>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    revoked: Option<crate::cluster::RevocationList>,
    #[serde(default)]
    cert_epoch: Option<crate::cluster::CertEpoch>,
}

fn file_sha256(path: &Path) -> Option<Vec<u8>> {
    let bytes = fs::read(path).ok()?;
    Some(
        ring::digest::digest(&ring::digest::SHA256, &bytes)
            .as_ref()
            .to_vec(),
    )
}

async fn member_fetch_renewed_cert(
    session: &zenoh::Session,
    dir: &Path,
    cluster_id: &str,
    my_node: &str,
) -> Result<i64, String> {
    let req = {
        let dir = dir.to_owned();
        let cid = cluster_id.to_owned();
        let node = my_node.to_owned();
        tokio::task::spawn_blocking(move || crate::cluster::build_renew_request(&dir, &cid, &node))
            .await
            .map_err(|_| "renew task failed".to_owned())?
            .map_err(|e| e.to_string())?
    };
    let payload = serde_json::to_vec(&req).map_err(|_| "invalid renew request".to_owned())?;
    let renew_key = format!("ual/c/{cluster_id}/ca/renew");
    let replies = session
        .get(&renew_key)
        .target(zenoh::query::QueryTarget::All)
        .payload(payload)
        .timeout(Duration::from_secs(4))
        .await
        .map_err(|e| e.to_string())?;
    while let Ok(reply) = replies.recv_async().await {
        let Ok(sample) = reply.result() else {
            continue;
        };
        let Ok(resp) =
            serde_json::from_slice::<crate::cluster::RenewResponse>(&sample.payload().to_bytes())
        else {
            continue;
        };
        let dir = dir.to_owned();
        let cid = cluster_id.to_owned();
        let node = my_node.to_owned();
        let cert_pem = resp.cert_pem;
        let res = tokio::task::spawn_blocking(move || {
            crate::cluster::install_renewed_cert(&dir, &cid, &node, &cert_pem)
        })
        .await
        .map_err(|_| "install task failed".to_owned())?;
        if let Ok(days) = res {
            return Ok(days);
        }
    }
    Err("no admin responder accepted certificate renewal".into())
}

async fn run_cluster_epoch(
    path: &Path,
    cluster_id: &str,
    my_node: &str,
    session: &zenoh::Session,
    db: Shared,
    last_auto_check: &mut Option<std::time::Instant>,
    last_renew_attempt: &mut Option<std::time::Instant>,
) -> Result<ClusterLoop, String> {
    let dir = path
        .parent()
        .ok_or_else(|| "invalid profile path".to_owned())?
        .to_owned();
    let cluster_id = cluster_id.to_owned();
    let my_node = my_node.to_owned();
    let is_admin = crate::cluster::read_cluster_meta(&dir)
        .map(|(_, _, a)| a)
        .unwrap_or(false);
    let cert_path = dir.join("node.pem");
    let initial_cert_hash = file_sha256(&cert_path);
    let ca_pem = fs::read(dir.join("ca.pem")).map_err(|_| "cannot read ca.pem")?;
    let initial_revoked = crate::cluster::RevocationList::load(&dir, &cluster_id)
        .map_err(|e| format!("invalid revocation list: {e}"))?;
    if initial_revoked
        .as_ref()
        .is_some_and(|r| r.nodes.contains(&my_node))
    {
        return Err("this node has been revoked from the cluster".into());
    }
    let revoked = std::sync::Arc::new(tokio::sync::RwLock::new(initial_revoked));
    let initial_epoch = crate::cluster::CertEpoch::load(&dir, &cluster_id)
        .ok()
        .flatten();
    let cert_epoch = std::sync::Arc::new(tokio::sync::RwLock::new(initial_epoch));
    let local_caps = crate::cluster::read_node_prefs(&dir);
    {
        let tags = local_caps.tags.clone();
        let desc = local_caps.description.clone();
        let _ = transaction(&db, move |s| {
            s.set_local_capabilities(tags, desc);
            Ok(())
        })
        .await;
    }

    let info_key = format!("ual/c/{cluster_id}/node/{my_node}/info");
    let deliver_key = format!("ual/c/{cluster_id}/node/{my_node}/deliver");
    let progress_key = format!("ual/c/{cluster_id}/node/{my_node}/progress");
    let artifact_key = format!("ual/c/{cluster_id}/node/{my_node}/artifact");
    let renew_key = format!("ual/c/{cluster_id}/ca/renew");
    let (tx, mut rx) = tokio::sync::mpsc::channel(128);
    let tx_info = tx.clone();
    let _info_listener = session
        .declare_queryable(&info_key)
        .callback(move |q| {
            let _ = tx_info.try_send(q);
        })
        .await
        .map_err(|e| e.to_string())?;
    let tx_prog = tx.clone();
    let _progress_listener = session
        .declare_queryable(&progress_key)
        .callback(move |q| {
            let _ = tx_prog.try_send(q);
        })
        .await
        .map_err(|e| e.to_string())?;
    let tx_art = tx.clone();
    let _artifact_listener = session
        .declare_queryable(&artifact_key)
        .callback(move |q| {
            let _ = tx_art.try_send(q);
        })
        .await
        .map_err(|e| e.to_string())?;
    let _renew_listener = if is_admin {
        let tx_renew = tx.clone();
        Some(
            session
                .declare_queryable(&renew_key)
                .callback(move |q| {
                    let _ = tx_renew.try_send(q);
                })
                .await
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };
    let _deliver_listener = session
        .declare_queryable(&deliver_key)
        .callback(move |q| {
            let _ = tx.try_send(q);
        })
        .await
        .map_err(|e| e.to_string())?;

    let receive = {
        let db = db.clone();
        let dir = dir.clone();
        let cluster_id = cluster_id.clone();
        let my_node = my_node.clone();
        let info_key = info_key.clone();
        let deliver_key = deliver_key.clone();
        let progress_key = progress_key.clone();
        let artifact_key = artifact_key.clone();
        let renew_key = renew_key.clone();
        let revoked = revoked.clone();
        let cert_epoch = cert_epoch.clone();
        let local_tags = local_caps.tags.clone();
        let local_desc = local_caps.description.clone();
        async move {
            loop {
                let query = rx.recv().await.ok_or("cluster receiver closed")?;
                let key = query.key_expr().as_str();
                if key.ends_with("/info") {
                    let (mailboxes, leases) =
                        transaction(&db, |s| Ok((s.local_mailboxes(), s.local_leases()))).await?;
                    let rev = revoked.read().await.clone();
                    let ep = cert_epoch.read().await.clone();
                    let payload = serde_json::to_vec(&ClusterPeerInfo {
                        node: my_node.clone(),
                        mailboxes,
                        leases,
                        tags: local_tags.clone(),
                        description: local_desc.clone(),
                        revoked: rev,
                        cert_epoch: ep,
                    })
                    .map_err(|_| "invalid peer info")?;
                    let _ = query.reply(&info_key, payload).await;
                    continue;
                }
                if is_admin && key == renew_key {
                    let Some(payload) = query.payload().filter(|p| p.len() <= 8 * 1024) else {
                        let _ = query.reply_err("invalid renew payload").await;
                        continue;
                    };
                    let Ok(req) =
                        serde_json::from_slice::<crate::cluster::RenewRequest>(&payload.to_bytes())
                    else {
                        let _ = query.reply_err("malformed renew request").await;
                        continue;
                    };
                    let rev = revoked.read().await.clone();
                    let target_dir = dir.clone();
                    let cid = cluster_id.clone();
                    let signed = tokio::task::spawn_blocking(move || {
                        crate::cluster::handle_renew_request(&target_dir, &cid, &req, rev.as_ref())
                    })
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                    match signed {
                        Some(resp) => {
                            if let Ok(bytes) = serde_json::to_vec(&resp) {
                                let _ = query.reply(&renew_key, bytes).await;
                            }
                        }
                        None => {
                            let _ = query.reply_err("renewal rejected").await;
                        }
                    }
                    continue;
                }
                if key == progress_key {
                    let Some(payload) = query.payload().filter(|p| p.len() <= 16 * 1024) else {
                        continue;
                    };
                    if let Ok(update) =
                        serde_json::from_slice::<directory::ProgressUpdate>(&payload.to_bytes())
                    {
                        let _ = transaction(&db, move |s| {
                            s.receive_progress(update);
                            Ok(())
                        })
                        .await;
                        let _ = query.reply(&progress_key, "ok").await;
                    }
                    continue;
                }
                if key == artifact_key {
                    let Some(payload) = query.payload().filter(|p| p.len() <= 3 * 1024 * 1024)
                    else {
                        let _ = query.reply_err("artifact too large").await;
                        continue;
                    };
                    let bytes = payload.to_bytes().to_vec();
                    let target_dir = dir.clone();
                    let saved = tokio::task::spawn_blocking(move || {
                        crate::cluster::save_received_artifact(&target_dir, &bytes)
                    })
                    .await
                    .ok()
                    .and_then(|r| r.ok());
                    match saved {
                        Some(meta) => {
                            let _ = query.reply(&artifact_key, meta.to_string()).await;
                        }
                        None => {
                            let _ = query.reply_err("invalid artifact").await;
                        }
                    }
                    continue;
                }
                if key != deliver_key {
                    continue;
                }
                let Some(payload) = query.payload().filter(|p| p.len() <= 128 * 1024) else {
                    continue;
                };
                let Ok(t) = serde_json::from_slice::<Transfer>(&payload.to_bytes()) else {
                    continue;
                };
                let sender_node = transaction(&db, {
                    let from = t.from.clone();
                    move |s| Ok(s.owner_of(&from).map(str::to_owned))
                })
                .await?;
                if let Some(ref snode) = sender_node
                    && revoked
                        .read()
                        .await
                        .as_ref()
                        .is_some_and(|r| r.nodes.contains(snode))
                {
                    let _ = query.reply_err("revoked").await;
                    continue;
                }
                let ack = format!("{}:{}", t.kind, t.id);
                let ev_kind = t.kind.clone();
                let ev_id = t.id.clone();
                let ev_from = t.from.clone();
                let ev_to = t.to.clone();
                match transaction(&db, move |s| s.receive_tracked(&t)).await {
                    Ok(is_new) => {
                        let _ = query.reply(key, ack).await;
                        if is_new {
                            crate::daemon::spawn_incoming_hook(
                                &dir, &my_node, &ev_kind, &ev_id, &ev_from, &ev_to,
                            )
                            .await;
                        }
                    }
                    Err(_) => {
                        let _ = query.reply_err("rejected").await;
                    }
                }
            }
        }
    };

    let discover = {
        let session = session.clone();
        let db = db.clone();
        let dir = dir.clone();
        let cert_path = cert_path.clone();
        let cluster_id = cluster_id.clone();
        let my_node = my_node.clone();
        let revoked = revoked.clone();
        let cert_epoch = cert_epoch.clone();
        let wild_key = format!("ual/c/{cluster_id}/node/*/info");
        #[cfg(not(test))]
        let renew_check_every = Duration::from_secs(600);
        #[cfg(test)]
        let renew_check_every = Duration::from_secs(2);
        async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            let mut last_purge: Option<std::time::Instant> = None;
            let purge_every = Duration::from_secs(6 * 3600);
            loop {
                interval.tick().await;
                if last_purge.is_none_or(|t| t.elapsed() >= purge_every) {
                    last_purge = Some(std::time::Instant::now());
                    match crate::cluster::try_read_storage_prefs(&dir) {
                        Ok(prefs) => {
                            let retention = prefs.retention_days;
                            if retention > 0 {
                                let cutoff = crate::now()
                                    .saturating_sub(retention.saturating_mul(86_400) as i64);
                                let _ = transaction(&db, move |s| {
                                    let _ = s.purge_older_than(cutoff);
                                    Ok(())
                                })
                                .await;
                                let d = dir.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    crate::cluster::purge_old_artifacts(&d, retention)
                                })
                                .await;
                            }
                        }
                        Err(e) => {
                            eprintln!("un-agent-link: skipping retention purge: {e}");
                        }
                    }
                }
                // Detect local node.pem replacement (admin CLI/GUI or completed renewal).
                if let Some(cur_hash) = file_sha256(&cert_path)
                    && initial_cert_hash.as_deref() != Some(cur_hash.as_slice())
                {
                    return Ok(ClusterLoop::ReloadTls);
                }
                if let Ok(Some(disk_epoch)) = crate::cluster::CertEpoch::load(&dir, &cluster_id) {
                    let mut guard = cert_epoch.write().await;
                    let is_newer = guard
                        .as_ref()
                        .is_none_or(|cur| disk_epoch.epoch > cur.epoch);
                    if is_newer {
                        *guard = Some(disk_epoch);
                    }
                }
                if let Ok(Some(disk_rev)) = crate::cluster::RevocationList::load(&dir, &cluster_id)
                {
                    let mut guard = revoked.write().await;
                    let is_newer = guard
                        .as_ref()
                        .is_none_or(|cur| disk_rev.revision > cur.revision);
                    if is_newer {
                        for n in &disk_rev.nodes {
                            let peer = n.clone();
                            let _ = transaction(&db, move |s| {
                                s.drop_cluster_peer(&peer);
                                Ok(())
                            })
                            .await;
                        }
                        if disk_rev.nodes.contains(&my_node) {
                            return Err("this node has been revoked from the cluster".to_owned());
                        }
                        *guard = Some(disk_rev);
                    }
                }
                // Handle manual renewal trigger on member nodes.
                if !is_admin
                    && crate::cluster::take_member_renew_request(&dir)
                    && member_fetch_renewed_cert(&session, &dir, &cluster_id, &my_node)
                        .await
                        .is_ok()
                {
                    return Ok(ClusterLoop::ReloadTls);
                }
                // Periodic auto-renewal using proportional threshold (min(30, cert_days / 3)).
                let due = last_auto_check.is_none_or(|t| t.elapsed() >= renew_check_every);
                if due {
                    *last_auto_check = Some(std::time::Instant::now());
                    if crate::cluster::cert_renew_due(&dir).unwrap_or(false) {
                        if is_admin {
                            let d = dir.clone();
                            let ok = tokio::task::spawn_blocking(move || {
                                crate::cluster::renew_self_as_admin(&d)
                            })
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_some();
                            if ok {
                                return Ok(ClusterLoop::ReloadTls);
                            }
                        } else if last_renew_attempt
                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(3))
                        {
                            *last_renew_attempt = Some(std::time::Instant::now());
                            if member_fetch_renewed_cert(&session, &dir, &cluster_id, &my_node)
                                .await
                                .is_ok()
                            {
                                return Ok(ClusterLoop::ReloadTls);
                            }
                        }
                    }
                }
                let Ok(replies) = session
                    .get(&wild_key)
                    .target(zenoh::query::QueryTarget::All)
                    .timeout(Duration::from_secs(1))
                    .await
                else {
                    continue;
                };
                while let Ok(reply) = replies.recv_async().await {
                    let Ok(sample) = reply.result() else {
                        continue;
                    };
                    if sample.payload().len() > 128 * 1024 {
                        continue;
                    }
                    let Ok(info) =
                        serde_json::from_slice::<ClusterPeerInfo>(&sample.payload().to_bytes())
                    else {
                        continue;
                    };
                    if info.node == my_node || !directory::valid_name(&info.node) {
                        continue;
                    }
                    if let Some(peer_rev) = info.revoked
                        && peer_rev.verify(&cluster_id, &ca_pem)
                    {
                        let mut guard = revoked.write().await;
                        let is_newer = guard
                            .as_ref()
                            .is_none_or(|cur| peer_rev.revision > cur.revision);
                        if is_newer {
                            let _ = peer_rev.save(&dir);
                            for n in &peer_rev.nodes {
                                let peer = n.clone();
                                let _ = transaction(&db, move |s| {
                                    s.drop_cluster_peer(&peer);
                                    Ok(())
                                })
                                .await;
                            }
                            if peer_rev.nodes.contains(&my_node) {
                                return Err(
                                    "this node has been revoked from the cluster".to_owned()
                                );
                            }
                            *guard = Some(peer_rev);
                        }
                    }
                    if let Some(peer_ep) = info.cert_epoch
                        && peer_ep.verify(&cluster_id, &ca_pem)
                    {
                        let is_newer = cert_epoch
                            .read()
                            .await
                            .as_ref()
                            .is_none_or(|cur| peer_ep.epoch > cur.epoch);
                        if is_newer {
                            if is_admin {
                                let _ = peer_ep.save(&dir);
                                *cert_epoch.write().await = Some(peer_ep);
                            } else if last_renew_attempt
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(2))
                            {
                                *last_renew_attempt = Some(std::time::Instant::now());
                                if member_fetch_renewed_cert(&session, &dir, &cluster_id, &my_node)
                                    .await
                                    .is_ok()
                                {
                                    let _ = peer_ep.save(&dir);
                                    *cert_epoch.write().await = Some(peer_ep);
                                    return Ok(ClusterLoop::ReloadTls);
                                }
                            }
                        }
                    }
                    let is_revoked = revoked
                        .read()
                        .await
                        .as_ref()
                        .is_some_and(|r| r.nodes.contains(&info.node));
                    if is_revoked {
                        let peer = info.node.clone();
                        let _ = transaction(&db, move |s| {
                            s.drop_cluster_peer(&peer);
                            Ok(())
                        })
                        .await;
                        continue;
                    }
                    let peer = info.node;
                    let mailboxes = info.mailboxes;
                    let leases = info.leases;
                    let tags = info.tags;
                    let description = info.description;
                    let _ = transaction(&db, move |s| {
                        s.discover_cluster_with_caps(&peer, mailboxes, leases, tags, description)
                    })
                    .await;
                }
            }
        }
    };

    let send = {
        let session = session.clone();
        let db = db.clone();
        let cluster_id = cluster_id.clone();
        let revoked = revoked.clone();
        async move {
            loop {
                let pending_prog = transaction(&db, |s| Ok(s.take_pending_progress())).await?;
                for upd in pending_prog {
                    let dest_node = transaction(&db, {
                        let to = upd.to.clone();
                        move |s| Ok(s.owner_of(&to).map(str::to_owned))
                    })
                    .await?;
                    if let Some(dn) = dest_node
                        && !revoked
                            .read()
                            .await
                            .as_ref()
                            .is_some_and(|r| r.nodes.contains(&dn))
                        && let Ok(payload) = serde_json::to_vec(&upd)
                    {
                        let remote = format!("ual/c/{cluster_id}/node/{dn}/progress");
                        let _ = session
                            .get(&remote)
                            .payload(payload)
                            .timeout(Duration::from_secs(2))
                            .await;
                    }
                }
                let Some(t) = transaction(&db, |s| s.next_transfer()).await? else {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    continue;
                };
                let dest_node = transaction(&db, {
                    let to = t.to.clone();
                    move |s| Ok(s.owner_of(&to).map(str::to_owned))
                })
                .await?;
                let Some(dest_node) = dest_node else {
                    transaction(&db, move |s| s.transfer_failure(&t, "rejected")).await?;
                    continue;
                };
                if revoked
                    .read()
                    .await
                    .as_ref()
                    .is_some_and(|r| r.nodes.contains(&dest_node))
                {
                    transaction(&db, move |s| s.transfer_failure(&t, "rejected")).await?;
                    continue;
                }
                let remote = format!("ual/c/{cluster_id}/node/{dest_node}/deliver");
                let payload = serde_json::to_vec(&t).map_err(|_| "invalid transfer")?;
                let failure = match session
                    .get(&remote)
                    .payload(payload)
                    .timeout(Duration::from_secs(2))
                    .await
                {
                    Err(_) => Some("send_failed"),
                    Ok(replies) => match replies.recv_async().await {
                        Err(_) => Some("no_response"),
                        Ok(reply) => match reply.result() {
                            Err(_) => Some("rejected"),
                            Ok(sample)
                                if sample.key_expr().as_str() == remote
                                    && sample.payload().to_bytes().as_ref()
                                        == format!("{}:{}", t.kind, t.id).as_bytes() =>
                            {
                                None
                            }
                            Ok(_) => Some("invalid_ack"),
                        },
                    },
                };
                transaction(&db, move |s| match failure {
                    Some(reason) => s.transfer_failure(&t, reason),
                    None => s.acknowledge(&t),
                })
                .await?;
            }
        }
    };

    tokio::select! {
        r = receive => r,
        r = discover => r,
        r = send => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn endpoint(input: &str) -> Option<String> {
        serde_json::from_str::<PairAddress>(input)
            .ok()?
            .endpoint()
            .ok()
    }
    #[test]
    fn pair_addresses_require_explicit_private_or_loopback_ip() {
        assert_eq!(endpoint("7447").as_deref(), Some("tls/127.0.0.1:7447"));
        assert_eq!(
            endpoint(r#""192.168.1.2:7447""#).as_deref(),
            Some("tls/192.168.1.2:7447")
        );
        for input in [
            "0",
            r#""0.0.0.0:7447""#,
            r#""10.1.1.2:0""#,
            r#""203.0.113.1:7447""#,
            r#""[::]:7447""#,
            r#""tcp/10.0.0.1:7447""#,
        ] {
            assert!(endpoint(input).is_none(), "{input}");
        }
    }

    #[test]
    fn explicit_order_permits_an_outbound_only_lan_peer() {
        let mut m:Mesh=serde_json::from_value(json!({"node":"a","ports":{"c":"192.168.1.20:7447","b":"192.168.1.21:7447","a":7447},"order":["c","b","a"]})).unwrap();
        assert_eq!(
            m.links().unwrap(),
            (
                "tls/127.0.0.1:7447".into(),
                vec![
                    "tls/192.168.1.20:7447".into(),
                    "tls/192.168.1.21:7447".into()
                ]
            )
        );
        m.node = "c".into();
        assert!(m.links().unwrap().1.is_empty());
        for invalid in [vec!["a", "b"], vec!["a", "b", "b"], vec!["a", "b", "d"]] {
            m.order = Some(invalid.into_iter().map(String::from).collect());
            assert!(m.links().is_err());
        }
        m.order = None;
        for value in ["127.0.0.1:7447", "0.0.0.0:7447", "203.0.113.1:7447"] {
            m.ports
                .insert("b".into(), PairAddress::Explicit(value.parse().unwrap()));
            assert!(m.links().is_err());
        }
    }
}
