//! Offline, opt-in v1 cluster conversion. No service management or implicit access to app homes.
use super::*;
use rusqlite::{Connection, OpenFlags};
use std::sync::Mutex as StdMutex;
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self, RootCertStore,
        pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject},
    },
};
use un_agent_link::v2::{
    self, V2InitOptions, V2ProfileDir,
    onboarding::{InviteIssuerParams, InviteJoinerParams},
};
use un_agent_link_protocol::{
    crypto::{Ed25519Keypair, X25519Secret},
    identity::{MailboxId, NodeName, pubkey_sha256},
    onboarding::{InviteAttemptLimiter, InviteMode},
};

const USAGE:&str="v2 migrate plan V1 [--hold-expired ID:KIND,...] (same trailing option on create/join)
v2 migrate enable-ipc V1 OUT
v2 migrate create V1 OUT [BIND_IP:PORT MEMBER ...] [--mcp-port PORT]
v2 migrate join V1 OUT ADMIN_IP:PORT [--mcp-port PORT]
v2 migrate mcp V1 OUT diff|apply|restore APP FILE
v2 migrate unresolved V1 OUT
v2 migrate rollback V1 OUT --history-reviewed [--reconciled ASKER/ID ... | --reconciled-file FILE] [--hold-expired ID:KIND,...]
Stop v1 on every node first. Use a new private OUT per node. Start OUT/profile only after all nodes report success and the same cluster ID. External MCP registrations remain unchanged.";
const DB: &str = "un-agent-link-node.sqlite3";
const DNS: &str = "migration.un-agent-link.invalid";

fn now() -> u64 {
    crate::now() as u64
}

#[cfg(test)]
fn check_db(path: &Path) -> Result<()> {
    check_held(path, "")
}

fn check_held(path: &Path, held: &str) -> Result<()> {
    use un_agent_link::sqlite::schema;
    ensure!(
        schema::check(path).map_err(|_| anyhow::anyhow!("invalid v1 database"))? == schema::VERSION,
        "unsupported v1 schema"
    );
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let at = crate::now();
    let busy: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM consultations WHERE answer IS NULL AND expires>?1)
        OR EXISTS(SELECT 1 FROM outbox o JOIN consultations c ON c.id=o.request_id
         WHERE c.expires>?1 AND (o.state='uncertain' OR (o.kind='reply' AND o.state!='fetched')))
        OR EXISTS(SELECT 1 FROM transfers t JOIN consultations c ON c.id=t.request_id
         WHERE t.delivered=0 AND c.expires>?1)",
        [at],
        |r| r.get(0),
    )?;
    ensure!(
        !busy,
        "resolve v1 requests, unread replies and outstanding deliveries first"
    );
    let mut q = db.prepare("SELECT request_id||':'||kind FROM outbox JOIN consultations ON request_id=id WHERE state='uncertain' AND expires<=? ORDER BY request_id,kind")?;
    let ids = q
        .query_map([at], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(
        ids.join(",") == held,
        "expired uncertain notifications require exact --hold-expired list after review: {}",
        ids.join(",")
    );
    Ok(())
}

fn options(src: &Path, node: &str) -> Result<V2InitOptions> {
    let mut opts = V2InitOptions::with_node(NodeName::parse(node)?);
    let doc = load_config_doc(src)?.context("missing v1 config.toml")?;
    if let Some(net) = doc.get("network") {
        let table = net.as_table().context("invalid v1 network")?;
        for (k, v) in table.iter() {
            ensure!(
                match k {
                    "listen" | "multicast_interface" | "multicast_address" => v.is_str(),
                    "connect" => v.as_array().is_some_and(|a| a.iter().all(|e| e.is_str())),
                    "multicast" => v.is_bool(),
                    _ => false,
                },
                "unsupported v1 network setting: {k}"
            );
        }
    }
    if let Some(node) = doc.get("node") {
        for (k, v) in node.as_table().context("invalid v1 node")?.iter() {
            ensure!(
                match k {
                    "description" => v.is_str(),
                    "agents" | "tags" => v.as_array().is_some_and(|a| a.iter().all(|e| e.is_str())),
                    _ => false,
                },
                "unsupported v1 node setting: {k}"
            );
        }
    }
    let prefs = read_node_prefs(src);
    opts.description = prefs.description.unwrap_or_default();
    opts.tags = prefs.tags;
    opts.fixed_mailboxes = list_agents(src)?;
    ensure!(!opts.fixed_mailboxes.is_empty(), "no authorized agents");
    for a in &opts.fixed_mailboxes {
        validate_agent_name(a)?;
        MailboxId::parse(a)?;
    }
    let net = read_network_prefs(src);
    opts.listen = vec![net.listen.unwrap_or_else(|| "tls/0.0.0.0:0".into())];
    opts.connect = net.connect;
    for ep in &opts.listen {
        un_agent_link_zenoh::validate_tls_endpoint(ep, true)?;
    }
    for ep in &opts.connect {
        un_agent_link_zenoh::validate_tls_endpoint(ep, false)?;
    }
    opts.multicast = net.multicast;
    opts.multicast_address = net.multicast_address;
    opts.multicast_interface = net.multicast_interface;
    Ok(opts)
}

fn backup(src: &Path, dst: &Path, held: &str) -> Result<()> {
    fs::create_dir(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let ty = e.file_type()?;
        ensure!(!ty.is_symlink(), "linked profile entry");
        if !ty.is_file() {
            continue;
        }
        let name = e.file_name();
        let f = name.to_string_lossy();
        // An active Claude reader holds an exclusive, empty process lock on Windows.
        let monitor = f
            .strip_prefix(".monitor-")
            .and_then(|n| n.strip_suffix(".lock"))
            .is_some_and(|n| uuid::Uuid::parse_str(n).is_ok());
        if monitor
            || f == "ual.lock"
            || matches!(f.strip_prefix(DB), Some("-wal" | "-shm" | "-journal"))
        {
            continue;
        }
        let dest = dst.join(&name);
        if f == DB {
            let db = Connection::open_with_flags(e.path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            db.backup("main", &dest, None)?;
            check_held(&dest, held)?;
        } else {
            let mut out = fs::File::create_new(&dest)?;
            std::io::copy(&mut fs::File::open(e.path())?, &mut out)?;
            out.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dest, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(())
}

fn roots(src: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(src.join("ca.pem"))?)?;
    Ok(roots)
}

fn client(src: &Path, node: &str) -> Result<TlsConnector> {
    let key = load_keypair(src, NODE_KEY_FILE, "node", node)?;
    let cert = CertificateDer::from_pem_file(src.join("node.pem"))?;
    let provider = provider();
    let roots = Arc::new(roots(src)?);
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        roots.clone(),
        provider.clone(),
    )
    .build()?;
    verifier.verify_client_cert(&cert, &[], rustls::pki_types::UnixTime::now())?;
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_client_auth_cert(
            vec![cert],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

fn server(src: &Path, id: &str) -> Result<TlsAcceptor> {
    let ca = load_keypair(src, CA_KEY_FILE, "ca", id)?;
    ensure!(
        ca.public_key_raw() == ca_public_key_bytes(&fs::read(src.join("ca.pem"))?)?,
        "v1 CA key mismatch"
    );
    // Only the CA holder can mint the dedicated SAN. Ordinary v1 leaves have no SAN.
    let key = KeyPair::generate_for(&PKCS_ED25519)?;
    let mut params = CertificateParams::new(vec![DNS.to_owned()])?;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::from_unix_timestamp(crate::now() - SKEW)?;
    params.not_after = OffsetDateTime::from_unix_timestamp(crate::now() + 600)?;
    let cert = params.signed_by(&key, &Issuer::new(ca_params(id, crate::now())?, &ca))?;
    let provider = provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots(src)?),
        provider.clone(),
    )
    .build()?;
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

// This issuer exists only inside a fresh, unpublished cluster with a single CA holder.
// Any interrupted run is quarantined and cannot be resumed as a second issuer.
async fn issue(
    dir: &Path,
    tls: TlsAcceptor,
    addr: SocketAddr,
    mut members: BTreeSet<String>,
) -> Result<()> {
    let p = V2ProfileDir::new(dir);
    let (cfg, id, store) = v2::load_v2_identity_and_store(dir, now())?;
    let ca = id.ca_key.context("missing v2 CA")?;
    let pem = fs::read(p.ca_cert_path())?;
    let der = v2::decode_pem(&pem, "CERTIFICATE")?;
    let store = Arc::new(StdMutex::new(store));
    let listener = TcpListener::bind(addr).await?;
    println!("{}", json!({"listening":listener.local_addr()?}));
    std::io::stdout().flush()?;
    let mut clients = Vec::new();
    let mut refused = 0;
    while !members.is_empty() {
        let (socket, _) = listener.accept().await?;
        let handshake = async {
            let stream = tls.accept(socket).await?;
            let leaf = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|c| c.first())
                .context("missing v1 identity")?;
            let peer = extract_cn(v2::encode_pem("CERTIFICATE", leaf).as_bytes())?;
            ensure!(members.contains(&peer), "unexpected member");
            Ok::<_, anyhow::Error>((stream, peer))
        };
        let Ok(Ok((mut stream, peer))) =
            tokio::time::timeout(Duration::from_secs(10), handshake).await
        else {
            refused += 1;
            ensure!(refused < 16, "too many rejected migration handshakes");
            continue;
        };
        members.remove(&peer);
        let expected = NodeName::parse(&peer)?;
        let invite_id = random_bytes::<16>()?;
        let code = format!(
            "{:06}",
            u32::from_be_bytes(random_bytes::<4>()?) % 1_000_000
        );
        store
            .lock()
            .map_err(|_| anyhow::anyhow!("store unavailable"))?
            .create_invite(invite_id, &code, now() + 60, 1, now())?;
        stream.write_all(&pubkey_sha256(&ca.public_bytes())).await?;
        stream.write_all(code.as_bytes()).await?;
        v2::onboarding::issue_to_peer(
            &mut stream,
            store.clone(),
            Arc::new(StdMutex::new(InviteAttemptLimiter::new(invite_id, 1))),
            InviteIssuerParams {
                invite_id,
                ca_cert_der: &der,
                ca_pem: &pem,
                ca_key: &ca,
                cluster_description: &cfg.description,
                readiness_check: Arc::new(|_, _| true),
                clock: Arc::new(now),
            },
            |_| async { Ok(()) },
            Some(&expected),
        )
        .await?;
        ensure!(stream.read_u8().await? == 1, "member persistence failed");
        clients.push(stream);
    }
    for mut stream in clients {
        stream.write_u8(1).await?;
        stream.shutdown().await?;
    }
    Ok(())
}

async fn join(dir: &Path, opts: V2InitOptions, tls: TlsConnector, addr: SocketAddr) -> Result<()> {
    let mut s = tls
        .connect(DNS.try_into()?, TcpStream::connect(addr).await?)
        .await?;
    let mut pin = [0; 32];
    let mut code = [0; 6];
    s.read_exact(&mut pin).await?;
    s.read_exact(&mut code).await?;
    let ed = Ed25519Keypair::generate()?;
    let x = X25519Secret::generate()?;
    v2::onboarding::run_invite_joiner_tcp_with_hook(
        &mut s,
        InviteJoinerParams {
            invite_id: None,
            mode: InviteMode::SingleUse {
                ca_pubkey_hash: Some(pin),
            },
            code: std::str::from_utf8(&code)?,
            joiner_node: opts.node_name.clone(),
            joiner_ed_key: &ed,
            joiner_enc_x25519_pub: x.public_bytes(),
            now_unix: now(),
        },
        |enrolled| {
            v2::save_enrolled_v2_node(dir, enrolled, &ed, &x, opts)
                .map(|_| ())
                .map_err(|e| e.to_string())
        },
    )
    .await?;
    s.write_u8(1).await?;
    ensure!(s.read_u8().await? == 1, "issuer did not finish");
    Ok(())
}

// Publish both files as one unit before the client file can change.
fn publish_record(record: &Path, raw: &[u8], manifest: &[u8]) -> Result<()> {
    let parent = record.parent().context("missing record parent")?;
    let work = tempfile::tempdir_in(parent)?;
    write_private(&work.path().join("original"), raw, false)?;
    write_private(&work.path().join("manifest"), manifest, false)?;
    #[cfg(unix)]
    fs::File::open(work.path())?.sync_all()?;
    ensure!(
        !record.try_exists()?,
        "restore the previous migration first"
    );
    fs::rename(work.path(), record)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn client_registration(
    src: &Path,
    out: &Path,
    cfg: &v2::V2NodeConfig,
    args: &[&str],
) -> Result<()> {
    use v2::mcp_dialects::{ClientDialect, EditOp, EditOptions, TransportSpec, edit_client_config};
    let [action, app, path] = args else {
        anyhow::bail!(USAGE)
    };
    let (dialect, agent) = match *app {
        "codex" => (ClientDialect::Codex, "codex"),
        "claude-code" => (ClientDialect::ClaudeCode, "claude"),
        "antigravity" => (ClientDialect::Antigravity, "antigravity"),
        "cursor" => (ClientDialect::Cursor, "cursor"),
        _ => anyhow::bail!("unsupported HTTP MCP client"),
    };
    let path = Path::new(path);
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 4_194_304,
        "expected regular settings file"
    );
    let file = path.canonicalize()?;
    ensure!(
        !file.starts_with(src.canonicalize()?) && !file.starts_with(out.canonicalize()?),
        "choose a separate client file"
    );
    let raw = fs::read(&file)?;
    let record = out.join(format!("mcp-{agent}"));
    let hash = |bytes: &[u8]| hex_encode(digest::digest(&digest::SHA256, bytes).as_ref());
    let desired = if *action == "restore" {
        let manifest: Value = serde_json::from_slice(&fs::read(record.join("manifest"))?)?;
        let old = fs::read(record.join("original"))?;
        ensure!(
            manifest["file"] == json!(file)
                && manifest["before"] == hash(&old)
                && (manifest["after"] == hash(&raw) || old == raw),
            "client settings changed; reconcile before restoring"
        );
        old
    } else {
        ensure!(matches!(*action, "diff" | "apply"), USAGE);
        ensure!(
            cfg.fixed_mailboxes.iter().any(|m| m == agent),
            "agent absent from migration"
        );
        // Refuse missing, disabled or custom entries, including those for a different v1 profile.
        ensure!(
            crate::mcp_register::change(src, agent, "diff", &file)?["change"] == "none",
            "expected an existing matching v1 client"
        );
        let env = format!("UN_AGENT_LINK_{}_TOKEN", agent.to_ascii_uppercase());
        let url = format!("http://127.0.0.1:{}/mcp/{agent}", cfg.mcp_http_port);
        ensure!(
            cfg.mcp_http_bind == "127.0.0.1" && cfg.mcp_http_enabled,
            "expected IPv4 loopback HTTP MCP"
        );
        let spec = TransportSpec::Http {
            url: url.clone(),
            bearer_token: None,
            bearer_token_env_var: Some(env.clone()),
        };
        let options = EditOptions {
            profile: &cfg.profile,
            agent,
            allow_plaintext_in_git: false,
            token_store: None,
        };
        let work = tempfile::tempdir_in(out)?;
        let staged = work.path().join("settings");
        fs::write(&staged, &raw)?;
        edit_client_config(dialect, EditOp::Apply, &staged, &spec, &options)?;
        let updated = fs::read(staged)?;
        ensure!(updated.len() <= 4_194_304, "migrated settings exceed 4 MiB");
        println!(
            "{}",
            json!({"agent":agent,"url":url,"required_environment":env,"action":action})
        );
        if *action == "diff" {
            return Ok(());
        }
        ensure!(
            !out.join(format!("restored-{agent}")).try_exists()?,
            "already restored"
        );
        let manifest = json!({"file":file,"before":hash(&raw),"after":hash(&updated)});
        publish_record(&record, &raw, &serde_json::to_vec(&manifest)?)?;
        updated
    };
    ensure!(
        file.symlink_metadata()?.is_file() && fs::read(&file)? == raw,
        "client settings changed during migration"
    );
    crate::mcp_register::replace_atomic(&file, &desired)?;
    if *action == "restore" {
        fs::rename(&record, out.join(format!("restored-{agent}")))?;
    }
    Ok(())
}

// Failed attempts of replies, receipts and artifacts have their own ACKs.
// An explicit artifact retry resets attempts, so include even zero-attempt failures.
// Deduplicate by consultation even if multiple transfers lost their ACKs.
const UNRESOLVED: &str = "SELECT asker_node,request_id FROM consultations
    WHERE state!='open' AND delivery_state IN ('queued','awaiting_ack','uncertain')
    UNION SELECT asker_node,request_id FROM outbox WHERE state='failed' AND (attempts>0 OR kind='artifact')
    ORDER BY asker_node,request_id";

// Match a sorted operator-reviewed file line by line so rollback does not depend
// on argv length or require loading the full retained history into memory.
fn reconcile(db: &Connection, args: &[&str]) -> Result<()> {
    use std::io::{BufRead, BufReader, Read};
    let mut input = None;
    let mut inline = BTreeSet::new();
    match args {
        [] => {}
        ["--reconciled", ids @ ..] if !ids.is_empty() => {
            for id in ids {
                ensure!(inline.insert(*id), "duplicate reconciliation ID");
            }
        }
        ["--reconciled-file", file] => {
            ensure!(
                fs::symlink_metadata(file)?.is_file(),
                "expected a regular list file"
            );
            let mut open = fs::File::options();
            open.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
            }
            let f = open.open(file)?;
            ensure!(f.metadata()?.is_file(), "expected a regular list file");
            input = Some(BufReader::new(f));
        }
        _ => anyhow::bail!(USAGE),
    }
    let mut query = db.prepare(UNRESOLVED)?;
    let mut rows = query.query([])?;
    let mut line = String::new();
    while let Some(row) = rows.next()? {
        let key = format!("{}/{}", row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        ensure!(
            key.len() < 256 && !key.chars().any(char::is_control),
            "invalid request identifier"
        );
        if let Some(f) = &mut input {
            line.clear();
            let n = f.by_ref().take(512).read_line(&mut line)?;
            ensure!(
                n < 512 && line.trim_end_matches('\n').trim_end_matches('\r') == key,
                "expected reviewed ID {key}; use migrate unresolved"
            );
        } else {
            ensure!(
                inline.remove(key.as_str()),
                "reconcile {key} first; use migrate unresolved for the complete list"
            );
        }
    }
    if let Some(f) = &mut input {
        ensure!(
            f.fill_buf()?.is_empty(),
            "unexpected extra reconciliation IDs"
        );
    }
    ensure!(inline.is_empty(), "unexpected extra reconciliation IDs");
    Ok(())
}

// Copy policy only, never queued notices or messages. Older IPC migrations
// need the same one-time import before their first upgraded daemon starts.
// A crash must never leave a partial switch, mute marker or rollback receipt.
fn publish_marker(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing marker parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn import_mutes(src: &Path, profile: &Path, node: &str) -> Result<()> {
    let marker = profile.join("v1-mutes-imported");
    if marker.try_exists()? {
        ensure!(
            marker.symlink_metadata()?.is_file() && fs::read(&marker)? == node.as_bytes(),
            "invalid mute import record"
        );
        return Ok(());
    }
    if src.join(DB).try_exists()? {
        let old = Connection::open_with_flags(src.join(DB), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let mut journal =
            Connection::open_with_flags(profile.join(DB), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        let tx = journal.transaction()?;
        let mut q = old.prepare("SELECT recipient FROM muted")?;
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            let recipient = row?;
            use un_agent_link::sqlite::directory::{owner, valid_name};
            ensure!(
                owner(&recipient) == Some(node)
                    || recipient
                        .strip_prefix(node)
                        .and_then(|s| s.strip_prefix('-'))
                        .is_some_and(valid_name),
                "invalid local notification recipient"
            );
            tx.execute(
                "INSERT OR IGNORE INTO muted(recipient) VALUES(?)",
                [recipient],
            )?;
        }
        tx.commit()?;
    }
    publish_marker(&marker, node.as_bytes())
}

enum Offline<'a> {
    Enable,
    Client(&'a [&'a str]),
    List,
    Rollback(&'a [&'a str]),
}

// Drive the check from the engine, including deliveries not yet mirrored
// when the daemon stopped. No receipt is inferred from a successful ACK.
fn check_answer_receipts(db: &Connection, ipc: &Connection, node: &str) -> Result<()> {
    let mut answers=db.prepare("SELECT request_id,from_mailbox_id,lower(hex(ask_transfer_id)),expires_at,answer_utf8 FROM consultations WHERE asker_node=? AND state='answered' AND expires_at>?")?;
    let mut rows = answers.query(rusqlite::params![node, crate::now()])?;
    let mut receipt = ipc.prepare(
        "SELECT EXISTS(SELECT 1 FROM consultations c JOIN outbox o ON o.request_id=c.id
        WHERE c.sender=?1 AND c.expires=?2 AND c.answer=?3 AND o.kind='reply' AND o.state='fetched'
        AND (c.retry_key=?4 OR (c.retry_key IS NULL AND c.id=?5)))",
    )?;
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let mailbox: String = row.get(1)?;
        let transfer: String = row.get(2)?;
        let expires: i64 = row.get(3)?;
        let answer: String = row.get(4)?;
        let sender = match mailbox.strip_prefix('~') {
            Some(m) => format!("~{node}/{m}"),
            None => format!("{node}-{mailbox}"),
        };
        let key = format!("v2:{node}:{id}:{transfer}:{expires}");
        ensure!(
            receipt.query_row(rusqlite::params![sender, expires, answer, key, id], |r| {
                r.get::<_, bool>(0)
            })?,
            "missing IPC reply receipt; retrieve replies or wait for expiry before rollback"
        );
    }
    Ok(())
}

fn offline(src: &Path, out: &Path, action: Offline<'_>) -> Result<()> {
    let p = V2ProfileDir::new(out.join("profile"));
    let backup = out.join("v1-backup");
    for path in [out, p.root(), &backup] {
        ensure!(
            path.symlink_metadata()?.is_dir(),
            "expected migration directory"
        );
    }
    let _lock = v2::try_acquire_profile_lock(&p)?;
    let dest = p.root().join("v2-config.retired");
    let finishing = matches!(action, Offline::Rollback(_))
        && !p.config_path().try_exists()?
        && dest.try_exists()?;
    let cfg = if finishing {
        ensure!(
            dest.symlink_metadata()?.is_file(),
            "missing retired profile"
        );
        v2::V2NodeConfig::load(&dest)?
    } else {
        v2::V2NodeConfig::load(&p.config_path())?
    };
    let receipt: Value = serde_json::from_slice(&fs::read(out.join("migration.json"))?)?;
    ensure!(
        receipt["cluster_id_hex"] == cfg.cluster_id_hex
            && receipt["node_name"] == cfg.node_name
            && read_cluster_meta(src)?.1 == cfg.node_name,
        "migration receipt mismatch"
    );
    for name in [
        "node.pem",
        "ca.pem",
        "authorized.json",
        "config.toml",
        NODE_KEY_FILE,
    ] {
        ensure!(
            fs::read(src.join(name))? == fs::read(backup.join(name))?,
            "v1 changed since migration"
        );
    }
    let held = receipt["held_expired"].as_str().unwrap_or("");
    if src.join(DB).try_exists()? {
        check_held(&src.join(DB), held)?;
    }
    let active = src.join(".v2-active");
    if active.try_exists()? {
        ensure!(
            active.symlink_metadata()?.is_file()
                && fs::canonicalize(fs::read_to_string(&active)?)? == out.canonicalize()?,
            "different active migration"
        );
    }
    if let Offline::Client(args) = action {
        ensure!(!active.try_exists()?, "IPC uses existing MCP registrations");
        return client_registration(src, out, &cfg, args);
    }
    let db = Connection::open_with_flags(p.db_path(), OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let (cluster,node,initialized,trust):(String,String,bool,String)=db.query_row(
        "SELECT lower(hex(cluster_id)),local_node,initialized,trust_state FROM daemon_meta WHERE singleton=1",
        [],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    ensure!(
        cluster == cfg.cluster_id_hex && node == cfg.node_name,
        "v2 database identity mismatch"
    );
    ensure!(
        matches!(
            trust.as_str(),
            "healthy" | "bootstrap_sync_required" | "recovery_sync_only" | "restored_hold"
        ),
        "unknown database trust state"
    );
    if matches!(action, Offline::Enable) {
        let saved = crate::daemon::auth::validate_saved(src).map_err(anyhow::Error::msg)?;
        v2::daemon::LocalMcpStores::load(&p, &cfg)?;
        for app in ["codex", "claude", "antigravity", "cursor"] {
            ensure!(
                !out.join(format!("mcp-{app}")).try_exists()?,
                "restore client registration first"
            );
        }
        ensure!(!active.try_exists()?, "already enabled");
        // Provision the notice journal before exposing the switch. Never silently
        // re-create it on restart: that could replay already claimed wake-ups.
        let journal = p.root().join(DB);
        let fixed = cfg
            .fixed_mailboxes
            .iter()
            .map(|a| format!("{}-{a}", cfg.node_name))
            .collect::<Vec<_>>();
        let mut store = un_agent_link::sqlite::Store::open(
            journal,
            fixed.iter().map(String::as_str),
            crate::now,
        )
        .map_err(|_| anyhow::anyhow!("cannot provision notification journal"))?;
        let owners = fixed
            .into_iter()
            .map(|id| (id, cfg.node_name.clone()))
            .collect();
        store
            .bind_profile(&cfg.node_name, &owners, &Default::default())
            .map_err(|_| anyhow::anyhow!("cannot bind notification journal"))?;
        drop(store);
        let writable = Connection::open_with_flags(p.db_path(), OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        v2::daemon::reserve_saved_ipc(&writable, &cfg.node_name, saved)?;
        drop(writable);
        import_mutes(src, p.root(), &cfg.node_name)?;
        let abs = out.canonicalize()?;
        let path = abs.to_str().context("non UTF-8 output path")?;
        publish_marker(&active, path.as_bytes())?;
        return Ok(());
    }
    if !initialized || trust != "healthy" {
        eprintln!(
            "v2 history may be incomplete (initialized={initialized}, trust={trust}); verify separate records and peer receipts"
        );
    }
    let Offline::Rollback(args) = action else {
        let mut q = db.prepare(UNRESOLVED)?;
        let mut rows = q.query([])?;
        let mut stdout = std::io::stdout().lock();
        while let Some(row) = rows.next()? {
            let key = format!("{}/{}", row.get::<_, String>(0)?, row.get::<_, String>(1)?);
            ensure!(
                key.len() < 256 && !key.chars().any(char::is_control),
                "invalid request identifier"
            );
            writeln!(stdout, "{key}")?;
        }
        return Ok(());
    };
    for agent in ["codex", "claude", "cursor", "antigravity"] {
        ensure!(
            !out.join(format!("mcp-{agent}")).try_exists()?,
            "restore migrated MCP settings first"
        );
    }
    let busy: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM consultations WHERE state='open')
      OR EXISTS(SELECT 1 FROM outbox WHERE state IN ('pending','in_flight'))
      OR EXISTS(SELECT 1 FROM artifacts WHERE state!='committed')",
        [],
        |r| r.get(0),
    )?;
    ensure!(!busy, "resolve v2 work before rollback");
    let (args, notices) = match args {
        [args @ .., "--hold-expired", ids] => (args, *ids),
        _ => (args, ""),
    };
    if active.try_exists()? || (finishing && p.root().join(DB).try_exists()?) {
        let journal = p.root().join(DB);
        check_journal_owner(&journal, &cfg.node_name)?;
        check_held(&journal, notices)?;
        // A reply can already be mirrored while the local sender is offline.
        // Its outbox row is created only when that sender registers again.
        let ipc = Connection::open_with_flags(journal, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        check_answer_receipts(&db, &ipc, &cfg.node_name)?;
        let unread:bool=ipc.query_row(
            "SELECT EXISTS(SELECT 1 FROM consultations c
             WHERE c.expires>?1 AND c.answer IS NOT NULL
             AND (instr(c.sender, '~'||?2||'/')=1 OR instr(c.sender, ?2||'-')=1)
             AND NOT EXISTS(SELECT 1 FROM outbox o WHERE o.request_id=c.id AND o.kind='reply' AND o.state='fetched'))",
             rusqlite::params![crate::now(),cfg.node_name],|row|row.get(0))?;
        ensure!(
            !unread,
            "retrieve outstanding local replies before rollback"
        );
    } else {
        ensure!(notices.is_empty(), "no IPC journal");
    }
    // Closed requests can retain an ambiguous delivery state after expiry. Require
    // exact per-request reconciliation without rewriting history or resending.
    // Even a healthy, recent database can have been recreated or restored from
    // an older snapshot. Never infer history continuity from elapsed time.
    let ["--history-reviewed", args @ ..] = args else {
        anyhow::bail!(
            "reconcile history including archived and peer records before using --history-reviewed"
        )
    };
    reconcile(&db, args)?;
    if !notices.is_empty() {
        let record = out.join("rollback-held-notices");
        if record.try_exists()? {
            ensure!(
                record.symlink_metadata()?.is_file() && fs::read(&record)? == notices.as_bytes(),
                "different rollback record"
            );
        } else {
            publish_marker(&record, notices.as_bytes())?;
        }
    }
    let ready = client(src, &cfg.node_name).is_ok()
        && read_cluster_meta(src)
            .and_then(|(id, _, _)| RevocationList::load(src, &id))
            .is_ok_and(|r| !r.is_some_and(|l| l.nodes.contains(&cfg.node_name)));
    if !finishing {
        ensure!(!dest.try_exists()?, "already retired");
        fs::rename(p.config_path(), dest)?;
    }
    if active.try_exists()? {
        fs::remove_file(active)?;
    }
    println!(
        "{}",
        json!({"retired":cfg.node_name,"v1_credentials_valid":ready,"next":"Check credentials on every node before v1 restart. Renew expired certificates first. Do not replay messages."})
    );
    Ok(())
}

fn check_journal_owner(journal: &Path, node: &str) -> Result<()> {
    ensure!(
        journal.symlink_metadata()?.is_file(),
        "missing notification journal"
    );
    ensure!(
        un_agent_link::sqlite::schema::check(journal).ok()
            == Some(un_agent_link::sqlite::schema::VERSION),
        "invalid notification journal"
    );
    let existing = Connection::open_with_flags(journal, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    ensure!(
        existing.query_row(
            "SELECT EXISTS(SELECT 1 FROM binding WHERE local=? AND peer='')",
            [node],
            |r| r.get::<_, bool>(0)
        )?,
        "wrong notification journal owner"
    );
    drop(existing);
    Ok(())
}

pub(crate) fn active_profile(src: &Path) -> Result<Option<PathBuf>> {
    let profile = verified_profile(src)?;
    if let Some(root) = &profile {
        import_mutes(src, root, &read_cluster_meta(src)?.1)?;
    }
    Ok(profile)
}

pub(crate) fn verified_profile(src: &Path) -> Result<Option<PathBuf>> {
    let active = src.join(".v2-active");
    let meta = match active.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(meta.is_file() && meta.len() <= 32768, "invalid v2 switch");
    let dir = PathBuf::from(fs::read_to_string(active)?);
    ensure!(dir.is_absolute(), "invalid v2 switch path");
    let p = V2ProfileDir::new(dir.join("profile"));
    let cfg = v2::V2NodeConfig::load(&p.config_path())?;
    let receipt: Value = serde_json::from_slice(&fs::read(dir.join("migration.json"))?)?;
    ensure!(
        receipt["cluster_id_hex"] == cfg.cluster_id_hex
            && receipt["node_name"] == cfg.node_name
            && read_cluster_meta(src)?.1 == cfg.node_name,
        "v2 switch identity mismatch"
    );
    for name in ["ca.pem", "node.pem", "authorized.json"] {
        ensure!(
            fs::read(src.join(name))? == fs::read(dir.join("v1-backup").join(name))?,
            "v1 identity changed"
        );
    }
    check_journal_owner(&p.root().join(DB), &cfg.node_name)?;
    Ok(Some(p.root().to_owned()))
}

// IPC spells fixed mailboxes as node-agent. Reject ambiguous namespaces
// before issuing any credentials, even if an agent is added later.
fn check_namespaces(node: &str, members: &BTreeSet<String>) -> Result<()> {
    for name in members.iter().map(String::as_str).chain([node]) {
        for (i, _) in name.match_indices('-') {
            let prefix = &name[..i];
            ensure!(
                prefix != node && !members.contains(prefix),
                "ambiguous fixed IPC addresses for nodes {prefix} and {name}"
            );
        }
    }
    Ok(())
}

#[test]
fn conflicting_fixed_namespaces_are_rejected() {
    assert!(check_namespaces("a", &BTreeSet::from(["a-b".into()])).is_err());
    assert!(check_namespaces("oak", &BTreeSet::from(["a-b".into(), "a".into()])).is_err());
    assert!(check_namespaces("a-b", &BTreeSet::from(["a-c".into()])).is_ok());
}

pub fn run(args: &[&str]) -> Result<()> {
    if matches!(args, [] | ["--help"]) {
        println!("{USAGE}");
        return Ok(());
    }
    let [op, source, rest @ ..] = args else {
        anyhow::bail!(USAGE)
    };
    let src = fs::canonicalize(source)?;
    ensure!(!src.join("ual.lock").is_symlink(), "linked v1 lock");
    let (id, node, admin) = read_cluster_meta(&src)?;
    let lock = fs::File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .open(src.join("ual.lock"))?;
    lock.try_lock().context("stop the v1 daemon first")?;
    for name in [
        ".restoring",
        ".rotation",
        ".review",
        ".ual-backup",
        ".network-conflict",
    ] {
        ensure!(!src.join(name).try_exists()?, "unfinished v1 operation");
    }
    let (rest, held) = match rest {
        [xs @ .., "--hold-expired", ids] if matches!(*op, "create" | "join" | "plan") => (xs, *ids),
        _ => (rest, ""),
    };
    if matches!(*op, "create" | "join" | "plan") {
        ensure!(
            !src.join(".v2-active").try_exists()?,
            "already switched to v2"
        );
        if src.join(DB).try_exists()? {
            check_held(&src.join(DB), held)?;
        } else {
            ensure!(held.is_empty(), "no database");
        }
    }
    if let ("enable-ipc", [out]) = (*op, rest) {
        return offline(&src, Path::new(out), Offline::Enable);
    }
    if let ("unresolved", [out]) = (*op, rest) {
        return offline(&src, Path::new(out), Offline::List);
    }
    if let ("rollback", [out, args @ ..]) = (*op, rest) {
        return offline(&src, Path::new(out), Offline::Rollback(args));
    }
    if let ("mcp", [out, args @ ..]) = (*op, rest)
        && args.first() == Some(&"restore")
    {
        return offline(
            &std::path::absolute(source)?,
            Path::new(out),
            Offline::Client(args),
        );
    }
    let tls = client(&src, &node)?;
    let revoked = RevocationList::load(&src, &id)?;
    ensure!(
        !revoked.as_ref().is_some_and(|r| r.nodes.contains(&node)),
        "revoked node"
    );
    if let ("mcp", [out, args @ ..]) = (*op, rest) {
        return offline(
            &std::path::absolute(source)?,
            Path::new(out),
            Offline::Client(args),
        );
    }
    let mut opts = options(&src, &node)?;
    if *op == "plan" && rest.is_empty() {
        println!(
            "{}",
            json!({"node":node,"admin":admin,"agents":opts.fixed_mailboxes,"listen":opts.listen,"connect":opts.connect,"multicast":opts.multicast,"manual":["external MCP registration","wake hooks","service startup"],"history":"preserved in v1 only"})
        );
        return Ok(());
    }
    let rest = if let [rest @ .., "--mcp-port", port] = rest {
        opts.mcp_http_port = port.parse()?;
        ensure!(opts.mcp_http_port != 0, "invalid MCP port");
        rest
    } else {
        rest
    };
    let [output, params @ ..] = rest else {
        anyhow::bail!(USAGE)
    };
    let out = Path::new(output);
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    ensure!(!parent.starts_with(&src), "choose a directory outside v1");
    #[cfg(unix)]
    let mut builder = fs::DirBuilder::new();
    #[cfg(windows)]
    let builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    let mut members = BTreeSet::new();
    let mut accept = None;
    let addr = match (*op, params) {
        ("create", args) if admin => {
            accept = Some(server(&src, &id)?);
            if let [addr, peers @ ..] = args {
                ensure!(!peers.is_empty(), USAGE);
                let crl = revoked.context("missing v1 revocation list")?;
                for &peer in peers {
                    NodeName::parse(peer)?;
                    ensure!(
                        valid_node_name(peer)
                            && peer != node
                            && !crl.nodes.contains(peer)
                            && members.insert(peer.to_owned()),
                        "invalid, duplicate or revoked member"
                    );
                }
                Some(addr.parse::<SocketAddr>()?)
            } else {
                None
            }
        }
        ("join", [addr]) => Some(addr.parse::<SocketAddr>()?),
        _ => anyhow::bail!(USAGE),
    };
    check_namespaces(&node, &members)?;
    builder
        .create(out)
        .context("use a new migration directory")?;
    backup(&src, &out.join("v1-backup"), held)?;
    let pending = out.join("pending");
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(300), async {
            if let Some(server) = accept {
                v2::init_v2_cluster(&pending, opts, now())?;
                if let Some(addr) = addr {
                    issue(&pending, server, addr, members).await?;
                }
            } else {
                join(&pending, opts, tls, addr.context("missing address")?).await?;
            }
            Ok::<_, anyhow::Error>(())
        })
        .await
        .context("migration timed out; do not start any partial profiles")?
    })?;
    let (cfg, _, _) = v2::load_v2_identity_and_store(&pending, now())?;
    let receipt = json!({"held_expired":held,"created_at":now(),"node_name":cfg.node_name,"cluster_id_hex":cfg.cluster_id_hex,"agents":cfg.fixed_mailboxes,"next":"Compare cluster IDs on all nodes, then v2 start --dir OUT/profile. Use v2 migrate mcp V1 OUT diff before editing clients. No services, wake hooks or client files changed."});
    write_private(
        &out.join("migration.json"),
        &serde_json::to_vec_pretty(&receipt)?,
        false,
    )?;
    fs::rename(pending, out.join("profile"))?;
    println!("{receipt}");
    Ok(())
}

// Match the existing Zenoh TLS build (ring is the configured provider on both targets).
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(test)]
mod tests {
    use super::*;
    use un_agent_link::sqlite::Store;
    fn make(dir: &Path, name: &str) {
        init_cluster(InitOptions {
            dir: Some(dir.into()),
            node: Some(name.to_owned()),
            tags: vec!["demo".into()],
            description: Some("sample".into()),
            listen: Some("tls/127.0.0.1:0".into()),
            ..Default::default()
        })
        .unwrap();
        Store::open(dir.join(DB), ["first", "second"], crate::now).unwrap();
    }
    fn member(root: &Path, dir: &Path, name: &str) {
        make(dir, name);
        let (id, _, _) = read_cluster_meta(root).unwrap();
        let ca = load_keypair(root, CA_KEY_FILE, "ca", &id).unwrap();
        let key = load_keypair(dir, NODE_KEY_FILE, "node", name).unwrap();
        let leaf = sign_public_key_with_ca(
            &ca,
            &id,
            name,
            &B64.encode(key.public_key_raw()),
            crate::now(),
        )
        .unwrap();
        fs::remove_file(dir.join(CA_KEY_FILE)).unwrap();
        for f in ["ca.pem", "revoked.json"] {
            fs::copy(root.join(f), dir.join(f)).unwrap();
        }
        fs::write(dir.join("node.pem"), leaf).unwrap();
    }
    #[test]
    fn migration_client_restore() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        add_agent(&src, "cursor").unwrap();
        run(&["create", old, out]).unwrap();
        for app in ["codex", "antigravity", "claude-code", "cursor"] {
            let f = tmp
                .path()
                .join(if app == "codex" { "config.toml" } else { app });
            let agent = if app == "claude-code" { "claude" } else { app };
            let original = crate::mcp_register::print_snippet(&src, agent, app == "codex").unwrap();
            fs::write(&f, &original).unwrap();
            let command = |op| run(&["mcp", old, out, op, app, f.to_str().unwrap()]);
            command("diff").unwrap();
            assert_eq!(fs::read_to_string(&f).unwrap(), original);
            command("apply").unwrap();
            let changed = fs::read_to_string(&f).unwrap();
            assert!(changed.contains("/mcp/") && changed.contains("UN_AGENT_LINK_"));
            assert!(run(&["rollback", old, out, "--history-reviewed"]).is_err());
            fs::write(&f, "edited").unwrap();
            assert!(command("restore").is_err());
            fs::write(&f, changed).unwrap();
            if app == "cursor" {
                // Simulate the original v1 certificate expiring while v2 was in service.
                let (id, _, _) = read_cluster_meta(&src).unwrap();
                let ca = load_keypair(&src, CA_KEY_FILE, "ca", &id).unwrap();
                let key = load_keypair(&src, NODE_KEY_FILE, "node", "oak").unwrap();
                let expired = sign_public_key_with_ca(
                    &ca,
                    &id,
                    "oak",
                    &B64.encode(key.public_key_raw()),
                    crate::now() - 180 * DAY,
                )
                .unwrap();
                for d in [src.clone(), dst.join("v1-backup")] {
                    fs::write(d.join("node.pem"), &expired).unwrap();
                }
                assert!(run(&["plan", old]).is_err());
            }
            command("restore").unwrap();
            assert_eq!(fs::read_to_string(f).unwrap(), original);
        }
        run(&["rollback", old, out, "--history-reviewed"]).unwrap();
    }

    #[test]
    fn migration_partial_record_and_size_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        run(&["create", old, out]).unwrap();
        let partial = tempfile::tempdir_in(&dst).unwrap();
        fs::write(partial.path().join("original"), b"interrupted").unwrap();
        let f = tmp.path().join("a.json");
        let mut data: Value = serde_json::from_str(
            &crate::mcp_register::print_snippet(&src, "antigravity", false).unwrap(),
        )
        .unwrap();
        for n in 0..512 {
            data[format!("setting{n}")] = json!(true);
        }
        data["pad"] = json!("");
        let n = 4_194_304 - serde_json::to_vec(&data).unwrap().len();
        data["pad"] = json!("x".repeat(n));
        let original = serde_json::to_vec(&data).unwrap();
        fs::write(&f, &original).unwrap();
        let err = run(&["mcp", old, out, "apply", "antigravity", f.to_str().unwrap()]).unwrap_err();
        assert!(err.to_string().contains("exceed"), "{err:#}");
        assert_eq!(fs::read(f).unwrap(), original);
        assert!(!dst.join("mcp-antigravity").exists());
        let f = tmp.path().join("code.toml");
        let settings = crate::mcp_register::print_snippet(&src, "codex", true).unwrap();
        fs::write(&f, &settings).unwrap();
        run(&["mcp", old, out, "apply", "codex", f.to_str().unwrap()]).unwrap();
        // Crash between record publication and replacement leaves the original intact.
        fs::write(&f, settings).unwrap();
        run(&["mcp", old, out, "restore", "codex", f.to_str().unwrap()]).unwrap();
        run(&["rollback", old, out, "--history-reviewed"]).unwrap();
    }

    #[tokio::test]
    async fn migration_cert_must_match_v2_request() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("oak");
        let src = tmp.path().join("elm");
        make(&root, "oak");
        member(&root, &src, "elm");
        let admin = tmp.path().join("admin");
        let other = tmp.path().join("other");
        v2::init_v2_cluster(&admin, options(&root, "oak").unwrap(), now()).unwrap();
        let tls = server(&root, &read_cluster_meta(&root).unwrap().0).unwrap();
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let issuer = issue(&admin, tls, addr, BTreeSet::from(["elm".into()]));
        let impostor = async {
            for _ in 0..50 {
                match join(
                    &other,
                    options(&src, "fir").unwrap(),
                    client(&src, "elm").unwrap(),
                    addr,
                )
                .await
                {
                    Err(e)
                        if e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused) =>
                    {
                        tokio::time::sleep(Duration::from_millis(10)).await
                    }
                    result => return result,
                }
            }
            panic!("issuer not ready")
        };
        let (a, b) = tokio::time::timeout(Duration::from_secs(15), async {
            tokio::join!(issuer, impostor)
        })
        .await
        .unwrap();
        assert!(a.unwrap_err().to_string().contains("identity mismatch"));
        assert!(b.is_err());
        assert!(!other.exists());
    }

    #[test]
    fn migration_expired_delivery_reconciliation() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        let cfg = src.join("config.toml");
        let raw = fs::read_to_string(&cfg).unwrap();
        fs::write(&cfg, format!("{raw}\nconnect = [\"tls/127.0.0.1:0\"]\n")).unwrap();
        assert!(run(&["plan", old]).is_err());
        fs::write(&cfg, raw).unwrap();
        run(&["create", old, out]).unwrap();
        let p = V2ProfileDir::new(dst.join("profile"));
        let t = now();
        let db = Connection::open(p.db_path()).unwrap();
        for (request, state, attempts) in [("never", "queued", 0), ("lost", "uncertain", 1)] {
            db.execute("INSERT INTO consultations(asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,ask_transfer_id,body_utf8,state,delivery_state,expires_at,created_at)
                VALUES('oak',?1,'elm','codex','claude',randomblob(16),'sample','open',?2,?3,?4)",rusqlite::params![request,state,t-1,t-100]).unwrap();
            db.execute("INSERT INTO outbox(kind,target_node,asker_node,request_id,payload_json,state,attempts,next_attempt_at,created_at,updated_at)
                VALUES('ask','elm','oak',?1,'{}','pending',?2,?3,?3,?3)",rusqlite::params![request,attempts,t-90]).unwrap();
        }
        let confirm = [
            "rollback",
            old,
            out,
            "--history-reviewed",
            "--reconciled",
            "oak/lost",
        ];
        assert!(run(&confirm).is_err());
        let (_, _, mut store) = v2::load_v2_identity_and_store(p.root(), t).unwrap();
        assert_eq!(store.expire_consultations(t).unwrap(), 2);
        store
            .prune_expired_records(&v2::ArtifactJournalConfig::new(p.artifacts_dir()), t, 86400)
            .unwrap();
        drop(store);
        let state = |name: &str| {
            db.query_row(
                "SELECT delivery_state FROM consultations WHERE request_id=?1",
                [name],
                |r| r.get::<_, String>(0),
            )
            .unwrap()
        };
        assert_eq!(state("never"), "failed");
        assert_eq!(state("lost"), "uncertain");
        drop(db);
        let reason = run(&["rollback", old, out, "--history-reviewed"])
            .unwrap_err()
            .to_string();
        assert!(
            reason.contains("oak/lost") && !reason.contains("never"),
            "{reason}"
        );
        assert!(
            run(&[
                "rollback",
                old,
                out,
                "--history-reviewed",
                "--reconciled",
                "oak/never"
            ])
            .is_err()
        );
        let db = Connection::open(p.db_path()).unwrap();
        let mut list = String::new();
        db.execute_batch("BEGIN").unwrap();
        for n in 0..1000 {
            let key = format!("{n:032x}");
            db.execute("INSERT INTO consultations(asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,ask_transfer_id,body_utf8,state,delivery_state,expires_at,created_at)
                VALUES('oak',?1,'elm','codex','claude',randomblob(16),'sample','expired','uncertain',?2,?3)",rusqlite::params![key,t-1,t-100]).unwrap();
            list.push_str(&format!("oak/{key}\n"));
        }
        db.execute_batch("COMMIT").unwrap();
        drop(db);
        list.push_str("oak/lost\n");
        let path = tmp.path().join("reviewed");
        let from_file = [
            "rollback",
            old,
            out,
            "--history-reviewed",
            "--reconciled-file",
            path.to_str().unwrap(),
        ];
        fs::write(&path, format!("{list}oak/lost\n")).unwrap();
        assert!(run(&from_file).is_err());
        fs::write(&path, list).unwrap();
        let db = Connection::open(p.db_path()).unwrap();
        reconcile(&db, &["--reconciled-file", path.to_str().unwrap()]).unwrap();
        drop(db);
        let (_, _, mut store) = v2::load_v2_identity_and_store(p.root(), t).unwrap();
        let report = store
            .prune_expired_records(
                &v2::ArtifactJournalConfig::new(p.artifacts_dir()),
                t + 8 * 86400,
                v2::store::DEFAULT_RECORD_RETENTION_SECS,
            )
            .unwrap();
        assert_eq!(report.pruned_consultations, 1002);
        drop(store);
        let mut meta: Value =
            serde_json::from_slice(&fs::read(dst.join("migration.json")).unwrap()).unwrap();
        meta["created_at"] = json!(t - 8 * 86400);
        fs::write(
            dst.join("migration.json"),
            serde_json::to_vec(&meta).unwrap(),
        )
        .unwrap();
        assert!(
            run(&["rollback", old, out])
                .unwrap_err()
                .to_string()
                .contains("history")
        );
        assert!(
            run(&[
                "rollback",
                old,
                out,
                "--history-reviewed",
                "--reconciled-file",
                path.to_str().unwrap()
            ])
            .is_err()
        );
        run(&["rollback", old, out, "--history-reviewed"]).unwrap();
        assert!(!p.config_path().exists());
    }

    #[test]
    fn migration_reply_ack_loss() {
        use un_agent_link_protocol::identity::RequestId;
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        run(&["create", old, out]).unwrap();
        let p = V2ProfileDir::new(dst.join("profile"));
        let t = now();
        let request = "0123456789abcdef0123456789abcdef";
        let db = Connection::open(p.db_path()).unwrap();
        db.execute("INSERT INTO consultations(asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,ask_transfer_id,body_utf8,state,delivery_state,expires_at,created_at)
                VALUES('elm',?1,'oak','codex','claude',randomblob(16),'sample','open','delivered',?2,?3)",rusqlite::params![request,t+120,t]).unwrap();
        drop(db);
        let (_, _, mut store) = v2::load_v2_identity_and_store(p.root(), t).unwrap();
        store
            .reply_local_consultation(
                &MailboxId::parse("claude").unwrap(),
                &NodeName::parse("elm").unwrap(),
                &RequestId::parse(request).unwrap(),
                "answer",
                [3; 16],
                t,
            )
            .unwrap();
        let first = store.claim_due_outbox(1, t).unwrap().remove(0);
        assert!(
            store
                .mark_outbox_retry(first.id, first.attempts, t + 121, t + 1)
                .unwrap()
        );
        let retry = store.claim_due_outbox(1, t + 121).unwrap().remove(0);
        assert!(
            store
                .mark_outbox_failed(retry.id, retry.attempts, t + 121)
                .unwrap()
        );
        drop(store);
        let key = format!("elm/{request}");
        assert!(
            run(&["rollback", old, out, "--history-reviewed"])
                .unwrap_err()
                .to_string()
                .contains(&key)
        );
        run(&[
            "rollback",
            old,
            out,
            "--history-reviewed",
            "--reconciled",
            &key,
        ])
        .unwrap();
    }

    #[test]
    fn migration_recreated_db_requires_history_review() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        run(&["create", old, out]).unwrap();
        let p = V2ProfileDir::new(dst.join("profile"));
        fs::remove_file(p.db_path()).unwrap();
        v2::run_v2_cli(&["doctor", "--dir", p.root().to_str().unwrap(), "--json"]).unwrap();
        let rejected = || {
            run(&["rollback", old, out])
                .unwrap_err()
                .to_string()
                .contains("history")
        };
        assert!(rejected());
        let trust = || {
            Connection::open(p.db_path())
                .unwrap()
                .query_row("SELECT trust_state FROM daemon_meta", [], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap()
        };
        assert_eq!(trust(), "recovery_sync_only");
        v2::override_v2_recovery_single_peer(p.root(), now()).unwrap();
        assert_eq!(trust(), "healthy");
        assert!(rejected());
        let db = Connection::open(p.db_path()).unwrap();
        db.execute("UPDATE daemon_meta SET local_node='other'", [])
            .unwrap();
        let confirmed = ["rollback", old, out, "--history-reviewed"];
        assert!(
            run(&confirmed)
                .unwrap_err()
                .to_string()
                .contains("identity")
        );
        db.execute("UPDATE daemon_meta SET local_node='oak'", [])
            .unwrap();
        drop(db);
        run(&confirmed).unwrap();
    }

    #[test]
    fn migration_requeued_attachment_expires_before_dispatch() {
        use un_agent_link_protocol::{
            crypto::sha256,
            identity::{RequestId, SafeFilename},
            payloads::ArtifactV2,
        };
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("oak");
        make(&src, "oak");
        let dst = tmp.path().join("new");
        let old = src.to_str().unwrap();
        let out = dst.to_str().unwrap();
        run(&["create", old, out]).unwrap();
        let p = V2ProfileDir::new(dst.join("profile"));
        let t = now();
        let request = "123456789abcdef0123456789abcdef0";
        let db = Connection::open(p.db_path()).unwrap();
        db.execute("INSERT INTO consultations(asker_node,request_id,target_node,from_mailbox_id,to_mailbox_id,ask_transfer_id,body_utf8,state,delivery_state,expires_at,created_at)
                VALUES('oak',?1,'elm','codex','claude',randomblob(16),'sample','open','delivered',?2,?3)",rusqlite::params![request,t+120,t]).unwrap();
        let (_, _, store) = v2::load_v2_identity_and_store(p.root(), t).unwrap();
        let store = StdMutex::new(store);
        let cfg = v2::ArtifactJournalConfig::new(p.artifacts_dir());
        let local = NodeName::parse("oak").unwrap();
        let remote = NodeName::parse("elm").unwrap();
        let content = b"sample".to_vec();
        let artifact = ArtifactV2 {
            request_id: RequestId::parse(request).unwrap(),
            safe_filename: SafeFilename::parse("example.bin").unwrap(),
            sha256: sha256(&content),
            content,
        };
        let send = |when| {
            v2::stage_and_commit_artifact_with_outbox_shared(
                &store,
                &cfg,
                &local,
                &local,
                &artifact,
                Some(&remote),
                when,
            )
            .unwrap()
        };
        assert!(matches!(send(t), v2::ArtifactStoreOutcome::Committed(_)));
        let first = store
            .lock()
            .unwrap()
            .claim_due_outbox(1, t)
            .unwrap()
            .remove(0);
        assert!(
            store
                .lock()
                .unwrap()
                .mark_outbox_failed(first.id, first.attempts, t + 1)
                .unwrap()
        );
        assert!(matches!(
            send(t + 2),
            v2::ArtifactStoreOutcome::Duplicate(_)
        ));
        let mut store = store.into_inner().unwrap();
        store.expire_consultations(t + 121).unwrap();
        store.prune_expired_records(&cfg, t + 121, 86400).unwrap();
        drop(store);
        assert!(
            db.query_row(
                "SELECT state='failed' AND attempts=0 FROM outbox WHERE kind='artifact'",
                [],
                |r| r.get::<_, bool>(0)
            )
            .unwrap()
        );
        drop(db);
        let key = format!("oak/{request}");
        assert!(
            run(&["rollback", old, out, "--history-reviewed"])
                .unwrap_err()
                .to_string()
                .contains(&key)
        );
        run(&[
            "rollback",
            old,
            out,
            "--history-reviewed",
            "--reconciled",
            &key,
        ])
        .unwrap();
    }

    #[test]
    fn migration_expired_notice_hold_is_exact_and_never_replays() {
        let tmp = tempfile::tempdir().unwrap();
        let v1 = tmp.path().join("old");
        let out = tmp.path().join("migration");
        make(&v1, "oak");
        let src = v1.to_str().unwrap();
        let dst = out.to_str().unwrap();
        let mut store = Store::open(v1.join(DB), ["first", "second"], crate::now).unwrap();
        let id = store.ask("first", "second", "synthetic", None).unwrap();
        drop(store);
        let db = Connection::open(v1.join(DB)).unwrap();
        db.execute("UPDATE outbox SET state='uncertain'", [])
            .unwrap();
        db.execute(
            "INSERT INTO muted VALUES('oak-codex'),('~oak/claude/aabbccdd')",
            [],
        )
        .unwrap();
        let key = format!("{id}:ask");
        let create = ["create", src, dst, "--hold-expired", &key];
        assert!(run(&create).is_err());
        db.execute("UPDATE consultations SET expires=1", [])
            .unwrap();
        drop(db);
        assert!(run(&["create", src, dst]).is_err());
        assert!(run(&["create", src, dst, "--hold-expired", &format!("{id}:reply")]).is_err());
        run(&create).unwrap();
        for dir in [&v1, &out.join("profile")] {
            let path = dir.join("saved-sessions.json");
            let original = fs::read(&path).ok();
            fs::write(&path, b"{").unwrap();
            assert!(run(&["enable-ipc", src, dst]).is_err());
            assert!(!v1.join(".v2-active").exists());
            if let Some(bytes) = original {
                fs::write(path, bytes).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }
        let path = v1.join("saved-sessions.json");
        let db = Connection::open(v2::V2ProfileDir::new(out.join("profile")).db_path()).unwrap();
        db.execute(
            "INSERT INTO mailbox_history(mailbox) VALUES('~codex/1234abcd')",
            [],
        )
        .unwrap();
        for base in ["elm-codex", "oak-?", "oak-codex"] {
            fs::write(&path, serde_json::json!({"dynamic":[{"base_actor":base,"banner":"saved","session_id":"1234abcd"}]}).to_string()).unwrap();
            assert!(run(&["enable-ipc", src, dst]).is_err());
            assert!(!v1.join(".v2-active").exists());
        }
        fs::remove_file(path).unwrap();
        drop(db);
        run(&["enable-ipc", src, dst]).unwrap();
        assert!(v1.join(".v2-active").is_file());
        assert!(super::super::require_v1_management(&v1).is_err());
        let profile = active_profile(&v1).unwrap().unwrap();
        let journal = profile.join(DB);
        let saved = profile.join("saved");
        fs::rename(&journal, &saved).unwrap();
        assert!(active_profile(&v1).is_err());
        fs::write(&journal, []).unwrap();
        assert!(active_profile(&v1).is_err());
        assert_eq!(fs::metadata(&journal).unwrap().len(), 0);
        fs::remove_file(&journal).unwrap();
        fs::rename(saved, &journal).unwrap();
        assert!(run(&["plan", src]).is_err());
        for op in [super::super::add_agent, super::super::remove_agent] {
            assert!(
                op(&v1, "codex")
                    .unwrap_err()
                    .to_string()
                    .contains("Protocol v2")
            );
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        assert!(
            rt.block_on(super::super::send_artifact(
                &v1,
                "elm",
                "test",
                &v1.join("node.pem")
            ))
            .unwrap_err()
            .to_string()
            .contains("Protocol v2")
        );
        let mirror = Connection::open(&journal).unwrap();
        mirror.execute("INSERT INTO consultations(id,sender,dest,body,expires,answer) VALUES('offline','~oak/claude/01234567','oak-codex','hello',?,'ok')",[crate::now()+120]).unwrap();
        assert!(
            run(&["rollback", src, dst, "--history-reviewed"])
                .unwrap_err()
                .to_string()
                .contains("outstanding local replies")
        );
        mirror
            .execute("DELETE FROM consultations WHERE id='offline'", [])
            .unwrap();
        drop(mirror);
        let mut notices = Store::open(&journal, ["oak-codex", "oak-claude"], crate::now).unwrap();
        assert!(!notices.notifications("oak-codex", None).unwrap());
        let off = notices
            .ask("oak-claude", "oak-codex", "muted", None)
            .unwrap();
        assert!(notices.claim_for("oak-codex").unwrap().is_none());
        assert!(!off.is_empty());
        let msg = notices
            .ask("oak-codex", "oak-claude", "test", None)
            .unwrap();
        drop(notices);
        let c = Connection::open(&journal).unwrap();
        assert_eq!(
            c.query_row("SELECT count(*) FROM muted", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        c.execute(
            "UPDATE outbox SET state='uncertain' WHERE request_id=?",
            [&msg],
        )
        .unwrap();
        let pending = format!("{msg}:ask");
        let back = [
            "rollback",
            src,
            dst,
            "--history-reviewed",
            "--hold-expired",
            &pending,
        ];
        assert!(run(&back).is_err());
        c.execute("UPDATE consultations SET expires=1", []).unwrap();
        let mut gc = Store::open(&journal, ["oak-codex", "oak-claude"], crate::now).unwrap();
        assert_eq!(gc.purge_older_than(2).unwrap(), 1);
        drop(gc);
        drop(c);
        assert!(run(&["rollback", src, dst, "--history-reviewed"]).is_err());
        fs::rename(
            profile.join("v2-config.json"),
            profile.join("v2-config.retired"),
        )
        .unwrap();
        run(&back).unwrap();
        assert_eq!(
            fs::read_to_string(out.join("rollback-held-notices")).unwrap(),
            pending
        );
        assert!(!v1.join(".v2-active").exists());
        run(&back).unwrap();
        super::super::require_v1_management(&v1).unwrap();
        for path in [v1, out.join("v1-backup")] {
            let db = Connection::open(path.join(DB)).unwrap();
            assert_eq!(
                db.query_row("SELECT state FROM outbox WHERE request_id=?", [&id], |r| {
                    r.get::<_, String>(0)
                })
                .unwrap(),
                "uncertain"
            );
        }
    }

    #[test]
    fn migration_guardrails() {
        let tmp = tempfile::tempdir().unwrap();
        let v1 = tmp.path().join("old");
        make(&v1, "oak");
        let v2 = tmp.path().join("new");
        let src = v1.to_str().unwrap();
        let dst = v2.to_str().unwrap();
        let create = ["create", src, dst];
        let lock = fs::File::create(v1.join("ual.lock")).unwrap();
        lock.lock().unwrap();
        assert!(run(&create).is_err());
        drop(lock);
        assert!(run(&["create", src, v1.join("nested").to_str().unwrap()]).is_err());
        revoke_node(&v1, "elm").unwrap();
        assert!(run(&["create", src, dst, "127.0.0.1:0", "elm"]).is_err());
        let mut db = Store::open(v1.join(DB), ["first", "second"], crate::now).unwrap();
        db.ask("first", "second", "synthetic", None).unwrap();
        drop(db);
        assert!(run(&create).unwrap_err().to_string().contains("resolve v1"));
        assert!(!v2.exists());
    }

    #[test]
    fn migration_cluster_and_rollback() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let root = base.join("oak");
        make(&root, "oak");
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        for n in ["elm", "fir"] {
            member(&root, &base.join(n), n);
        }
        let dst = base.join("new-oak");
        std::thread::scope(|s| {
            let admin = s.spawn(|| {
                run(&[
                    "create",
                    root.to_str().unwrap(),
                    dst.to_str().unwrap(),
                    &addr,
                    "elm",
                    "fir",
                ])
            });
            for i in 0..100 {
                if let Ok(mut probe) = std::net::TcpStream::connect(&addr) {
                    probe.write_all(b"not TLS").unwrap();
                    break;
                }
                assert!(i < 99);
                std::thread::sleep(Duration::from_millis(50));
            }
            let mut workers = vec![];
            for n in ["elm", "fir"] {
                let src = base.join(n);
                let out = base.join(format!("new-{n}"));
                let addr = &addr;
                workers.push(s.spawn(move || {
                    for i in 0..50 {
                        let dest = out.with_extension(i.to_string());
                        match run(&["join", src.to_str().unwrap(), dest.to_str().unwrap(), addr]) {
                            Ok(()) => {
                                fs::rename(dest, out).unwrap();
                                return;
                            }
                            Err(e)
                                if e.downcast_ref::<std::io::Error>().is_some_and(|io| {
                                    io.kind() == std::io::ErrorKind::ConnectionRefused
                                }) =>
                            {
                                std::thread::sleep(Duration::from_millis(50))
                            }
                            Err(e) => panic!("{e:#}"),
                        }
                    }
                    panic!("issuer not ready");
                }));
            }
            for w in workers {
                w.join().unwrap();
            }
            admin.join().unwrap().unwrap();
        });
        let mut ids = BTreeSet::new();
        for name in ["oak", "elm", "fir"] {
            let src = base.join(name);
            let out = base.join(format!("new-{name}"));
            let p = V2ProfileDir::new(out.join("profile"));
            let cfg = v2::V2NodeConfig::load(&p.config_path()).unwrap();
            assert_eq!(cfg.node_name, name);
            assert_eq!(cfg.is_admin, name == "oak");
            assert_eq!(cfg.tags, ["demo"]);
            assert_eq!(cfg.description, "sample");
            assert_eq!(cfg.fixed_mailboxes, list_agents(&src).unwrap());
            assert!(!cfg.multicast);
            ids.insert(cfg.cluster_id_hex);
            assert_ne!(
                fs::read(src.join("ca.pem")).unwrap(),
                fs::read(p.ca_cert_path()).unwrap()
            );
            let backup = out.join("v1-backup");
            check_db(&backup.join(DB)).unwrap();
            client(&backup, name).unwrap();
            let rollback = [
                "rollback",
                src.to_str().unwrap(),
                out.to_str().unwrap(),
                "--history-reviewed",
            ];
            let lock = v2::try_acquire_profile_lock(&p).unwrap();
            assert!(run(&rollback).is_err());
            drop(lock);
            run(&rollback).unwrap();
            assert!(!p.is_v2_dir());
            client(&src, name).unwrap();
            check_db(&src.join(DB)).unwrap();
        }
        assert_eq!(ids.len(), 1);
    }
}
