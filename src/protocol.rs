//! Payloads for fixed and leased mailboxes. Transport and identity resolution are external.
use crate::sqlite::{Store, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum Call {
    #[serde(rename = "artifact_list")]
    ArtifactList(Value),
    #[serde(rename = "artifact_send")]
    ArtifactSend(Value),
    #[serde(rename = "artifact_get")]
    ArtifactGet(Value),
    #[serde(rename = "progress_get")]
    ProgressGet(Value),
    Standby {
        enabled: bool,
    },
    Cancel {
        request_id: String,
    },
    Extend {
        request_id: String,
        until: u64,
    },
    Attention {
        request: Value,
    },
    Handoff {
        request: Value,
    },
    Participants {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_tags: Option<crate::session_tags::SessionTags>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compact: Option<bool>,
        #[serde(default, alias = "banner", skip_serializing_if = "Option::is_none")]
        role: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        notifications: Option<bool>,
    },
    Announce {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_tags: Option<crate::session_tags::SessionTags>,
        #[serde(alias = "role")]
        banner: String,
        #[serde(
            default,
            alias = "conversation_id",
            alias = "target_id",
            skip_serializing_if = "Option::is_none"
        )]
        thread_id: Option<String>,
    },
    Notifications {
        enabled: Option<bool>,
    },
    Ask {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ttl_secs: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        selection: Option<String>,
        to: String,
        question: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_key: Option<String>,
    },
    Ack {
        request_id: String,
    },
    Recover {
        request_id: String,
    },
    Diagnose {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<String>,
        request_id: Option<String>,
    },
    Inbox {
        #[serde(default)]
        wait_seconds: i64,
    },
    Reply {
        request_id: String,
        answer: String,
    },
    Progress {
        request_id: String,
        message: String,
        #[serde(default)]
        percent: Option<u8>,
    },
    Result {
        request_id: String,
        #[serde(default)]
        wait_seconds: i64,
        #[serde(default)]
        compact: bool,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidArguments;

impl Call {
    pub fn mcp(tool: &str, args: Value) -> Result<Self, InvalidArguments> {
        if !args.is_object() {
            return Err(InvalidArguments);
        }
        if args.get("selection").is_some_and(Value::is_null)
            || args.get("session_tags").is_some_and(Value::is_null)
            || args.get("compact").is_some_and(Value::is_null)
        {
            return Err(InvalidArguments);
        }
        let mut args = args;
        if tool == "ask" {
            if let Some(ttl) = args.get("ttl_secs")
                && !ttl.as_u64().is_some_and(|v| {
                    (1..=un_agent_link_protocol::MAX_CONSULTATION_TTL_SECS).contains(&v)
                })
            {
                return Err(InvalidArguments);
            }
            if let Some(by) = args.as_object_mut().and_then(|m| m.remove("reply_by")) {
                let by = by.as_i64().filter(|t| *t > 0).ok_or(InvalidArguments)?;
                let q = args["question"]
                    .as_str()
                    .filter(|q| !q.trim().is_empty())
                    .ok_or(InvalidArguments)?;
                args["question"] = json!(format!("[UAL:reply_by={by}]\n{q}"));
            }
        }
        if tool == "ask"
            && let Some(intent) = args.as_object_mut().and_then(|m| m.remove("intent"))
        {
            let intent: crate::sqlite::attention::Intent =
                serde_json::from_value(intent).map_err(|_| InvalidArguments)?;
            let q = args["question"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or(InvalidArguments)?;
            args["question"] = json!(format!("[UAL:{}]\n{}", intent.label(), q));
        }
        let mut call: Self =
            serde_json::from_value(json!({(tool):args})).map_err(|_| InvalidArguments)?;
        if let Self::Inbox { wait_seconds } | Self::Result { wait_seconds, .. } = &mut call {
            *wait_seconds = (*wait_seconds).clamp(0, 30);
        }
        Ok(call)
    }

    pub fn cli(args: &[&str], stdin: &str) -> Result<Self, InvalidArguments> {
        Self::cli_detailed(args, stdin).map_err(|_| InvalidArguments)
    }

    pub fn cli_detailed(args: &[&str], stdin: &str) -> Result<Self, String> {
        if let ["ask", "--ttl", seconds, rest @ ..] = args {
            let ttl = seconds
                .parse::<u64>()
                .ok()
                .filter(|v| (1..=un_agent_link_protocol::MAX_CONSULTATION_TTL_SECS).contains(v))
                .ok_or("expected TTL in seconds (1..14400)")?;
            if rest.is_empty() || rest.contains(&"--ttl") {
                return Err(
                    "expected: ask --ttl SECONDS [--selection TOKEN] [--retry-key KEY] TO [TEXT]"
                        .into(),
                );
            }
            let mut tail = vec!["ask"];
            tail.extend_from_slice(rest);
            let mut call = Self::cli_detailed(&tail, stdin)?;
            if let Self::Ask { ttl_secs, .. } = &mut call {
                *ttl_secs = Some(ttl);
            }
            return Ok(call);
        }
        if let ["ask", "--selection", token, rest @ ..] = args {
            if rest.is_empty() || rest[0] == "--selection" {
                return Err("expected: ask --selection TOKEN [--retry-key KEY] TO [TEXT]".into());
            }
            let mut tail = vec!["ask"];
            tail.extend_from_slice(rest);
            let mut call = Self::cli_detailed(&tail, stdin)?;
            if let Self::Ask { selection, .. } = &mut call {
                *selection = Some((*token).into());
            }
            return Ok(call);
        }
        match args {
            ["attention"] => Ok(Self::Attention {
                request: json!({"action":"summary"}),
            }),
            ["cancel", id] => Ok(Self::Cancel {
                request_id: id.to_string(),
            }),
            ["extend", id, until] => Ok(Self::Extend {
                request_id: id.to_string(),
                until: until.parse().map_err(|_| "expected Unix seconds")?,
            }),
            ["progress-get", id] => Ok(Self::ProgressGet(json!({"request_id":id}))),
            ["artifact-list", id] => Ok(Self::ArtifactList(json!({"request_id":id}))),
            ["artifact-get", id, name, offset, length] => {
                let start: u64 = offset.parse().map_err(|_| "invalid offset")?;
                let size: u64 = length.parse().map_err(|_| "invalid length")?;
                if !(1..=65536).contains(&size) {
                    return Err("length must be 1..65536".into());
                }
                Ok(Self::ArtifactGet(
                    json!({"request_id":id,"safe_filename":name,"offset":start,"max_bytes":size}),
                ))
            }
            ["artifact-get", id, name] => Ok(Self::ArtifactGet(
                json!({"request_id":id,"safe_filename":name}),
            )),
            ["artifact-send", id, name] => Ok(Self::ArtifactSend(
                json!({"request_id":id,"safe_filename":name,"content_base64":stdin.trim()}),
            )),
            ["ack", id] => Ok(Self::Ack {
                request_id: id.to_string(),
            }),
            ["ack", ..] => Err("expected: ack REQUEST_ID".into()),
            ["progress", id, "--percent", pct, text] => Ok(Self::Progress {
                request_id: id.to_string(),
                message: (*text).to_string(),
                percent: Some(
                    pct.parse()
                        .map_err(|_| "invalid --percent (expected 0..=100)")?,
                ),
            }),
            ["progress", id, text] => Ok(Self::Progress {
                request_id: id.to_string(),
                message: (*text).to_string(),
                percent: None,
            }),
            ["progress", ..] => Err("expected: progress REQUEST_ID [--percent N] MESSAGE".into()),
            ["recover", id] => Ok(Self::Recover {
                request_id: id.to_string(),
            }),
            ["recover", ..] => Err("expected: recover REQUEST_ID".into()),
            ["diagnose", "--to", dest] => Ok(Self::Diagnose {
                to: Some((*dest).into()),
                request_id: None,
            }),
            ["diagnose"] => Ok(Self::Diagnose {
                to: None,
                request_id: None,
            }),
            ["diagnose", id] => Ok(Self::Diagnose {
                to: None,
                request_id: Some(id.to_string()),
            }),
            ["diagnose", ..] => Err("expected: diagnose [REQUEST_ID]".into()),
            ["ask", "--retry-key", key, to, rest @ ..] => {
                let text = match rest {
                    [] if stdin.len() <= 16384 => stdin,
                    [] => return Err("stdin message exceeds 16384 bytes".into()),
                    [s] => s,
                    _ => return Err("expected: ask [--retry-key KEY] TO [TEXT]".into()),
                };
                Ok(Self::Ask {
                    ttl_secs: None,
                    selection: None,
                    to: to.to_string(),
                    question: text.into(),
                    retry_key: Some(key.to_string()),
                })
            }
            ["ask", "--retry-key", ..] => Err("expected: ask --retry-key KEY TO [TEXT]".into()),
            ["notifications"] => Ok(Self::Notifications { enabled: None }),
            ["notifications", mode @ ("on" | "off")] => Ok(Self::Notifications {
                enabled: Some(*mode == "on"),
            }),
            ["notifications", ..] => Err("expected: notifications [on|off]".into()),
            ["list", _, ..] | ["announce", _, "--tag" | "--clear-tags", ..] => {
                let (banner, mut rest) = if args[0] == "list" {
                    (None, &args[1..])
                } else {
                    (Some(args[1]), &args[2..])
                };
                let mut labels = Vec::new();
                let mut compact = None;
                while !rest.is_empty() {
                    rest=match rest {
                        ["--tag",v,r @ ..]=>{labels.push((*v).to_owned());r}
                        ["--compact",r @ ..] if banner.is_none()=>{compact=Some(true);r}
                        ["--clear-tags"] if banner.is_some() && labels.is_empty()=>break,
                        _=>return Err("expected: list [--compact] [--tag LABEL]... | announce TEXT (--clear-tags | --tag LABEL ...)".into())
                    };
                }
                let session_tags = Some(labels.try_into()?);
                match banner {
                    Some(text) if !text.starts_with('-') => Ok(Self::Announce {
                        banner: text.into(),
                        thread_id: None,
                        session_tags,
                    }),
                    Some(_) => Err("expected banner text".into()),
                    None => Ok(Self::Participants {
                        role: None,
                        notifications: None,
                        session_tags,
                        compact,
                    }),
                }
            }
            ["list"] => Ok(Self::Participants {
                session_tags: None,
                compact: None,
                role: None,
                notifications: None,
            }),
            ["announce", "--clear"] => Ok(Self::Announce {
                session_tags: None,
                banner: String::new(),
                thread_id: None,
            }),
            ["announce", "--thread" | "--conversation-id", tid, text]
            | ["announce", text, "--thread" | "--conversation-id", tid] => Ok(Self::Announce {
                session_tags: None,
                banner: (*text).to_string(),
                thread_id: Some((*tid).to_string()),
            }),
            ["announce", text] if !text.starts_with('-') => Ok(Self::Announce {
                session_tags: None,
                banner: (*text).to_string(),
                thread_id: None,
            }),
            ["announce", ..] => {
                Err("expected: announce TEXT [--thread UUID] | announce --clear".into())
            }
            ["--role", label, "list"] => Ok(Self::Participants {
                session_tags: None,
                compact: None,
                role: Some(label.to_string()),
                notifications: None,
            }),
            [flag @ ("--notifications" | "--no-notifications"), "list"] => Ok(Self::Participants {
                session_tags: None,
                compact: None,
                role: None,
                notifications: Some(*flag == "--notifications"),
            }),
            ["inbox"] => Ok(Self::Inbox { wait_seconds: 0 }),
            ["inbox", ..] => Err("expected: inbox".into()),
            [op @ ("ask" | "reply"), target, rest @ ..] => {
                let text = match rest {
                    [] if stdin.len() <= 16384 => stdin,
                    [] => return Err("stdin message exceeds 16384 bytes".into()),
                    [s] => s,
                    _ => return Err(format!("expected: {op} TARGET [TEXT]")),
                };
                if *op == "ask" {
                    Ok(Self::Ask {
                        ttl_secs: None,
                        selection: None,
                        to: target.to_string(),
                        question: text.into(),
                        retry_key: None,
                    })
                } else {
                    Ok(Self::Reply {
                        request_id: target.to_string(),
                        answer: text.into(),
                    })
                }
            }
            ["ask", ..] => Err("expected: ask [--retry-key KEY] TO [TEXT]".into()),
            ["reply", ..] => Err("expected: reply REQUEST_ID [TEXT]".into()),
            ["get", id, rest @ ..] => {
                let mut wait_seconds = 0i64;
                let mut compact = false;
                let mut i = 0;
                while i < rest.len() {
                    match rest[i] {
                        "--wait" => {
                            let val = rest.get(i + 1).ok_or("missing value for --wait")?;
                            wait_seconds = val
                                .parse::<i64>()
                                .map_err(|_| "invalid --wait value (expected integer seconds)")?
                                .clamp(0, 300);
                            i += 2;
                        }
                        "--compact" => {
                            compact = true;
                            i += 1;
                        }
                        other => {
                            return Err(format!(
                                "unknown option '{other}' for get (expected: --wait SECS, --compact)"
                            ));
                        }
                    }
                }
                Ok(Self::Result {
                    request_id: id.to_string(),
                    wait_seconds,
                    compact,
                })
            }
            ["get"] => Err("expected: get REQUEST_ID [--wait SECS] [--compact]".into()),
            [flag @ ("--machine" | "--app" | "--session"), ..] => Err(format!(
                "{flag} requires a dedicated client config (cannot be combined with a fixed-actor config); omit it for standard cluster profiles"
            )),
            [first, ..] if first.starts_with('-') => Err(format!("unknown option '{first}'")),
            [first, ..] => Err(format!("unknown command '{first}'")),
            [] => Err("missing command".into()),
        }
    }

    /// Synchronous polling. Sleep only between committed transactions.
    pub fn run(
        &self,
        store: &mut Store<impl Fn() -> i64>,
        actor: &str,
    ) -> Result<Value, StoreError> {
        let start = Instant::now();
        loop {
            let (data, delay) = self.poll(store, actor, start)?;
            if delay.is_zero() {
                return Ok(data);
            }
            std::thread::sleep(delay);
        }
    }

    /// Perform one transaction. A nonzero delay requests another poll.
    pub fn poll(
        &self,
        store: &mut Store<impl Fn() -> i64>,
        actor: &str,
        start: Instant,
    ) -> Result<(Value, Duration), StoreError> {
        let (data, ready, wait) = match self {
            Self::ArtifactList(args) => (store.exchange_v2(actor, "artifact_list", args)?, true, 0),
            Self::ArtifactSend(args) => (store.exchange_v2(actor, "artifact_send", args)?, true, 0),
            Self::ArtifactGet(args) => (store.exchange_v2(actor, "artifact_get", args)?, true, 0),
            Self::Cancel { request_id } => {
                (store.change_deadline(actor, request_id, None)?, true, 0)
            }
            Self::Extend { request_id, until } => (
                store.change_deadline(actor, request_id, Some(*until))?,
                true,
                0,
            ),
            Self::ProgressGet(args) => (store.exchange_v2(actor, "progress_get", args)?, true, 0),
            Self::Attention { request } => (store.attention(actor, request.clone())?, true, 0),
            Self::Standby { .. } | Self::Handoff { .. } => return Err(StoreError::Conflict),
            Self::Notifications { enabled } => (
                json!({"enabled":store.notifications(actor,*enabled)?}),
                true,
                0,
            ),
            Self::Announce {
                banner,
                thread_id,
                session_tags,
            } => {
                if let Some(labels) = session_tags {
                    store.set_session_tags(actor, labels)?;
                }
                let current = store.announce(actor, banner)?;
                if let Some(tid) = thread_id {
                    store.set_local_target(actor, Some(tid))?;
                }
                let delivery = store.delivery_label(actor);
                (
                    json!({"self": actor, "banner": current, "delivery": delivery}),
                    true,
                    0,
                )
            }
            Self::Participants {
                role,
                session_tags,
                compact,
                notifications,
            } => {
                let recent = store.presence(actor, role.as_deref())?;
                let modes = if store.notifications(actor, *notifications)? {
                    json!({})
                } else {
                    json!({(actor):"muted"})
                };
                let registered = json!(store.participants(actor)?);
                let mut out = json!({"self":actor,"registered":registered,"recent":recent,"notifications":modes});
                let standby = store.standby_rows();
                if !standby.is_empty() {
                    out["standby"] = json!(standby);
                }
                let nodes = store.cluster_nodes();
                if !nodes.is_empty() {
                    out["nodes"] = json!(nodes);
                }
                let sessions = store.active_sessions();
                if !sessions.is_empty() || !nodes.is_empty() {
                    let list: Vec<Value> = sessions
                        .into_iter()
                        .map(|s| {
                            let is_self = s.address == actor;
                            let mut item = json!(s);
                            item["self"] = json!(is_self);
                            item
                        })
                        .collect();
                    out["sessions"] = json!(list);
                }
                if session_tags.is_some() || *compact == Some(true) {
                    let mut rows = out["sessions"]
                        .take()
                        .as_array()
                        .cloned()
                        .unwrap_or_default();
                    let mut summary = crate::session_tags::search(
                        &mut rows,
                        &session_tags.clone().unwrap_or_default(),
                        compact.unwrap_or_default(),
                    );
                    crate::session_tags::add_gaps(&mut summary, store.directory_gaps(None));
                    out = json!({"self":actor,"delivery":store.delivery_label(actor),"sessions":rows,"search":summary});
                }
                (out, true, 0)
            }
            Self::Ack { request_id } => {
                store.ack(actor, request_id)?;
                (json!({"acknowledged":request_id}), true, 0)
            }
            Self::Recover { request_id } => (
                json!({"rescheduled":store.recover(actor,request_id)?}),
                true,
                0,
            ),
            Self::Diagnose {
                to: Some(dest),
                request_id: None,
            } => (store.diagnose_target(actor, dest)?, true, 0),
            Self::Diagnose {
                to: Some(_),
                request_id: Some(_),
            } => return Err(StoreError::Conflict),
            Self::Diagnose {
                request_id,
                to: None,
            } => (store.diagnose(actor, request_id.as_deref())?, true, 0),
            Self::Ask {
                ttl_secs,
                selection,
                to,
                question,
                retry_key,
            } => {
                if retry_key
                    .as_ref()
                    .is_some_and(|s| s.trim().is_empty() || s.len() > 128)
                {
                    return Err(StoreError::Conflict);
                }
                let id = store.ask_selected(
                    actor,
                    to,
                    question,
                    retry_key.as_deref(),
                    selection.as_deref(),
                    *ttl_secs,
                )?;
                let transport = if !store.local_sessions().contains(to)
                    && crate::sqlite::directory::owner(to) != Some(store.node_name())
                {
                    "zenoh"
                } else {
                    "inbox"
                };
                (
                    json!({"id":id,"status":"queued","recipient":to,"notification":"inbox","transport":transport}),
                    true,
                    0,
                )
            }
            Self::Reply { request_id, answer } => {
                store.reply(actor, request_id, answer)?;
                (json!({"answered":request_id}), true, 0)
            }
            Self::Progress {
                request_id,
                message,
                percent,
            } => {
                let note = store.report_progress(actor, request_id, message, *percent)?;
                (json!({"request_id":request_id,"progress":note}), true, 0)
            }
            Self::Inbox { wait_seconds } => {
                let entries = store.inbox(actor)?;
                (json!(entries), !entries.is_empty(), *wait_seconds)
            }
            Self::Result {
                request_id,
                wait_seconds,
                compact,
            } => {
                let record = store.result(actor, request_id)?;
                let ready = record.answer.is_some();
                let mut payload = if *compact {
                    let recipient_delivery = store.recipient_delivery_status(&record.dest);
                    let mut out = json!({
                        "id": record.question.id,
                        "sender": record.question.sender,
                        "dest": record.dest,
                        "body_bytes": record.question.body.len(),
                        "expires": (record.question.expires!=un_agent_link_protocol::UNTIL_CLOSED as i64).then_some(record.question.expires),
                        "answer": record.answer,
                        "notifications": record.notifications,
                        "recipient_delivery": recipient_delivery,
                    });
                    if let Some(by) = record.question.reply_by {
                        out["reply_by"] = json!(by);
                    }
                    if let Some(overdue) = record.question.overdue {
                        out["overdue"] = json!(overdue);
                    }
                    if let Some(progress) = record.progress {
                        out["progress"] = json!(progress);
                    }
                    out
                } else {
                    json!(record)
                };
                if let Some(state) = store.request_state(actor, request_id)? {
                    payload["request_state"] = json!(state);
                }
                (payload, ready, *wait_seconds)
            }
        };
        let remaining = Duration::from_secs(wait.max(0) as u64).saturating_sub(start.elapsed());
        Ok((
            data,
            if ready {
                Duration::ZERO
            } else {
                remaining.min(Duration::from_secs(1))
            },
        ))
    }
}
