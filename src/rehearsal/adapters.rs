//! In-memory equivalents of native queue acknowledgements, stream writes
//! and prompt pulls. No executable, socket, hook or desktop access.
use super::*;
use un_agent_link::sqlite::Notice;

#[derive(Clone, Copy)]
enum Adapter {
    Codex,
    AgentApi,
    Mcp,
    Channel,
    Prompt,
    Inbox,
    Muted,
}
use Adapter::*;

impl Adapter {
    fn frame(self, n: &Notice) -> Option<Value> {
        let id = &n.request_id;
        let to = &n.recipient;
        let kind = &n.kind;
        let content = format!("{kind} {id}");
        Some(match self {
            Codex => json!(["queue", "--resume", "--thread", to, "--message", content]),
            AgentApi => json!(["send-message", to, content]),
            Mcp => {
                json!({"method":"notifications/message","params":{"level":"notice","logger":"un-agent-link","data":content}})
            }
            Channel => {
                json!({"method":"notifications/claude/channel","params":{"content":content}})
            }
            Prompt => json!([[id, kind]]),
            Inbox | Muted => return None,
        })
    }

    fn confirm(self, n: &Notice, response: Value) -> Submission {
        let ok = match self {
            Codex => response == n.recipient,
            AgentApi => response["response"]["sendMessage"]["recipientId"] == n.recipient,
            Mcp | Channel => response["written"] == true,
            Prompt => response["reminded"] == n.request_id,
            Inbox | Muted => false,
        };
        if ok {
            Submission::Accepted
        } else {
            Submission::Unknown
        }
    }
}

#[derive(Default)]
struct Sink(Vec<(String, Value)>);
impl Sink {
    fn submit(&mut self, adapter: Adapter, n: &Notice, fault: Fault) -> Submission {
        let Some(frame) = adapter.frame(n) else {
            return Submission::NotSubmitted;
        };
        if matches!(fault, Fault::BeforeSubmit) {
            return Submission::NotSubmitted;
        }
        self.0.push((n.recipient.clone(), frame));
        let response = match adapter {
            Codex => json!(n.recipient),
            AgentApi => json!({"response":{"sendMessage":{"recipientId":n.recipient}}}),
            Mcp | Channel => json!({"written":true}),
            Prompt => json!({"reminded":n.request_id}),
            Inbox | Muted => unreachable!(),
        };
        adapter.confirm(
            n,
            if matches!(fault, Fault::LostResponse) {
                Value::Null
            } else {
                response
            },
        )
    }
}

pub(super) fn exercise(root: &Path) -> Result<Value> {
    let mut report = json!({});
    for (name, adapter) in [
        ("codex", Codex),
        ("agentapi", AgentApi),
        ("mcp", Mcp),
        ("claude_channel", Channel),
        ("claude_prompt", Prompt),
        ("inbox", Inbox),
        ("muted", Muted),
    ] {
        let open = || {
            Store::open(root.join(name), ["sender", "recipient"], || 100).map_err(crate::message)
        };
        let mut db = open()?;
        let id = db
            .ask("sender", "recipient", "private-question", None)
            .map_err(crate::message)?;
        let passive = matches!(adapter, Inbox | Muted);
        let mut sink = Sink::default();
        for (kind, to) in [("ask", "recipient"), ("reply", "sender")] {
            let before = sink.0.len();
            let deferred = db
                .dispatch_one(|n| sink.submit(adapter, n, Fault::BeforeSubmit))
                .map_err(crate::message)?;
            check(
                deferred == Dispatch::Deferred && sink.0.len() == before,
                "offline adapter",
            )?;
            let fault = if kind == "ask" {
                Fault::None
            } else {
                Fault::LostResponse
            };
            let outcome = db
                .dispatch_one(|n| sink.submit(adapter, n, fault))
                .map_err(crate::message)?;
            let expected = if passive {
                Dispatch::Deferred
            } else if kind == "ask" {
                Dispatch::Queued
            } else {
                Dispatch::Uncertain
            };
            check(outcome == expected, "adapter outcome")?;
            drop(db);
            db = open()?;
            if !passive {
                let again = db
                    .dispatch_one(|n| sink.submit(adapter, n, Fault::None))
                    .map_err(crate::message)?;
                check(
                    again == Dispatch::Idle && sink.0.len() == before + 1,
                    "duplicate after reopen",
                )?;
                let (recipient, frame) = &sink.0[before];
                let wire = frame.to_string();
                check(
                    recipient == to
                        && wire.contains(&id)
                        && wire.contains(kind)
                        && !wire.contains("private-"),
                    "adapter payload",
                )?;
            } else {
                check(sink.0.is_empty(), "unexpected external submission")?;
            }
            if kind == "ask" {
                let inbox = db.inbox("recipient").map_err(crate::message)?;
                check(
                    inbox.len() == 1 && inbox[0].id == id && inbox[0].acknowledged != Some(true),
                    "false read receipt",
                )?;
                db.ack("recipient", &id).map_err(crate::message)?;
                db.reply("recipient", &id, "private-answer")
                    .map_err(crate::message)?;
            } else {
                check(
                    db.drain_status().map_err(crate::message)?.uncertain == u64::from(!passive),
                    "lost uncertainty",
                )?;
                let record = db.result("sender", &id).map_err(crate::message)?;
                check(
                    record.answer.as_deref() == Some("private-answer")
                        && db.drain_status().map_err(crate::message)? == Drain::default(),
                    "manual fetch",
                )?;
            }
        }
        report[name] = json!(sink.0.len());
    }
    Ok(report)
}

#[test]
fn wrong_destination_or_missing_confirmation_is_uncertain() {
    let n = Notice {
        recipient: "recipient".into(),
        request_id: "request".into(),
        kind: "ask".into(),
    };
    for (adapter, reply) in [
        (Codex, json!("recipient-other")),
        (
            AgentApi,
            json!({"response":{"sendMessage":{"recipientId":"other"}}}),
        ),
        (Mcp, json!({"written":false})),
        (Channel, json!({})),
        (Prompt, json!({"reminded":"other"})),
    ] {
        assert_eq!(adapter.confirm(&n, reply), Submission::Unknown);
    }
    assert_eq!(Mcp.frame(&n).unwrap()["method"], "notifications/message");
    assert_eq!(
        Channel.frame(&n).unwrap()["method"],
        "notifications/claude/channel"
    );
    assert_eq!(Prompt.frame(&n).unwrap(), json!([["request", "ask"]]));
}
