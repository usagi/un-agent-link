//! Role work is recorded at its home ledger. A transported vote is not a grant.
use super::*;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::time::{SystemTime, UNIX_EPOCH};

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|n| n.as_secs())
        .map_err(|_| "clock unavailable".into())
}
fn bytes<const N: usize>(s: &str) -> Result<[u8; N]> {
    if s.len() != N * 2 || !s.is_ascii() {
        return Err(DENIED.into());
    }
    let mut out = [0; N];
    for (i, v) in out.iter_mut().enumerate() {
        *v = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|_| DENIED)?;
    }
    Ok(out)
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "vote", rename_all = "snake_case", deny_unknown_fields)]
enum Vote {
    Accept,
    Release,
    Start {
        request: String,
    },
    Report {
        request: String,
        progress: String,
        decision: String,
        reference: String,
        finished: bool,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    actor: Binding,
    issued: u64,
    expected: Value,
    command: String,
    vote: Vote,
    signature: String,
}
impl Proof {
    fn message(&self) -> Vec<u8> {
        json!([
            "ual.role.vote.v1",
            self.actor,
            self.issued,
            self.expected,
            self.command,
            self.vote
        ])
        .to_string()
        .into_bytes()
    }
    fn verify(&self, b: &Binding, expected: &Value, command: &str) -> Result<()> {
        if b != &self.actor
            || self.expected != *expected
            || command != self.command
            || now()?.abs_diff(self.issued) > 120
        {
            return Err(STALE.into());
        }
        UnparsedPublicKey::new(&ED25519, bytes::<32>(&b.incarnation)?)
            .verify(&self.message(), &bytes::<64>(&self.signature)?)
            .map_err(|_| DENIED.into())
    }
}
pub(in crate::daemon) fn sign(who: &str, key: &Ed25519KeyPair, input: Value) -> Result<Value> {
    let actor = Binding {
        address: who.into(),
        incarnation: to_lower_hex(key.public_key().as_ref()),
    };
    if input["action"] == "role_identity" {
        return Ok(json!(actor));
    }
    let command = input["command"]
        .as_str()
        .filter(|s| token(s))
        .ok_or(STALE)?;
    let mut p = Proof {
        actor,
        issued: now()?,
        expected: input["expected"].clone(),
        command: command.into(),
        vote: serde_json::from_value(input["vote"].clone()).map_err(|_| "invalid role vote")?,
        signature: String::new(),
    };
    p.signature = to_lower_hex(key.sign(&p.message()).as_ref());
    Ok(json!(p))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    deadline: u64,
    summary: String,
    reference: String,
    progress: String,
    decision: String,
    running: bool,
    finished: bool,
}
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(super) struct Role {
    items: BTreeMap<String, Item>,
    pub(super) at: u64,
    approved_at: Option<u64>,
    pub(super) actor: Option<Binding>,
}
#[derive(Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Change {
    Queue {
        request: String,
        deadline: u64,
        summary: String,
        reference: String,
    },
    Nominate {
        candidate: Binding,
        verified: bool,
    },
    Apply {
        proof: Box<Proof>,
    },
    Approve {
        verified: bool,
    },
    Cancel,
    ProxyHold {
        reconciled: bool,
        #[serde(default)]
        outcomes: BTreeMap<String, Outcome>,
    },
    Conflict {
        other_head: String,
    },
    Resolve {
        other_head: String,
        reconciled: bool,
        #[serde(default)]
        outcomes: BTreeMap<String, Outcome>,
    },
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Outcome {
    Completed,
    NotPerformed,
}
impl Role {
    fn reconcile(&mut self, mut outcomes: BTreeMap<String, Outcome>) -> Result<()> {
        for (id, item) in self.items.iter_mut().filter(|(_, i)| i.running) {
            item.finished = matches!(
                outcomes.remove(id).ok_or("unresolved external operation")?,
                Outcome::Completed
            );
            item.running = false;
        }
        if !outcomes.is_empty() {
            return Err(STALE.into());
        }
        Ok(())
    }

    pub(super) fn new() -> Result<Self> {
        Ok(Self {
            at: now()?,
            ..Default::default()
        })
    }
}
impl Task {
    pub(super) fn role_change(
        &mut self,
        change: Change,
        reason: String,
        next: String,
        expected: &Value,
        command: &str,
    ) -> Result<()> {
        use Change::*;
        use Phase::{Assigned, Hold, Pending, Review};
        let role = self.role.as_mut().ok_or(DENIED)?;
        if !text(&reason) {
            return Err("operator reason required".into());
        }
        let previous = role.at;
        role.at = now()?;
        role.actor = None;
        let idle = role.items.values().all(|i| !i.running);
        match change {
            Queue {
                request,
                deadline,
                summary,
                reference,
            } if matches!(self.phase, Assigned | Hold)
                && token(&request)
                && text(&summary)
                && text(&reference)
                && deadline > role.at
                && !role.items.contains_key(&request)
                && role.items.len() < 64 =>
            {
                role.items.insert(
                    request,
                    Item {
                        deadline,
                        summary,
                        reference,
                        progress: String::new(),
                        decision: String::new(),
                        running: false,
                        finished: false,
                    },
                );
            }
            Nominate {
                candidate,
                verified: true,
            } if self.phase == Hold
                && idle
                && text(&candidate.address)
                && un_agent_link::sqlite::directory::parse_session(&candidate.address)
                    .is_some() =>
            {
                bytes::<32>(&candidate.incarnation)?;
                self.successor = Some(candidate);
                self.phase = Pending;
            }
            Apply { proof } => {
                let actor = match self.phase {
                    Pending => self.successor.as_ref().ok_or(HOLD)?,
                    Assigned => &self.owner,
                    _ => return Err(DENIED.into()),
                };
                proof.verify(actor, expected, command)?;
                role.actor = Some(actor.clone());
                match proof.vote {
                    Vote::Accept if self.phase == Pending => self.phase = Review,
                    Vote::Release if self.phase == Assigned && idle => self.phase = Hold,
                    Vote::Start { request } if self.phase == Assigned => {
                        let item = role.items.get_mut(&request).ok_or(DENIED)?;
                        if item.running || item.finished || item.deadline <= role.at {
                            return Err(STALE.into());
                        }
                        item.running = true;
                    }
                    Vote::Report {
                        request,
                        progress,
                        decision,
                        reference,
                        finished,
                    } if self.phase == Assigned
                        && text(&progress)
                        && text(&decision)
                        && text(&reference) =>
                    {
                        let item = role.items.get_mut(&request).ok_or(DENIED)?;
                        if !item.running {
                            return Err(STALE.into());
                        }
                        item.progress = progress;
                        item.decision = decision;
                        item.reference = reference;
                        item.finished = finished;
                        item.running = false;
                    }
                    _ => return Err(DENIED.into()),
                }
            }
            Approve { verified: true }
                if self.phase == Review && role.at.abs_diff(previous) < 121 =>
            {
                self.owner = self.successor.take().ok_or(HOLD)?;
                self.phase = Assigned;
                role.approved_at = Some(role.at);
            }
            Cancel if matches!(self.phase, Review | Pending) => {
                self.successor = None;
                self.phase = Hold;
            }
            ProxyHold {
                reconciled: true,
                outcomes,
            } if self.phase == Assigned => {
                role.reconcile(outcomes)?;
                self.phase = Hold;
            }
            Conflict { other_head }
                if self.phase != Phase::Conflict
                    && token(&other_head)
                    && other_head != self.head =>
            {
                self.phase = Phase::Conflict;
                self.other_head = Some(other_head);
                self.successor = None;
            }
            Resolve {
                other_head,
                reconciled: true,
                outcomes,
            } if self.phase == Phase::Conflict && self.other_head.as_ref() == Some(&other_head) => {
                self.phase = Hold;
                self.other_head = None;
                role.reconcile(outcomes)?;
            }
            _ => return Err(DENIED.into()),
        }
        self.reason = Some(reason);
        self.parent = Some(std::mem::replace(&mut self.head, next));
        self.generation = self.generation.checked_add(1).ok_or(HOLD)?;
        if serde_json::to_vec(&role.items).map_err(|_| HOLD)?.len() > 48000 {
            return Err("role queue full".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_fences_interrupted_work_replay_and_unapproved_successors() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("ledger");
        let live = Live::new();
        let op = |input| handle(&path, "home", &live, "operator", true, input);
        let init = op(json!({"action":"init"})).unwrap();
        let first=op(json!({"action":"role_create","command":id().unwrap(),"expected":init["expected"],"title":"review"})).unwrap();
        let old = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
        let new = Ed25519KeyPair::from_seed_unchecked(&[2; 32]).unwrap();
        let who = "~oak/codex/abcdef01";
        let peer = "~pine/claude/12345678";
        let update = |state: &Value, u: Value| {
            let cmd = u["proof"]["command"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| id().unwrap());
            op(
                json!({"action":"role_change","update":u,"expected":state["expected"],"reason":"reviewed","command":cmd}),
            )
        };
        let signed = |state: &Value, actor: &str, key: &Ed25519KeyPair, vote: Value| json!({"change":"apply","proof":sign(actor,key,json!({"expected":state["expected"],"command":id().unwrap(),"vote":vote})).unwrap()});
        let nomination = |actor: &str, key: &Ed25519KeyPair| json!({"change":"nominate","verified":true,"candidate":sign(actor,key,json!({"action":"role_identity"})).unwrap()});
        let request = id().unwrap();
        let queued=update(&first,json!({"change":"queue","request":request,"summary":"only summary","reference":"doc@v1","deadline":now().unwrap()+300})).unwrap();
        let pending = update(&queued, nomination(who, &old)).unwrap();
        let approve = json!({"change":"approve","verified":true});
        assert!(update(&pending, approve.clone()).is_err());
        let accept = json!({"vote":"accept"});
        assert!(update(&pending, signed(&pending, who, &new, accept.clone())).is_err());
        let review = update(&pending, signed(&pending, who, &old, accept.clone())).unwrap();
        assert!(review.get("owner").is_none());
        let assigned = update(&review, approve.clone()).unwrap();
        let start = json!({"vote":"start","request":request});
        let proof = signed(&assigned, who, &old, start.clone());
        let mut altered = proof.clone();
        altered["proof"]["vote"]["request"] = json!(id().unwrap());
        assert!(update(&assigned, altered).is_err());
        let active = update(&assigned, proof.clone()).unwrap();
        assert_eq!(update(&assigned, proof).unwrap()["replayed"], true);
        assert!(update(&assigned, signed(&assigned, who, &old, start.clone())).is_err());
        let release = json!({"vote":"release"});
        assert!(update(&active, signed(&active, who, &old, release.clone())).is_err());
        let saved=update(&active,signed(&active,who,&old,json!({"vote":"report","request":request,"progress":"tested","decision":"keep","reference":"doc@v2","finished":false}))).unwrap();
        let hold = update(&saved, signed(&saved, who, &old, release)).unwrap();
        let p = update(&hold, nomination(peer, &new)).unwrap();
        let cancelled = update(&p, json!({"change":"cancel"})).unwrap();
        assert!(update(&p, signed(&p, peer, &new, accept.clone())).is_err());
        let p = update(&cancelled, nomination(peer, &new)).unwrap();
        let review = update(&p, signed(&p, peer, &new, accept)).unwrap();
        let assigned = update(&review, approve).unwrap();
        assert_eq!(assigned["owner"], peer);
        assert!(update(&assigned, signed(&assigned, who, &old, start.clone())).is_err());
        let show = json!({"action":"show","work":first["work"]});
        assert_eq!(
            op(show.clone()).unwrap()["role"]["items"][&request]["progress"],
            "tested"
        );
        assert!(
            handle(
                &path,
                "home",
                &Live::from([(peer.into(), "unrelated".into())]),
                peer,
                false,
                show
            )
            .is_err()
        );
        let active = update(&assigned, signed(&assigned, peer, &new, start)).unwrap();
        let other = id().unwrap();
        let disputed = update(&active, json!({"change":"conflict","other_head":other})).unwrap();
        assert!(update(&disputed, json!({"change":"proxy_hold","reconciled":true})).is_err());
        assert!(
            update(
                &disputed,
                json!({"change":"resolve","other_head":other,"reconciled":true})
            )
            .is_err()
        );
        let held = update(
            &disputed,
            json!({"change":"resolve","other_head":other,"reconciled":true,"outcomes":{(request.clone()):"completed"}}),
        )
        .unwrap();
        assert_eq!(held["phase"], "hold");
        assert_eq!(
            op(json!({"action":"show","work":first["work"]})).unwrap()["role"]["items"][&request]["finished"],
            true
        );
        assert!(
            op(json!({"action":"role_history","work":first["work"],"after":0}))
                .unwrap()
                .as_array()
                .unwrap()
                .len()
                >= 15
        );
        assert!(handle(&path,"restarted",&live,"operator",true,json!({"action":"role_change","command":id().unwrap(),"expected":held["expected"],"update":nomination(peer,&new),"reason":"old revision"})).is_err());
    }
}
