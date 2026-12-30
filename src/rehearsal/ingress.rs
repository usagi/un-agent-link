//! All ingress paths share the same write fence after identity resolution.
use super::*;
use un_agent_link::protocol::Call;

fn route(
    lab: &Lab<'_>,
    db: &mut Store<impl Fn() -> i64>,
    actor: &str,
    call: &Call,
) -> Result<Option<Value>> {
    if matches!(call, Call::Ask { .. }) && !matches!(lab.phase()?.as_str(), "old" | "restored") {
        return Ok(None);
    }
    call.run(db, actor)
        .map(Some)
        .map_err(|_| "relay operation".into())
}

pub(super) fn exercise(root: &Path) -> Result<Value> {
    let dir = root.join("relay");
    std::fs::create_dir(&dir).map_err(|_| "create relay trial")?;
    let clock = Cell::new(100);
    let lab = Lab::open(&dir, &clock)?;
    let open = || {
        Store::open(
            dir.join("old"),
            ["fixed", "session", "connection", "recipient"],
            || clock.get(),
        )
        .map_err(crate::message)
    };
    let mut db = open()?;
    let mut paths = Vec::new();
    for actor in ["fixed", "session"] {
        paths.push((actor, Call::cli(&["ask", "recipient", "synthetic"], "")));
        paths.push((actor, Call::cli(&["ask", "recipient"], "synthetic")));
    }
    for actor in ["fixed", "session", "connection"] {
        paths.push((
            actor,
            Call::mcp("ask", json!({"to":"recipient","question":"synthetic"})),
        ));
    }
    paths.push((
        "fixed",
        Ok(Call::Ask {
            ttl_secs: None,
            selection: None,
            to: "recipient".into(),
            question: "synthetic".into(),
            retry_key: None,
        }),
    ));
    let paths = paths
        .into_iter()
        .map(|(actor, call)| Ok((actor, call.map_err(|_| "parse ask")?)))
        .collect::<Result<Vec<_>>>()?;
    let mut pending = vec![];
    for (actor, ask) in &paths {
        let value = route(&lab, &mut db, actor, ask)?.ok_or("initial intake")?;
        pending.push((*actor, value["id"].as_str().ok_or("missing id")?.to_owned()));
    }
    check(lab.transition("draining")?, "relay stop")?;
    drop(db);
    drop(lab);
    let lab = Lab::open(&dir, &clock)?;
    let mut db = open()?;
    let mut blocked = 0;
    for (actor, ask) in &paths {
        check(route(&lab, &mut db, actor, ask)?.is_none(), "late ask")?;
        blocked += 1;
    }
    let mut serve = |actor: &str, call: Call| {
        route(&lab, &mut db, actor, &call)?.ok_or_else(|| String::from("existing operation fenced"))
    };
    serve(
        "recipient",
        Call::Participants {
            session_tags: None,
            compact: None,
            role: None,
            notifications: None,
        },
    )?;
    let inbox = serve("recipient", Call::Inbox { wait_seconds: 0 })?;
    let inbox = inbox.as_array().ok_or("invalid inbox")?;
    check(inbox.len() == pending.len(), "unexpected intake")?;
    for (actor, id) in &pending {
        check(
            inbox
                .iter()
                .any(|v| v["id"] == *id && v["sender"] == *actor),
            "lost question",
        )?;
        serve(
            "recipient",
            Call::Ack {
                request_id: id.clone(),
            },
        )?;
        serve(
            "recipient",
            Call::Reply {
                request_id: id.clone(),
                answer: "done".into(),
            },
        )?;
        let got = serve(
            actor,
            Call::Result {
                request_id: id.clone(),
                wait_seconds: 0,
                compact: false,
            },
        )?;
        check(got["answer"] == "done", "lost reply")?;
    }
    check(
        db.drain_status().map_err(crate::message)? == Drain::default()
            && lab.transition("restored")?,
        "relay resume",
    )?;
    drop(lab);
    let lab = Lab::open(&dir, &clock)?;
    for (actor, ask) in &paths {
        route(&lab, &mut db, actor, ask)?.ok_or("resume intake")?;
    }
    let resumed = db.drain_status().map_err(crate::message)?.unanswered;
    check(resumed == paths.len() as u64, "resume count")?;
    Ok(
        json!({"accepted":pending.len(),"blocked":blocked,"completed":pending.len(),"resumed":resumed}),
    )
}
