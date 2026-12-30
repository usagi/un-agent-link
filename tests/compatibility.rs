use serde_json::json;
use un_agent_link::{protocol::Call, sqlite::Store};

#[test]
fn fixed_mailbox_cli_and_mcp_have_the_same_contract() {
    let mut db = Store::open(":memory:", ["c", "a", "b"], || 100).unwrap();
    let mut both = |actor: &str, args: &[&str], stdin: &str, name: &str, params| {
        let cli = Call::cli(args, stdin).unwrap();
        let mcp = Call::mcp(name, params).unwrap();
        assert_eq!(cli, mcp);
        cli.run(&mut db, actor).unwrap()
    };
    assert_eq!(
        both("a", &["list"], "", "participants", json!({})),
        json!({"self":"a","registered":["a","b","c"],"recent":{},"notifications":{}})
    );
    let text = "相談「テスト」\n行2 $() \"引用\"";
    let queued = both(
        "a",
        &["ask", "b"],
        text,
        "ask",
        json!({"to":"b","question":text}),
    );
    let id = queued["id"].as_str().unwrap();
    assert_eq!(id.len(), 32);
    assert!(id.bytes().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        queued,
        json!({"id":id,"status":"queued","recipient":"b","transport":"inbox","notification":"inbox"})
    );
    let pending = both("a", &["get", id], "", "result", json!({"request_id":id}));
    assert_eq!(
        pending,
        json!({"id":id,"sender":"a","dest":"b","body":text,"expires":1900,
        "answer":null,"notifications":{"ask":"pending"}})
    );
    assert_eq!(both("c", &["inbox"], "", "inbox", json!({})), json!([]));
    assert_eq!(
        both("b", &["inbox"], "", "inbox", json!({})),
        json!([{"id":id,"sender":"a","body":text,"expires":1900}])
    );
    assert_eq!(
        both(
            "b",
            &["reply", id, "回答\r\n"],
            "",
            "reply",
            json!({"request_id":id,"answer":"回答\r\n"})
        ),
        json!({"answered":id})
    );
    assert_eq!(both("b", &["inbox"], "", "inbox", json!({})), json!([]));
    let result = both(
        "a",
        &["get", id, "--wait", "2"],
        "",
        "result",
        json!({"request_id":id,"wait_seconds":2}),
    );
    assert_eq!(result["answer"], "回答");
    assert_eq!(
        result["notifications"],
        json!({"ask":"fetched","reply":"fetched"})
    );
}

#[test]
fn wait_limits_and_invalid_payloads() {
    assert_eq!(
        Call::cli(&["get", "x", "--wait", "301"], "").unwrap(),
        Call::Result {
            request_id: "x".into(),
            wait_seconds: 300,
            compact: false,
        }
    );
    assert_eq!(
        Call::mcp("result", json!({"request_id":"x","wait_seconds":31})).unwrap(),
        Call::Result {
            request_id: "x".into(),
            wait_seconds: 30,
            compact: false,
        }
    );
    assert_eq!(
        Call::mcp("inbox", json!({"wait_seconds":-1})).unwrap(),
        Call::Inbox { wait_seconds: 0 }
    );
    assert!(Call::mcp("get", json!({"request_id":"x"})).is_err());
    assert!(Call::mcp("ask", json!({"to":"b","question":"x","sender":"c"})).is_err());
    assert!(Call::cli(&["ask", "b"], &"x".repeat(16385)).is_err());
    assert!(Call::cli(&["reply"], "").is_err());
}

#[test]
fn mcp_wait_sees_cli_reply_from_another_connection() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let path = dir.path().join("wait.sqlite");
    let mut writer = Store::open(&path, ["a", "b"], || 100).unwrap();
    let id = writer.ask("a", "b", "question", None).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let mut reader = Store::open(&path, ["a", "b"], || {
        tx.send(()).unwrap();
        100
    })
    .unwrap();
    let poll = Call::mcp("result", json!({"request_id":id,"wait_seconds":5})).unwrap();
    std::thread::scope(|s| {
        let waiting = s.spawn(|| poll.run(&mut reader, "a").unwrap());
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap();
        Call::cli(&["reply", &id], "回答")
            .unwrap()
            .run(&mut writer, "b")
            .unwrap();
        assert_eq!(waiting.join().unwrap()["answer"], "回答");
    });
}

#[test]
fn advisory_time_does_not_close_replies_or_change_intent() {
    let now = std::cell::Cell::new(100);
    let mut db = Store::open(":memory:", ["a", "b"], || now.get()).unwrap();
    let ask = Call::mcp(
        "ask",
        json!({"to":"b","question":"review","intent":"task","reply_by":101}),
    )
    .unwrap();
    let sent = ask.run(&mut db, "a").unwrap();
    let inbox = Call::mcp("inbox", json!({})).unwrap();
    let row = &inbox.run(&mut db, "b").unwrap()[0];
    assert_eq!(row["body"], "[UAL:task]\n[UAL:reply_by=101]\nreview");
    assert_eq!(row["overdue"], false);
    now.set(101);
    assert_eq!(inbox.run(&mut db, "b").unwrap()[0]["overdue"], true);
    db.reply("b", sent["id"].as_str().unwrap(), "ok").unwrap();
    for bad in [json!(0), json!(14401), json!(-1), json!(null), json!("20")] {
        assert!(Call::mcp("ask", json!({"to":"b","question":"q","ttl_secs":bad})).is_err());
    }
    let custom = Call::cli(&["ask", "--ttl", "14400", "b", "q"], "").unwrap();
    assert_eq!(
        custom,
        Call::mcp("ask", json!({"to":"b","question":"q","ttl_secs":14400})).unwrap()
    );
    assert!(custom.run(&mut db, "a").is_err());
}
