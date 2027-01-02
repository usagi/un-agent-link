use std::{cell::Cell, path::Path, sync::Barrier, thread};
use tempfile::TempDir;
use un_agent_link::{
    Error,
    sqlite::{Store, StoreError},
};

fn database() -> TempDir {
    tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap()
}

type Db = Store<fn() -> i64>;
fn open(dir: &Path) -> Db {
    Store::open(
        dir.join("test.sqlite"),
        ["a", "b", "c"],
        (|| 100) as fn() -> i64,
    )
    .unwrap()
}

fn race<T: Send>(dir: &Path, action: impl Fn(&mut Db, &str) -> T + Sync) -> [T; 2] {
    let barrier = Barrier::new(2);
    let run = |mut db: Db, name: &str| {
        barrier.wait();
        action(&mut db, name)
    };
    let left = open(dir);
    let right = open(dir);
    thread::scope(|s| {
        let t = s.spawn(|| run(left, "left"));
        let other = run(right, "right");
        [t.join().unwrap(), other]
    })
}

#[test]
fn simultaneous_retries_survive_reopen_and_are_scoped_to_sender() {
    let dir = database();
    let [a, b] = race(dir.path(), |db, _| {
        db.ask("a", "b", "🐇", Some("retry")).unwrap()
    });
    assert_eq!(a, b);
    let mut db = open(dir.path());
    assert_eq!(db.ask("a", "b", "🐇", Some("retry")).unwrap(), a);
    assert!(matches!(
        db.ask("a", "b", "changed", Some("retry")),
        Err(StoreError::Conflict)
    ));
    assert!(matches!(
        db.ask("a", "c", "🐇", Some("retry")),
        Err(StoreError::Conflict)
    ));
    let c = db.ask("c", "b", "🐇", Some("retry")).unwrap();
    assert_ne!(a, c);
    let items = db.inbox("b").unwrap();
    assert_eq!(items.iter().map(|r| &r.id).collect::<Vec<_>>(), [&a, &c]);
    assert_eq!(db.inbox("b").unwrap().len(), 2);
    db.ack("b", &a).unwrap();
    assert_eq!(db.result("c", &c).unwrap().notifications["ask"], "pending");
    db.ack("b", &c).unwrap();
    assert!(db.claim().unwrap().is_none());
}

#[test]
fn one_answer_and_one_reply_notice_across_connections() {
    let dir = database();
    let id = open(dir.path()).ask("a", "b", "test", None).unwrap();
    let replies = race(dir.path(), |db, text| db.reply("b", &id, text));
    let winner = match replies {
        [Ok(()), Err(StoreError::Rule(Error::AlreadyAnswered))] => "left",
        [Err(StoreError::Rule(Error::AlreadyAnswered)), Ok(())] => "right",
        other => panic!("{other:?}"),
    };
    let mut db = open(dir.path());
    assert!(matches!(
        db.reply("b", &id, "again"),
        Err(StoreError::Rule(Error::AlreadyAnswered))
    ));
    let n = db.claim().unwrap().unwrap();
    assert_eq!(n.request_id, id);
    assert_eq!(n.kind, "reply");
    assert_eq!(n.recipient, "a");
    assert!(db.mark_queued(&n).unwrap());
    assert!(db.claim().unwrap().is_none());
    assert_eq!(db.result("a", &id).unwrap().answer.as_deref(), Some(winner));
    assert!(!db.mark_queued(&n).unwrap());
}

#[test]
fn interrupted_delivery_is_not_reclaimed() {
    let dir = database();
    let id = open(dir.path()).ask("a", "b", "test", None).unwrap();
    let claims = race(dir.path(), |db, _| db.claim().unwrap());
    let claimed: Vec<_> = claims.into_iter().flatten().collect();
    assert_eq!(claimed.len(), 1);
    let n = &claimed[0];
    assert_eq!(n.request_id, id);
    assert_eq!(n.recipient, "b");
    let mut db = open(dir.path());
    assert!(db.claim().unwrap().is_none());
    assert_eq!(
        db.result("a", &id).unwrap().notifications["ask"],
        "uncertain"
    );
    assert_eq!(db.inbox("b").unwrap().len(), 1);
    assert_eq!(db.recover("b", &id).unwrap(), 0);
    assert_eq!(
        db.result("a", &id).unwrap().notifications["ask"],
        "uncertain"
    );
    db.ack("b", &id).unwrap();
    assert!(!db.mark_queued(n).unwrap());
    assert_eq!(db.result("a", &id).unwrap().notifications["ask"], "fetched");
}

#[test]
fn reservation_failure_rolls_back_question_and_answer() {
    let dir = database();
    let mut db = open(dir.path());
    let raw = rusqlite::Connection::open(dir.path().join("test.sqlite")).unwrap();
    let fail = "CREATE TRIGGER fail BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'test'); END;";
    raw.execute_batch(fail).unwrap();
    assert!(matches!(
        db.ask("a", "b", "x", None),
        Err(StoreError::Database(_))
    ));
    assert!(db.inbox("b").unwrap().is_empty());
    raw.execute_batch("DROP TRIGGER fail").unwrap();
    let id = db.ask("a", "b", "x", None).unwrap();
    raw.execute_batch(fail).unwrap();
    assert!(matches!(
        db.reply("b", &id, "failed"),
        Err(StoreError::Database(_))
    ));
    let row = db.result("a", &id).unwrap();
    assert!(row.answer.is_none());
    assert_eq!(row.notifications["ask"], "pending");
    raw.execute_batch("DROP TRIGGER fail").unwrap();
    db.reply("b", &id, "ok").unwrap();
}

#[test]
fn sqlite_ownership_validation_and_expiration() {
    let clock = Cell::new(100);
    let mut db = Store::open(":memory:", ["a", "b", "c"], || clock.get()).unwrap();
    assert!(matches!(
        db.ask("a", "a", "x", None),
        Err(StoreError::Rule(Error::SelfAddressed))
    ));
    assert!(matches!(
        db.ask("a", "d", "x", None),
        Err(StoreError::Rule(Error::UnknownSession))
    ));
    assert!(matches!(
        db.ask("a", "b", &"字".repeat(4097), None),
        Err(StoreError::Rule(Error::InvalidBody))
    ));
    let id = db.ask("a", "b", "x", Some("key")).unwrap();
    let other = db.ask("a", "b", "x", None).unwrap();
    assert!(db.inbox("c").unwrap().is_empty());
    assert!(matches!(
        db.reply("c", &id, "x"),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    assert!(matches!(
        db.result("c", &id),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    clock.set(1899);
    db.reply("b", &id, "yes").unwrap();
    clock.set(1900);
    assert!(db.inbox("b").unwrap().is_empty());
    assert!(matches!(
        db.result("a", &id),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    assert!(matches!(
        db.reply("b", &other, "late"),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    assert!(matches!(
        db.ask("a", "b", "x", Some("key")),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    assert!(db.claim().unwrap().is_none());
}

#[test]
fn committed_state_survives_process_exit() {
    // Run this same test in a child, leaving an in-flight delivery without cleanup.
    const CHILD: &str = "UN_AGENT_LINK_TEST_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let mut db = open(Path::new("."));
        let id = db.ask("a", "b", "question", Some("key")).unwrap();
        db.reply("b", &id, "answer").unwrap();
        assert_eq!(db.claim().unwrap().unwrap().kind, "reply");
        std::process::exit(0);
    }
    let dir = database();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .current_dir(dir.path())
        .args(["--exact", "committed_state_survives_process_exit"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(child.status.success(), "{child:?}");
    let mut db = open(dir.path());
    assert!(db.claim().unwrap().is_none());
    let id = db.ask("a", "b", "question", Some("key")).unwrap();
    assert!(matches!(
        db.reply("b", &id, "second"),
        Err(StoreError::Rule(Error::AlreadyAnswered))
    ));
    assert_eq!(
        db.result("a", &id).unwrap().answer.as_deref(),
        Some("answer")
    );
}

#[test]
fn queued_is_not_fetched_until_acknowledged_by_recipient() {
    let dir = database();
    let mut db = open(dir.path());
    let first = db.ask("a", "b", "one", None).unwrap();
    let second = db.ask("a", "c", "two", None).unwrap();
    let n = db.claim().unwrap().unwrap();
    assert_eq!(n.request_id, first);
    assert!(db.mark_queued(&n).unwrap());
    drop(db);
    let mut db = open(dir.path());
    assert_eq!(
        db.result("a", &first).unwrap().notifications["ask"],
        "queued"
    );
    db.inbox("b").unwrap();
    assert_eq!(
        db.result("a", &first).unwrap().notifications["ask"],
        "queued"
    );
    db.ack("b", &first).unwrap();
    assert_eq!(
        db.result("a", &first).unwrap().notifications["ask"],
        "fetched"
    );
    assert_eq!(db.claim().unwrap().unwrap().request_id, second);
}

#[test]
fn transfer_replays_must_match_and_expired_items_stay_offline() {
    let now = Cell::new(100);
    let open = || Store::open(":memory:", ["a", "b"], || now.get()).unwrap();
    let mut a = open();
    let mut b = open();
    a.bind_pair("a", "b").unwrap();
    b.bind_pair("b", "a").unwrap();
    let id = a.ask("a", "b", "question", None).unwrap();
    let mut q = a.next_transfer().unwrap().unwrap();
    q.to = "wrong".into();
    assert!(b.receive(&q).is_err());
    q.to = "b".into();
    b.receive(&q).unwrap();
    q.text = "altered".into();
    assert!(matches!(b.receive(&q), Err(StoreError::Conflict)));
    b.reply("b", &id, "answer").unwrap();
    let mut r = b.next_transfer().unwrap().unwrap();
    a.receive(&r).unwrap();
    r.text = "different".into();
    assert!(matches!(a.receive(&r), Err(StoreError::Conflict)));
    assert_eq!(
        a.result("a", &id).unwrap().answer.as_deref(),
        Some("answer")
    );
    now.set(1900);
    assert!(a.next_transfer().unwrap().is_none());
    assert!(b.next_transfer().unwrap().is_none());
    assert!(matches!(
        b.receive(&q),
        Err(StoreError::Rule(Error::Unavailable))
    ));
}

#[test]
fn restart_cannot_silently_reassign_a_mailbox() {
    use std::collections::BTreeMap;
    let dir = database();
    let mut owners = BTreeMap::from([
        ("a".into(), "east".into()),
        ("b".into(), "west".into()),
        ("c".into(), "east".into()),
    ]);
    open(dir.path()).bind_routes("east", &owners).unwrap();
    assert!(matches!(
        open(dir.path()).bind_routes("west", &owners),
        Err(StoreError::Conflict)
    ));
    owners.insert("c".into(), "west".into());
    assert!(matches!(
        open(dir.path()).bind_routes("east", &owners),
        Err(StoreError::Conflict)
    ));
}

#[test]
fn dynamic_lease_renewal_and_expiry_are_exclusive() {
    use un_agent_link::sqlite::directory::{LEASE_SECONDS, Lease};
    let clock = Cell::new(100);
    let mut db = Store::open(":memory:", ["a", "b"], || clock.get()).unwrap();
    db.bind_pair("a", "b").unwrap();
    let local = "~a/edit/00112233445566778899aabbccddeeff";
    let remote = "~b/edit/ff112233445566778899aabbccddeeff";
    assert_eq!(db.register(local).unwrap(), 100 + LEASE_SECONDS);
    assert!(db.register(local).is_err());
    assert!(db.register(remote).is_err());
    let entry = Lease {
        address: remote.into(),
        role: None,
        delivery: None,
        expires: 100 + LEASE_SECONDS,
    };
    db.discover("b", vec![entry.clone()]).unwrap();
    assert!(db.discover("other", vec![entry]).is_err());
    assert!(
        db.discover(
            "b",
            vec![Lease {
                address: local.into(),
                role: None,
                delivery: None,
                expires: 120
            }]
        )
        .is_err()
    );
    db.ask(local, remote, "hello", None).unwrap();
    clock.set(130);
    let extended = db.renew(local).unwrap();
    clock.set(100 + LEASE_SECONDS);
    assert!(db.ask(local, remote, "expired", None).is_err());
    assert!(db.participants(local).is_ok());
    clock.set(extended);
    assert!(db.renew(local).is_err());
    assert!(db.inbox(local).is_err());
    assert!(!db.participants("a").unwrap().contains(local));
}

#[test]
fn departed_local_sender_cannot_be_misrouted_to_the_network() {
    let mut db = Store::open(":memory:", ["a", "b"], || 100).unwrap();
    db.bind_pair("a", "b").unwrap();
    let actor = "~a/app/0123456789abcdef0123456789abcdef";
    db.register(actor).unwrap();
    let id = db.ask(actor, "a", "local question", None).unwrap();
    db.leave(actor).unwrap();
    assert!(matches!(
        db.reply("a", &id, "late"),
        Err(StoreError::Rule(Error::Unavailable))
    ));
    assert!(db.next_transfer().unwrap().is_none());
    assert_eq!(db.inbox("a").unwrap()[0].id, id);
}

#[test]
fn receipts_are_individual_idempotent_and_expire() {
    let now = Cell::new(100);
    let mut db = Store::open(":memory:", ["a", "b", "c"], || now.get()).unwrap();
    let first = db.ask("a", "b", "first", None).unwrap();
    let second = db.ask("a", "b", "second", None).unwrap();
    assert_eq!(db.inbox("b").unwrap().len(), 2);
    for who in ["a", "c"] {
        assert!(db.ack(who, &first).is_err());
    }
    db.ack("b", &first).unwrap();
    db.ack("b", &first).unwrap();
    let items = db.inbox("b").unwrap();
    assert_eq!(items[0].acknowledged, Some(true));
    assert_eq!(items[1].acknowledged, None);
    assert_eq!(db.claim().unwrap().unwrap().request_id, second);
    assert!(db.claim().unwrap().is_none());
    now.set(1900);
    assert!(db.ack("b", &second).is_err());
    assert!(db.recover("a", &first).is_err());
}

#[test]
fn interrupted_transfers_and_receipts_survive_restarts() {
    let dir = database();
    let pair = |name: &str, other: &str| {
        let mut db = Store::open(dir.path().join(name), ["a", "b"], || 100).unwrap();
        db.bind_pair(name, other).unwrap();
        db
    };
    let mut a = pair("a", "b");
    let id = a
        .ask("a", "b", "private body", Some("private retry key"))
        .unwrap();
    let q = a.next_transfer().unwrap().unwrap();
    drop(a);
    let mut a = pair("a", "b");
    let d = a.diagnose("a", Some(&id)).unwrap();
    assert!(!d.to_string().contains("private"));
    assert_eq!(d["request"]["transfers"][0]["last_error"], "unconfirmed");
    assert!(a.next_transfer().unwrap().is_none());
    assert_eq!(a.recover("a", &id).unwrap(), 1);
    assert_eq!(a.next_transfer().unwrap().as_ref(), Some(&q));
    let mut b = pair("b", "a");
    b.receive(&q).unwrap();
    a.acknowledge(&q).unwrap();
    assert_eq!(a.recover("a", &id).unwrap(), 0);
    b.ack("b", &id).unwrap();
    drop(b);
    let mut b = pair("b", "a");
    b.ack("b", &id).unwrap();
    let mut receipt = b.next_transfer().unwrap().unwrap();
    assert_eq!(receipt.kind, "receipt");
    assert!(receipt.text.is_empty());
    receipt.expires -= 1;
    assert!(a.receive(&receipt).is_err());
    receipt.expires += 1;
    for _ in 0..2 {
        a.receive(&receipt).unwrap();
    }
    assert_eq!(a.result("a", &id).unwrap().notifications["ask"], "fetched");
    b.acknowledge(&receipt).unwrap();
    assert!(b.next_transfer().unwrap().is_none());
    assert!(a.claim().unwrap().is_none());
}

#[test]
fn version_zero_migration_keeps_routes_and_queued_data() {
    use un_agent_link::sqlite::schema;
    let dir = database();
    let path = dir.path().join("legacy");
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute_batch(include_str!("../src/schema.sql"))
        .unwrap();
    raw.execute_batch(include_str!("../src/sqlite/routes.sql"))
        .unwrap();
    raw.execute_batch(
        "INSERT INTO binding VALUES(1,'a','');
        INSERT INTO ownership VALUES('a','a'),('b','b');
        INSERT INTO consultations VALUES('x','a','b','legacy',500,NULL,'key');
        INSERT INTO transfers VALUES('x','ask',120,0);",
    )
    .unwrap();
    assert_eq!(schema::check(&path).unwrap(), 0);
    for _ in 0..2 {
        let mut db = Store::open(&path, ["a", "b"], || 150).unwrap();
        assert_eq!(schema::check(&path).unwrap(), 3);
        assert!(db.bind_pair("b", "a").is_err());
        db.bind_pair("a", "b").unwrap();
        assert_eq!(db.ask("a", "b", "legacy", Some("key")).unwrap(), "x");
        db.recover("a", "x").unwrap();
        assert_eq!(db.next_transfer().unwrap().unwrap().text, "legacy");
    }
}

#[test]
fn reject_unknown_databases_and_rollback_failed_migration() {
    for query in [
        "PRAGMA user_version=4",
        "PRAGMA application_id=9",
        "CREATE TABLE unrelated(x)",
        "ALTER TABLE consultations ADD COLUMN extra TEXT",
        "INSERT INTO consultations VALUES('x','a','b','q',500,NULL,NULL);
         INSERT INTO transfers VALUES('x','ask',0,2)",
    ] {
        let dir = database();
        let path = dir.path().join("unknown");
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute_batch(include_str!("../src/schema.sql"))
            .unwrap();
        raw.execute_batch(query).unwrap();
        drop(raw);
        let before = std::fs::read(&path).unwrap();
        assert!(Store::open(&path, ["a", "b"], || 100).is_err());
        assert_eq!(before, std::fs::read(&path).unwrap());
    }
}

#[test]
fn expired_unconfirmed_transfer_does_not_clear_external_uncertainty() {
    let dir = database();
    let now = Cell::new(100);
    let pair = |name: &str, peer: &str| {
        let mut store = Store::open(dir.path().join(name), ["a", "b"], || now.get()).unwrap();
        store.bind_pair(name, peer).unwrap();
        store
    };
    let mut a = pair("a", "b");
    let mut b = pair("b", "a");
    let id = a.ask("a", "b", "private", Some("first")).unwrap();
    let ask = a.next_transfer().unwrap().unwrap();
    b.receive(&ask).unwrap();
    let reserved = b.claim_for("b").unwrap().unwrap();
    // Neither the transfer acknowledgment nor the adapter confirmation arrived.
    assert_eq!(a.recover("a", &id).unwrap(), 1);
    b.receive(&a.next_transfer().unwrap().unwrap()).unwrap();
    assert!(b.claim_for("b").unwrap().is_none());
    assert_eq!(reserved.request_id, id);
    drop(b);
    now.set(1900);
    let mut b = pair("b", "a");
    let diag = b.diagnose("b", Some(&id)).unwrap();
    assert_eq!(diag["request"]["expired"], true);
    assert_eq!(diag["request"]["notices"]["ask"], "uncertain");
    assert!(!diag.to_string().contains("private"));
    assert!(b.ack("b", &id).is_err());
    assert!(a.recover("a", &id).is_err());
    assert!(a.next_transfer().unwrap().is_none());
    assert_eq!(b.drain_status().unwrap().uncertain, 1);
}

#[test]
fn notification_preferences_and_destination_pins_survive_restart() {
    let dir = database();
    let path = dir.path().join("mail");
    let open = || Store::open(&path, ["a", "b", "c"], || 100).unwrap();
    let mut db = open();
    let pins = [("a".to_owned(), "codex:one".to_owned())];
    db.bind_notifications(&pins).unwrap();
    let before = db.ask("b", "a", "before", None).unwrap();
    assert!(!db.notifications("a", Some(false)).unwrap());
    assert!(db.notifications("unknown", Some(false)).is_err());
    let id = db.ask("b", "a", "q", None).unwrap();
    let other = db.ask("b", "c", "r", None).unwrap();
    drop(db);
    let mut db = open();
    db.bind_notifications(&pins).unwrap();
    for (name, target) in [("a", "codex:two"), ("b", "codex:one")] {
        assert!(
            db.bind_notifications(&[
                ("c".into(), "channel:c".into()),
                (name.into(), target.into())
            ])
            .is_err()
        );
    }
    db.bind_notifications(&[("c".into(), "codex:three".into())])
        .unwrap();
    assert!(!db.notifications("a", None).unwrap());
    assert_eq!(db.claim().unwrap().unwrap().request_id, other);
    assert!(db.claim_for("a").unwrap().is_none());
    assert!(db.notifications("a", Some(true)).unwrap());
    for q in [before, id] {
        assert_eq!(db.result("b", &q).unwrap().notifications["ask"], "muted");
    }
    assert!(db.claim_for("a").unwrap().is_none());
    let fresh = db.ask("b", "a", "fresh", None).unwrap();
    assert_eq!(db.claim_for("a").unwrap().unwrap().request_id, fresh);
    assert!(db.claim().unwrap().is_none());
}

#[test]
fn operator_gate_preserves_accepted_transfers_and_unknown_outcomes() {
    use un_agent_link::sqlite::control::Operator::*;
    let dir = database();
    let now = Cell::new(100);
    let pair = |name: &str, other: &str| {
        let mut db = Store::open(dir.path().join(name), ["a", "b"], || now.get()).unwrap();
        db.bind_pair(name, other).unwrap();
        db
    };
    let mut a = pair("a", "b");
    let mut b = pair("b", "a");
    let id = a.ask("a", "b", "secret", Some("retry")).unwrap();
    let mut concurrent = pair("a", "b");
    a.operate(Pause {}).unwrap();
    assert!(matches!(
        concurrent.ask("a", "b", "new", None),
        Err(StoreError::IntakePaused)
    ));
    assert_eq!(
        concurrent.ask("a", "b", "secret", Some("retry")).unwrap(),
        id
    );
    b.operate(Pause {}).unwrap();
    let transfer = a.next_transfer().unwrap().unwrap();
    b.receive(&transfer).unwrap();
    b.receive(&transfer).unwrap();
    b.operate(Freeze {}).unwrap();
    assert!(b.claim().unwrap().is_none());
    assert!(b.receive(&transfer).is_err());
    drop(b);
    let mut b = pair("b", "a");
    assert_eq!(b.operate(Status {}).unwrap()["mode"], "frozen");
    assert!(b.operate(Resume {}).is_err());
    assert!(b.operate(Pause {}).is_err());
    b.operate(Thaw {}).unwrap();
    let n = b.claim().unwrap().unwrap();
    assert_eq!(n.request_id, id);
    assert!(b.claim().unwrap().is_none());
    now.set(3000);
    let evidence = b.operate(Status {}).unwrap();
    assert_eq!(evidence["expired_unanswered"], 1);
    assert_eq!(evidence["drain"]["uncertain"], 1);
    assert!(!evidence.to_string().contains("secret"));
    assert_eq!(a.operate(Freeze {}).unwrap()["expired_transfers"], 1);
    b.operate(Resume {}).unwrap();
    let fresh = b.ask("b", "a", "fresh", None).unwrap();
    b.operate(Freeze {}).unwrap();
    assert!(b.next_transfer().unwrap().is_none());
    b.operate(Thaw {}).unwrap();
    assert_eq!(b.next_transfer().unwrap().unwrap().id, fresh);
}

#[test]
fn public_roles_are_scoped_to_authenticated_owners_and_expire_without_removing_fixed_mailboxes() {
    use un_agent_link::protocol::Call;
    use un_agent_link::sqlite::directory::LEASE_SECONDS;
    let now = Cell::new(100);
    let mut a = Store::open(":memory:", ["a", "b"], || now.get()).unwrap();
    let mut b = Store::open(":memory:", ["a", "b"], || now.get()).unwrap();
    a.bind_pair("a", "b").unwrap();
    b.bind_pair("b", "a").unwrap();
    let list = Call::cli(&["list"], "").unwrap();
    let publish = Call::cli(&["--role", "開発担当", "list"], "").unwrap();
    assert_eq!(
        publish,
        Call::mcp("participants", serde_json::json!({"role":"開発担当"})).unwrap()
    );
    publish.run(&mut a, "a").unwrap();
    assert!(a.leave("a").is_err() && a.renew("a").is_err());
    let dynamic = "~a/app/11223344556677889900aabbccddeeff";
    a.register(dynamic).unwrap();
    a.ask("a", dynamic, "one", None).unwrap();
    publish.run(&mut a, dynamic).unwrap();
    let entries = a.local_leases();
    b.discover("a", entries.clone()).unwrap();
    assert!(b.discover("c", entries.clone()).is_err());
    let mut bad = entries.clone();
    bad[0].role = Some("hidden\ncommand".into());
    assert!(b.discover("a", bad).is_err());
    let info = list.run(&mut b, "b").unwrap();
    assert_eq!(info["recent"]["a"]["role"], "開発担当");
    assert_eq!(info["recent"][dynamic]["last_seen"], 100);
    Call::cli(&["--role", "", "list"], "")
        .unwrap()
        .run(&mut a, "a")
        .unwrap();
    b.discover("a", a.local_leases()).unwrap();
    assert!(list.run(&mut b, "b").unwrap()["recent"]["a"].is_null());
    b.discover("a", entries).unwrap();
    now.set(100 + LEASE_SECONDS);
    assert!(a.claim_for(dynamic).unwrap().is_none());
    let info = list.run(&mut b, "b").unwrap();
    assert_eq!(info["recent"], serde_json::json!({}));
    assert_eq!(info["registered"], serde_json::json!(["a", "b"]));
}

#[test]
fn audit_log_persists_compacts_redacts_bodies_and_surfaces_health() {
    use un_agent_link::sqlite::control::Operator::{Activity, Pause, Resume};
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("node.sqlite3");
    let log_path = tmp.path().join("activity-log.jsonl");
    let now = Cell::new(1000);

    let mut store = Store::open(&db_path, ["a", "b"], || now.get()).unwrap();
    store.set_audit_log_path(log_path.clone());

    let id = store.ask("a", "b", "super-secret-body", None).unwrap();
    let pre_raw = std::fs::read_to_string(&log_path).unwrap();
    assert!(!pre_raw.contains("super-secret-body"));
    assert!(pre_raw.lines().any(|l| l.contains(&id)));
    let act = store.operate(Activity {}).unwrap();
    assert_eq!(act["health"], "ok");
    assert_eq!(act["status"]["stalled_notices"], 0);
    assert!(act["adapter_issues"].as_array().unwrap().is_empty());

    // Advance past the 15s stall cutoff (still before 1800s expiry).
    now.set(1020);
    let act = store.operate(Activity {}).unwrap();
    assert_eq!(act["status"]["stalled_notices"], 1);
    assert_eq!(act["health"], "warning");

    // Record repeated adapter issues; audit log deduplicates within 300s.
    store.record_adapter_issue("codex", "deferred", "endpoint busy");
    store.record_adapter_issue("codex", "deferred", "endpoint busy");
    let issues = store.adapter_issues();
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].count, 2);
    let deferred_logs = store
        .recent_audit_log()
        .into_iter()
        .filter(|e| e.category == "adapter" && e.level == "warn")
        .count();
    assert_eq!(deferred_logs, 1);

    // After cooldown expires, a new audit entry is appended.
    now.set(1330);
    store.record_adapter_issue("codex", "deferred", "still busy");
    let deferred_logs = store
        .recent_audit_log()
        .into_iter()
        .filter(|e| e.category == "adapter" && e.level == "warn")
        .count();
    assert_eq!(deferred_logs, 2);

    // Recovery clears the issue and writes an info entry.
    store.clear_adapter_issue("codex");
    assert!(store.adapter_issues().is_empty());
    assert!(
        store
            .recent_audit_log()
            .iter()
            .any(|e| e.category == "adapter" && e.summary.contains("recovered"))
    );

    // Config error escalates health to error even when paused.
    store.operate(Pause {}).unwrap();
    let act = store.operate(Activity {}).unwrap();
    assert_eq!(act["health"], "paused");
    store.record_adapter_issue("antigravity", "config_error", "binary missing");
    let act = store.operate(Activity {}).unwrap();
    assert_eq!(act["health"], "error");
    store.clear_adapter_issue("antigravity");
    store.operate(Resume {}).unwrap();

    // Write enough entries to trigger compaction (> 400 lines on disk).
    for i in 0..420 {
        store.record_audit("info", "daemon", format!("heartbeat {i}"), None, None);
    }
    let raw = std::fs::read_to_string(&log_path).unwrap();
    assert!(!raw.contains("super-secret-body"));
    assert!(raw.lines().any(|l| l.contains("heartbeat 419")));
    assert!(raw.lines().count() <= 250);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    drop(store);
    let mut reopened = Store::open(&db_path, ["a", "b"], || now.get()).unwrap();
    reopened.set_audit_log_path(log_path);
    let act = reopened.operate(Activity {}).unwrap();
    assert_eq!(act["recent_log"].as_array().unwrap().len(), 200);
    assert!(act["recent_log"].as_array().unwrap().last().unwrap()["summary"] == "heartbeat 419");
}

#[test]
fn operator_reconciliation_pages_expired_and_live_work_without_payloads() {
    use un_agent_link::sqlite::control::Operator::*;
    let now = Cell::new(100);
    let mut db = Store::open(":memory:", ["sender", "target"], || now.get()).unwrap();
    let ephemeral = "~local/guest/0123456789abcdef0123456789abcdef";
    db.register(ephemeral).unwrap();
    let first = db
        .ask("sender", ephemeral, "sensitive", Some("private-key"))
        .unwrap();
    db.claim_for(ephemeral).unwrap().unwrap();
    let unread = db.ask("sender", "target", "sensitive", None).unwrap();
    db.reply("target", &unread, "private-answer").unwrap();
    for _ in 0..98 {
        db.ask("sender", "target", "sensitive", None).unwrap();
    }
    now.set(2100);
    let fresh = db.ask("sender", "target", "fresh", None).unwrap();
    let report = db.operate(Unresolved { after: 0 }).unwrap();
    let rows = report["entries"].as_array().unwrap();
    assert_eq!(rows.len(), 100);
    assert_eq!(rows[0]["id"], first);
    assert_eq!(rows[0]["uncertain"], true);
    assert_eq!(rows[0]["recipient_not_registered"], true);
    assert_eq!(rows[1]["unread_reply"], true);
    assert!(rows.iter().all(|r| r["expired"] == true));
    for forbidden in [
        ephemeral,
        "sensitive",
        "private-answer",
        "private-key",
        "guest",
        "target",
    ] {
        assert!(!report.to_string().contains(forbidden));
    }
    let next = db
        .operate(Unresolved {
            after: report["next"].as_i64().unwrap(),
        })
        .unwrap();
    assert_eq!(next["entries"][0]["id"], fresh);
    assert_eq!(next["entries"][0]["expired"], false);
    assert!(next["next"].is_null());
    assert!(db.operate(Unresolved { after: -1 }).is_err());
}

#[test]
fn desktop_gate_requires_confirmed_live_unread_notice() {
    use un_agent_link::sqlite::control::Operator;
    let d = database();
    let now = Cell::new(100);
    let mut db = Store::open(d.path().join("wake"), ["a", "b"], || now.get()).unwrap();
    let id = db.ask("a", "b", "question", None).unwrap();
    let ticket = db.claim_for("b").unwrap().unwrap();
    assert!(!db.wake_allowed(&ticket).unwrap());
    db.mark_queued(&ticket).unwrap();
    assert!(db.wake_allowed(&ticket).unwrap());
    db.notifications("b", Some(false)).unwrap();
    assert!(!db.wake_allowed(&ticket).unwrap());
    db.notifications("b", Some(true)).unwrap();
    db.operate(Operator::Pause {}).unwrap();
    assert!(!db.wake_allowed(&ticket).unwrap());
    db.operate(Operator::Resume {}).unwrap();
    assert!(db.wake_allowed(&ticket).unwrap());
    db.ack("b", &id).unwrap();
    assert!(!db.wake_allowed(&ticket).unwrap());
    db.reply("b", &id, "answer").unwrap();
    let reply = db.claim_for("a").unwrap().unwrap();
    db.mark_queued(&reply).unwrap();
    assert!(db.wake_allowed(&reply).unwrap());
    now.set(1890);
    assert!(!db.wake_allowed(&reply).unwrap());
}

#[test]
fn native_grace_rechecks_recipient_head_and_mute_before_reservation() {
    let dir = database();
    let mut db = open(dir.path());
    let a = db.ask("a", "b", "first", None).unwrap();
    let b = db.ask("a", "b", "second", None).unwrap();
    let (old, reserved) = db.claim_native("b", None).unwrap();
    assert!(!reserved);
    db.ack("b", &a).unwrap();
    let (new, reserved) = db.claim_native("b", old.as_ref()).unwrap();
    assert!(!reserved);
    assert_eq!(new.as_ref().unwrap().request_id, b);
    db.notifications("b", Some(false)).unwrap();
    assert_eq!(db.claim_native("b", new.as_ref()).unwrap(), (None, false));
    db.notifications("b", Some(true)).unwrap();
    assert!(
        db.unread_notices("b").unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(db.inbox("b").unwrap().len(), 2);
    db.ask("a", "b", "fresh", None).unwrap();
    let (new, reserved) = db.claim_native("b", new.as_ref()).unwrap();
    assert!(!reserved);
    let (ticket, reserved) = db.claim_native("b", new.as_ref()).unwrap();
    assert!(reserved);
    assert_eq!(ticket, new);
    assert!(db.claim_for("b").unwrap().is_none());
}

#[test]
fn unread_snapshot_is_bounded_private_and_recovers_uncertain_delivery() {
    let dir = database();
    let now = Cell::new(100);
    let mut db = Store::open(dir.path().join("watch"), ["a", "b", "c"], || now.get()).unwrap();
    for _ in 0..101 {
        db.ask("a", "b", "secret", None).unwrap();
    }
    let ticket = db.claim_for("b").unwrap().unwrap();
    let pending = db.unread_notices("b").unwrap();
    assert_eq!(pending["more"], true);
    assert_eq!(pending["items"].as_array().unwrap().len(), 100);
    assert_eq!(pending["items"][0]["request_id"], ticket.request_id);
    assert!(!pending.to_string().contains("secret"));
    assert!(
        db.unread_notices("c").unwrap()["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    db.ack("b", &ticket.request_id).unwrap();
    assert_eq!(db.unread_notices("b").unwrap()["more"], false);
    now.set(10000);
    assert_eq!(
        db.unread_notices("b").unwrap()["items"],
        serde_json::json!([])
    );
}

#[test]
fn local_cluster_node_last_seen_tracks_clock() {
    use un_agent_link::protocol::Call;
    use un_agent_link::sqlite::control::Operator::Activity;
    let now = Cell::new(1000);
    let mut store = Store::open(":memory:", ["a-codex"], || now.get()).unwrap();
    store.set_local_capabilities(vec!["linux".into()], Some("dev".into()));
    store
        .discover_cluster_with_caps("peer", vec!["peer-codex".into()], vec![], vec![], None)
        .unwrap();
    now.set(1500);
    let nodes = store.cluster_nodes();
    let self_node = store.node_name().to_owned();
    assert_eq!(nodes[&self_node].last_seen, 1500);
    assert_eq!(nodes["peer"].last_seen, 1000);
    let list = Call::cli(&["list"], "")
        .unwrap()
        .run(&mut store, "a-codex")
        .unwrap();
    assert_eq!(list["nodes"][&self_node]["last_seen"], 1500);
    assert_eq!(list["nodes"]["peer"]["last_seen"], 1000);
    let act = store.operate(Activity {}).unwrap();
    assert_eq!(act["nodes"][&self_node]["last_seen"], 1500);
    assert_eq!(act["nodes"]["peer"]["last_seen"], 1000);
}

#[test]
fn read_on_another_connection_revokes_an_unsent_reservation() {
    let dir = database();
    let mut adapter = open(dir.path());
    let mut client = open(dir.path());
    let id = client.ask("a", "b", "question", None).unwrap();
    let ask = adapter.claim_for("b").unwrap().unwrap();
    assert!(adapter.reservation_current(&ask).unwrap());
    client.ack("b", &id).unwrap();
    assert!(!adapter.reservation_current(&ask).unwrap());
    client.reply("b", &id, "answer").unwrap();
    let reply = adapter.claim_for("a").unwrap().unwrap();
    assert!(adapter.reservation_current(&reply).unwrap());
    assert!(client.result("c", &id).is_err());
    assert!(adapter.reservation_current(&reply).unwrap());
    client.result("a", &id).unwrap();
    assert!(!adapter.reservation_current(&reply).unwrap());
    assert!(!adapter.mark_queued(&reply).unwrap());
    assert_eq!(adapter.drain_status().unwrap().uncertain, 0);
}

#[test]
fn delayed_notice_is_diagnosable_without_replay_or_false_ack() {
    let dir = database();
    let now = Cell::new(100);
    let open = || {
        let mut s = Store::open(dir.path().join("wake"), ["a", "b", "c"], || now.get()).unwrap();
        s.enable_attention(dir.path()).unwrap();
        s
    };
    let mut s = open();
    let id = s.ask("a", "b", "private", None).unwrap();
    let n = s.claim_for("b").unwrap().unwrap();
    now.set(105);
    assert!(s.mark_queued(&n).unwrap());
    drop(s);
    now.set(3400);
    let mut s = open();
    assert!(s.inbox("b").unwrap().is_empty());
    let diag = s.diagnose("b", Some(&id)).unwrap();
    let r = &diag["request"];
    assert_eq!(r["ask_queued_at"], 105);
    assert_eq!(r["expired_seconds_ago"], 1500);
    assert!(r["first_listed_at"].is_null());
    assert_eq!(r["expired_queued_without_ack"], true);
    assert!(!diag.to_string().contains("private"));
    assert!(s.diagnose("c", Some(&id)).is_err());
    assert_eq!(
        s.diagnose("b", None).unwrap()["expired_queued_without_ack"],
        1
    );
    assert_eq!(
        s.diagnose("c", None).unwrap()["expired_queued_without_ack"],
        0
    );
    assert!(!s.wake_allowed(&n).unwrap());
    assert!(s.claim_for("b").unwrap().is_none());
    assert!(s.ack("b", &id).is_err());
    assert_eq!(s.purge_older_than(3300).unwrap(), 1);
}

#[test]
fn native_reply_batch_preserves_reads_and_uncertain_outcomes_across_restart() {
    use un_agent_link::sqlite::notification::{Dispatch, Submission};
    let dir = database();
    let mut client = open(dir.path());
    let mut adapter = open(dir.path());
    let mut answer = |sender| {
        let id = client.ask(sender, "b", "q", None).unwrap();
        client.reply("b", &id, "answer").unwrap();
        id
    };
    let other = answer("c");
    let first = answer("a");
    let read = answer("a");
    let last = answer("a");
    let reserve = |db: &mut Db| {
        let (heads, reserved) = db.claim_native_batch("a", None).unwrap();
        assert!(!reserved);
        let (batch, reserved) = db.claim_native_batch("a", heads.first()).unwrap();
        assert!(reserved);
        batch
    };
    let batch = reserve(&mut adapter);
    assert_eq!(batch.len(), 3);
    assert!(
        batch
            .iter()
            .all(|n| n.recipient == "a" && n.kind == "reply")
    );
    client.result("a", &read).unwrap();
    assert!(
        !batch
            .iter()
            .all(|n| adapter.reservation_current(n).unwrap())
    );
    assert_eq!(
        adapter
            .complete_batch(&batch, Submission::NotSubmitted)
            .unwrap(),
        Dispatch::Deferred
    );
    drop(adapter);
    let mut adapter = open(dir.path());
    let batch = reserve(&mut adapter);
    assert_eq!(batch.len(), 2);
    assert_eq!(batch[0].request_id, first);
    assert_eq!(batch[1].request_id, last);
    client.result("a", &first).unwrap();
    assert_eq!(
        adapter.complete_batch(&batch, Submission::Unknown).unwrap(),
        Dispatch::Uncertain
    );
    drop(adapter);
    let mut adapter = open(dir.path());
    assert!(adapter.claim_native_batch("a", None).unwrap().0.is_empty());
    assert_eq!(adapter.drain_status().unwrap().uncertain, 1);
    assert_eq!(adapter.claim_for("c").unwrap().unwrap().request_id, other);
    client.result("a", &last).unwrap();
    assert_eq!(adapter.drain_status().unwrap().uncertain, 1); // only c's reservation
}

#[test]
fn native_reply_batch_is_bounded_and_does_not_block_incoming_asks() {
    let d = database();
    let mut s = open(d.path());
    for _ in 0..17 {
        let id = s.ask("a", "b", "q", None).unwrap();
        s.reply("b", &id, "answer").unwrap();
    }
    let id = s.ask("c", "a", "new", None).unwrap();
    for expected in [1, 16, 1] {
        let (heads, _) = s.claim_native_batch("a", None).unwrap();
        let (batch, reserved) = s.claim_native_batch("a", heads.first()).unwrap();
        assert!(reserved);
        assert_eq!(batch.len(), expected);
        if batch[0].kind == "ask" {
            assert_eq!(batch[0].request_id, id);
        }
        s.complete_batch(
            &batch,
            un_agent_link::sqlite::notification::Submission::Accepted,
        )
        .unwrap();
    }
    assert!(s.claim_native_batch("a", None).unwrap().0.is_empty());
}
