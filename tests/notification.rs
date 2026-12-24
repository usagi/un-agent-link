use std::{
    cell::Cell,
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    process::Command,
    sync::{Arc, Barrier},
    thread,
};
use un_agent_link::sqlite::{
    Notice, Store, StoreError,
    notification::{Dispatch, Drain, Submission},
};

fn open(root: &Path) -> Store<fn() -> i64> {
    Store::open(
        root.join("trial.sqlite"),
        ["a", "b"],
        (|| 100) as fn() -> i64,
    )
    .unwrap()
}

fn trial() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap()
}

#[test]
fn process_exit_on_either_side_of_submission_never_replays() {
    const MODE: &str = "UAL_NOTIFICATION_TEST_MODE";
    if let Ok(mode) = std::env::var(MODE) {
        let mut db = open(Path::new("."));
        db.dispatch_one(|notice| {
            if mode == "after" {
                let mut log = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open("mock.log")
                    .unwrap();
                writeln!(log, "{} {}", notice.request_id, notice.kind).unwrap();
                log.sync_all().unwrap();
            }
            // Skip destructors and the status update, including for a reply.
            std::process::exit(73)
        })
        .unwrap();
        panic!("missing notice");
    }
    for kind in ["ask", "reply"] {
        for mode in ["before", "after"] {
            let dir = trial();
            let mut db = open(dir.path());
            let id = db.ask("a", "b", "private body", None).unwrap();
            if kind == "reply" {
                db.reply("b", &id, "private answer").unwrap();
            }
            drop(db);
            let child = Command::new(std::env::current_exe().unwrap())
                .current_dir(dir.path())
                .env(MODE, mode)
                .args([
                    "--exact",
                    "process_exit_on_either_side_of_submission_never_replays",
                ])
                .output()
                .unwrap();
            assert_eq!(child.status.code(), Some(73), "{child:?}");
            for _ in 0..2 {
                let mut db = open(dir.path());
                assert_eq!(db.drain_status().unwrap().uncertain, 1);
                assert_eq!(db.recover("a", &id).unwrap(), 0);
                assert_eq!(db.recover("b", &id).unwrap(), 0);
                assert_eq!(
                    db.dispatch_one(|_| panic!("duplicate")).unwrap(),
                    Dispatch::Idle
                );
            }
            let log = dir.path().join("mock.log");
            if mode == "after" {
                assert_eq!(fs::read_to_string(log).unwrap(), format!("{id} {kind}\n"));
            } else {
                assert!(!log.exists());
            }
            let mut db = open(dir.path());
            if kind == "ask" {
                db.ack("b", &id).unwrap();
            } else {
                db.result("a", &id).unwrap();
            }
            assert_eq!(db.drain_status().unwrap().uncertain, 0);
        }
    }
}

#[test]
fn two_workers_and_late_adapter_completion() {
    let dir = trial();
    for outcome in [
        Submission::Accepted,
        Submission::Unknown,
        Submission::NotSubmitted,
    ] {
        let mut observer = open(dir.path());
        let id = observer.ask("a", "b", "one", None).unwrap();
        let mut worker = open(dir.path());
        let gate = Arc::new(Barrier::new(2));
        thread::scope(|s| {
            let barrier = gate.clone();
            let handle = s.spawn(move || {
                worker.dispatch_one(|_| {
                    barrier.wait();
                    barrier.wait();
                    outcome
                })
            });
            gate.wait();
            // Finish the barrier before asserting to avoid hanging on failure.
            let other = observer.dispatch_one(|_| Submission::Accepted);
            let ack = observer.ack("b", &id);
            gate.wait();
            assert_eq!(handle.join().unwrap().unwrap(), Dispatch::AlreadyFetched);
            assert_eq!(other.unwrap(), Dispatch::Idle);
            ack.unwrap();
        });
        assert_eq!(
            observer.result("a", &id).unwrap().notifications["ask"],
            "fetched"
        );
        assert_eq!(
            observer.dispatch_one(|_| panic!("late retry")).unwrap(),
            Dispatch::Idle
        );
    }
}

#[test]
fn failure_to_record_success_leaves_uncertain_and_does_not_block_next_notice() {
    let dir = trial();
    let mut db = open(dir.path());
    let first = db.ask("a", "b", "one", None).unwrap();
    let second = db.ask("a", "b", "two", None).unwrap();
    let raw = rusqlite::Connection::open(dir.path().join("trial.sqlite")).unwrap();
    raw.execute_batch(
        "CREATE TRIGGER fail BEFORE UPDATE ON outbox WHEN NEW.state='queued'
        BEGIN SELECT RAISE(ABORT,'failure'); END;",
    )
    .unwrap();
    let mut sent = Vec::new();
    assert!(matches!(
        db.dispatch_one(|n| {
            sent.push(n.request_id.clone());
            Submission::Accepted
        }),
        Err(StoreError::Database(_))
    ));
    raw.execute_batch("DROP TRIGGER fail").unwrap();
    drop(db);
    let mut db = open(dir.path());
    assert_eq!(
        db.dispatch_one(|n| {
            sent.push(n.request_id.clone());
            Submission::Accepted
        })
        .unwrap(),
        Dispatch::Queued
    );
    assert_eq!(sent, [first, second]);
    assert_eq!(db.drain_status().unwrap().uncertain, 1);
    assert_eq!(
        db.dispatch_one(|_| panic!("duplicate")).unwrap(),
        Dispatch::Idle
    );
}

#[test]
fn only_proven_non_submission_can_return_to_pending() {
    let now = Cell::new(100);
    let mut db = Store::open(":memory:", ["a", "b"], || now.get()).unwrap();
    let id = db.ask("a", "b", "hello", None).unwrap();
    assert_eq!(
        db.dispatch_one(|_| Submission::NotSubmitted).unwrap(),
        Dispatch::Deferred
    );
    assert_eq!(
        db.dispatch_one(|n| {
            assert_eq!(
                n,
                &Notice {
                    request_id: id.clone(),
                    kind: "ask".into(),
                    recipient: "b".into()
                }
            );
            Submission::Unknown
        })
        .unwrap(),
        Dispatch::Uncertain
    );
    assert!(
        !db.mark_queued(&Notice {
            request_id: id.clone(),
            kind: "ask".into(),
            recipient: "a".into()
        })
        .unwrap()
    );
    now.set(1900);
    assert_eq!(
        db.drain_status().unwrap(),
        Drain {
            uncertain: 1,
            ..Drain::default()
        }
    );
    assert!(db.ack("b", &id).is_err());
    assert_eq!(
        db.dispatch_one(|_| panic!("expired")).unwrap(),
        Dispatch::Idle
    );
}

#[test]
fn drain_checks_network_work_even_after_local_answer() {
    let mut a = Store::open(":memory:", ["a", "b"], || 100).unwrap();
    let mut b = Store::open(":memory:", ["a", "b"], || 100).unwrap();
    a.bind_pair("a", "b").unwrap();
    b.bind_pair("b", "a").unwrap();
    let id = a.ask("a", "b", "one", None).unwrap();
    let q = a.next_transfer().unwrap().unwrap();
    b.receive(&q).unwrap();
    b.reply("b", &id, "two").unwrap();
    assert_eq!(
        b.drain_status().unwrap(),
        Drain {
            outstanding_transfers: 1,
            ..Drain::default()
        }
    );
    let reply = b.next_transfer().unwrap().unwrap();
    a.receive(&reply).unwrap();
    b.acknowledge(&reply).unwrap();
    assert_eq!(b.drain_status().unwrap(), Drain::default());
    a.acknowledge(&q).unwrap();
    assert_eq!(
        a.drain_status().unwrap(),
        Drain {
            unread_replies: 1,
            ..Drain::default()
        }
    );
    a.result("a", &id).unwrap();
    assert_eq!(a.drain_status().unwrap(), Drain::default());
}

#[test]
fn bundled_rehearsal_is_standalone_and_accepts_no_live_config() {
    let dir = trial();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_un-agent-link"))
            .args(args)
            .current_dir(dir.path())
            .output()
            .unwrap()
    };
    let output = run(&["--rehearse"]);
    assert!(output.status.success(), "{output:?}");
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["final_phase"], "restored");
    assert_eq!(result["duplicates"], 0);
    assert_eq!(result["mock_submissions"], 4);
    assert_eq!(
        result["ingress"],
        serde_json::json!({"accepted":8,"blocked":8,"completed":8,"resumed":8})
    );
    assert_eq!(
        result["adapters"],
        serde_json::json!({"codex":2,"agentapi":2,"mcp":2,"claude_channel":2,"claude_prompt":2,"inbox":0,"muted":0})
    );
    assert_eq!(result["rollback_preserved"]["unanswered"], 2);
    assert_eq!(result["rollback_preserved"]["uncertain"], 1);
    assert!(!run(&["--rehearse", "extra"]).status.success());
    fs::write(
        dir.path().join("config"),
        r#"{"actor":"a","sessions":["a"]}"#,
    )
    .unwrap();
    assert!(!run(&["--config", "config", "--rehearse"]).status.success());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn scoped_workers_skip_other_mailboxes_in_both_directions() {
    let dir = trial();
    let mut db = open(dir.path());
    let first = db.ask("a", "b", "first", None).unwrap();
    let second = db.ask("b", "a", "second", None).unwrap();
    assert_eq!(
        db.dispatch_for("absent", |_| panic!()).unwrap(),
        Dispatch::Idle
    );
    for (owner, id) in [("a", &second), ("b", &first)] {
        let notice = db.claim_for(owner).unwrap().unwrap();
        assert_eq!((&notice.request_id, notice.kind.as_str()), (id, "ask"));
        assert!(db.claim_for(owner).unwrap().is_none());
    }
    for (owner, id) in [("a", &second), ("b", &first)] {
        db.reply(owner, id, "done").unwrap();
    }
    for (owner, id) in [("a", first), ("b", second)] {
        assert_eq!(
            db.dispatch_for(owner, |n| {
                assert_eq!(n.recipient, owner);
                assert_eq!(n.request_id, id);
                assert_eq!(n.kind, "reply");
                Submission::Unknown
            })
            .unwrap(),
            Dispatch::Uncertain
        );
        assert!(open(dir.path()).claim_for(owner).unwrap().is_none());
    }
    assert_eq!(db.drain_status().unwrap().uncertain, 2);
}
