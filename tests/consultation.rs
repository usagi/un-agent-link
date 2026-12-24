use std::cell::Cell;
use std::sync::Barrier;
use std::thread;
use std::time::Duration;
use un_agent_link::{Error, Relay};

fn relay() -> Relay<impl Fn() -> Duration> {
    Relay::new(["a", "b", "c"], || Duration::ZERO)
}

#[test]
fn round_trip_preserves_unicode_and_pending_order() {
    let r = relay();
    let text = "相談「テスト」\n行2 $() \"引用\"";
    let first = r.ask("a", "b", text).unwrap();
    let second = r.ask("c", "b", "次").unwrap();
    assert_eq!(r.result("a", first), Ok(None));
    let inbox = r.inbox("b").unwrap();
    assert_eq!(inbox.len(), 2);
    assert_eq!(inbox[0].id, first);
    assert_eq!(inbox[0].sender, "a");
    assert_eq!(inbox[0].body, text);
    assert_eq!(inbox[1].id, second);
    assert_eq!(r.inbox("b").unwrap(), inbox);
    r.reply("b", first, "受信した\r\n").unwrap();
    assert_eq!(r.reply("b", first, "二重"), Err(Error::AlreadyAnswered));
    assert_eq!(r.result("a", first), Ok(Some("受信した".into())));
    assert_eq!(r.inbox("b").unwrap(), inbox[1..]);
    let reverse = r.ask("b", "a", "逆向き").unwrap();
    assert_eq!(r.inbox("a").unwrap()[0].id, reverse);
}

#[test]
fn session_and_ownership_checks() {
    let r = relay();
    assert_eq!(r.ask("a", "a", "x"), Err(Error::SelfAddressed));
    assert_eq!(r.ask("a", "unknown", "x"), Err(Error::UnknownSession));
    assert_eq!(r.ask("unknown", "b", "x"), Err(Error::UnknownSession));
    let id = r.ask("a", "b", "x").unwrap();
    for actor in ["a", "c"] {
        assert!(r.inbox(actor).unwrap().is_empty());
        assert_eq!(r.reply(actor, id, "x"), Err(Error::Unavailable));
    }
    r.reply("b", id, "answer").unwrap();
    for actor in ["b", "c"] {
        assert_eq!(r.result(actor, id), Err(Error::Unavailable));
    }
}

#[test]
fn body_limits_count_unicode_scalars_after_trimming() {
    let r = relay();
    let full = "🐇".repeat(4096);
    let id = r.ask("a", "b", &full).unwrap();
    for invalid in [" \n\t", &"字".repeat(4097)] {
        assert_eq!(r.ask("a", "b", invalid), Err(Error::InvalidBody));
        assert_eq!(r.reply("b", id, invalid), Err(Error::InvalidBody));
    }
    r.reply("b", id, &format!(" {full}\r\n")).unwrap();
    assert_eq!(r.result("a", id), Ok(Some(full)));
}

#[test]
fn deadline_excludes_pending_and_answered_requests() {
    let start = Duration::from_secs(100);
    let clock = Cell::new(start);
    let r = Relay::new(["a", "b"], || clock.get());
    let pending = r.ask("a", "b", "pending").unwrap();
    let answered = r.ask("a", "b", "answered").unwrap();
    let deadline = start + Duration::from_secs(1800);
    clock.set(deadline - Duration::from_nanos(1));
    r.reply("b", answered, "yes").unwrap();
    assert_eq!(r.result("a", answered), Ok(Some("yes".into())));
    assert_eq!(r.inbox("b").unwrap()[0].id, pending);
    for time in [deadline, deadline + Duration::from_secs(1)] {
        clock.set(time);
        assert!(r.inbox("b").unwrap().is_empty());
        assert_eq!(r.reply("b", pending, "late"), Err(Error::Unavailable));
        assert_eq!(r.result("a", pending), Err(Error::Unavailable));
        assert_eq!(r.result("a", answered), Err(Error::Unavailable));
    }
}

#[test]
fn concurrent_replies_commit_only_the_winner() {
    let r = relay();
    let id = r.ask("a", "b", "choose").unwrap();
    let start = Barrier::new(2);
    let attempt = |text| {
        start.wait();
        r.reply("b", id, text)
    };
    let results = thread::scope(|scope| {
        let left = scope.spawn(|| attempt("left"));
        let right = scope.spawn(|| attempt("right"));
        (left.join().unwrap(), right.join().unwrap())
    });
    let winner = match results {
        (Ok(()), Err(Error::AlreadyAnswered)) => "left",
        (Err(Error::AlreadyAnswered), Ok(())) => "right",
        other => panic!("unexpected replies {other:?}"),
    };
    assert_eq!(r.result("a", id), Ok(Some(winner.into())));
}
