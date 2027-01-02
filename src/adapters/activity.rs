//! Read only local turn boundaries. No transcript content enters a notification.
use anyhow::{Result, ensure};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(super) fn transcript(home: &Path, target: Uuid) -> Result<PathBuf> {
    let state = home.join("state_5.sqlite");
    ensure!(
        state.symlink_metadata()?.is_file(),
        "invalid profile database"
    );
    let db = Connection::open_with_flags(state, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(std::time::Duration::from_millis(100))?;
    let path: String = db.query_row(
        "SELECT rollout_path FROM threads WHERE id=? AND archived=0",
        [target.to_string()],
        |r| r.get(0),
    )?;
    let root = home.join("sessions").canonicalize()?;
    let path = fs::canonicalize(path)?;
    ensure!(
        root.starts_with(home)
            && path.starts_with(root)
            && path.to_string_lossy().ends_with(&format!("{target}.jsonl"))
            && path.is_file(),
        "unexpected transcript"
    );
    Ok(path)
}

pub(super) fn idle(home: &Path, target: Uuid) -> Result<bool> {
    // Older adapters may not provide a turn journal at all.
    if !home.join("state_5.sqlite").try_exists()? {
        return Ok(true);
    }
    let mut f = fs::File::open(transcript(home, target)?)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(256 * 1024);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    (&mut f).take(len - start).read_to_end(&mut buf)?;
    if f.metadata()?.len() != len || !buf.ends_with(b"\n") {
        return Ok(false);
    }
    // Don't interpret fragments of a large event at the read boundary.
    let mut lines = buf.split(|b| *b == b'\n');
    if start != 0 {
        lines.next();
    }
    for line in lines.rev().filter(|l| !l.is_empty()) {
        let event: serde_json::Value = serde_json::from_slice(line)?;
        if event["type"] != "event_msg" {
            continue;
        }
        match event["payload"]["type"].as_str() {
            Some("task_complete" | "turn_aborted") => return Ok(true),
            Some("task_started" | "user_message") => return Ok(false),
            _ => {}
        }
    }
    Ok(false)
}

#[test]
fn only_complete_local_turn_boundaries_release_replies() {
    let dir = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let home = dir.path().canonicalize().unwrap();
    let target = Uuid::from_u128(42);
    assert!(idle(&home, target).unwrap()); // profile without a journal
    let db = Connection::open(home.join("state_5.sqlite")).unwrap();
    db.execute_batch("CREATE TABLE threads(id, rollout_path, archived)")
        .unwrap();
    let sessions = home.join("sessions");
    fs::create_dir(&sessions).unwrap();
    let file = sessions.join(format!("{target}.jsonl"));
    db.execute(
        "INSERT INTO threads VALUES(?,?,0)",
        (target.to_string(), file.to_str().unwrap()),
    )
    .unwrap();
    let event = |kind: &str| {
        format!(
            "{}\n",
            serde_json::json!({"type":"event_msg","payload":{"type":kind}})
        )
    };
    let started = event("task_complete") + &event("task_started");
    fs::write(&file, &started).unwrap();
    assert!(!idle(&home, target).unwrap());
    fs::write(&file, started.clone() + &event("turn_aborted")).unwrap();
    assert!(idle(&home, target).unwrap());
    fs::write(&file, event("task_complete") + "{").unwrap();
    assert!(!idle(&home, target).unwrap());
    fs::write(
        &file,
        started + &event("task_complete") + &event("token_count"),
    )
    .unwrap();
    assert!(idle(&home, target).unwrap());
    db.execute("UPDATE threads SET archived=1", []).unwrap();
    assert!(idle(&home, target).is_err());
    let outside = home.join(format!("{target}.jsonl"));
    fs::rename(&file, &outside).unwrap();
    db.execute(
        "UPDATE threads SET archived=0,rollout_path=?",
        [outside.to_str().unwrap()],
    )
    .unwrap();
    assert!(idle(&home, target).is_err());
}
