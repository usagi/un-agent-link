//! Accept only the frozen prototype schema or a database tagged by this build family.
use super::{Result, StoreError};
use rusqlite::{Connection, OpenFlags};
use std::{collections::BTreeMap, path::Path};

pub const VERSION: i64 = 3;
const APPLICATION: i64 = 0x55414c31;
const GATE: &str = include_str!("v3.sql");
const SETTINGS: &str = include_str!("v2.sql");
const BASE: &str = include_str!("../schema.sql");
const ROUTES: &str = include_str!("routes.sql");
const UPGRADE: &str = include_str!("v1.sql");

fn objects(db: &Connection) -> Result<BTreeMap<String, String>> {
    Ok(db
        .prepare("SELECT name,sql FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*'")?
        .query_map([], |r| {
            let name: String = r.get(0)?;
            let sql: String = r.get(1)?;
            Ok((name, sql.replace("\r\n", "\n")))
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn inspect(db: &Connection) -> Result<i64> {
    let id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
    let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
    if (id, version) != (0, 0) && (id != APPLICATION || !(1..=VERSION).contains(&version)) {
        return Err(StoreError::Incompatible);
    }
    let actual = objects(db)?;
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(BASE)?;
    if version >= 1 {
        reference.execute_batch(UPGRADE)?;
    }
    if version >= 2 {
        reference.execute_batch(SETTINGS)?;
    }
    if version >= 3 {
        reference.execute_batch(GATE)?;
    }
    if version >= 1 || actual.contains_key("binding") {
        reference.execute_batch(ROUTES)?;
    }
    if actual != objects(&reference)? {
        return Err(StoreError::Incompatible);
    }
    Ok(version)
}

fn integrity(db: &Connection) -> Result<()> {
    if db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? != "ok"
        || db.prepare("PRAGMA foreign_key_check")?.exists([])?
    {
        return Err(StoreError::Corrupt);
    }
    Ok(())
}

pub(super) fn check_journal(db: &Connection) -> Result<()> {
    if inspect(db)? != VERSION {
        return Err(StoreError::Incompatible);
    }
    integrity(db)
}

pub fn check(path: &Path) -> Result<i64> {
    let mut db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let tx = db.transaction()?;
    let version = inspect(&tx)?;
    integrity(&tx)?;
    Ok(version)
}

// Caller holds BEGIN IMMEDIATE across validation, migration and version stamping.
pub(super) fn initialize(db: &Connection) -> Result<()> {
    if objects(db)?.is_empty() {
        let id: i64 = db.pragma_query_value(None, "application_id", |r| r.get(0))?;
        let version: i64 = db.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if (id, version) != (0, 0) {
            return Err(StoreError::Incompatible);
        }
        db.execute_batch(BASE)?;
    }
    let version = inspect(db)?;
    if version < VERSION {
        integrity(db)?;
        if version == 0 {
            db.execute_batch(UPGRADE)?;
            db.execute_batch(ROUTES)?;
            db.pragma_update(None, "application_id", APPLICATION)?;
        }
        if version < 2 {
            db.execute_batch(SETTINGS)?;
        }
        db.execute_batch(GATE)?;
        db.pragma_update(None, "user_version", VERSION)?;
        inspect(db)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_schema(eol: &str) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        for batch in [BASE, UPGRADE, ROUTES, SETTINGS, GATE] {
            let sql = batch.replace("\r\n", "\n").replace('\n', eol);
            db.execute_batch(&sql).unwrap();
        }
        db.pragma_update(None, "application_id", APPLICATION)
            .unwrap();
        db.pragma_update(None, "user_version", VERSION).unwrap();
        db
    }

    #[test]
    fn inspect_accepts_lf_and_crlf_schemas_and_rejects_real_mismatch() {
        let lf = build_schema("\n");
        assert_eq!(inspect(&lf).unwrap(), VERSION);

        let crlf = build_schema("\r\n");
        assert_eq!(inspect(&crlf).unwrap(), VERSION);

        let bad = build_schema("\n");
        bad.execute_batch("CREATE TABLE unexpected_extra (id INTEGER PRIMARY KEY);")
            .unwrap();
        assert!(matches!(inspect(&bad), Err(StoreError::Incompatible)));
    }
}
