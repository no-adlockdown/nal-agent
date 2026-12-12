use anyhow::{ensure, Context, Result};
use common_crypto::{verify_bundle, Trust};
use common_proto::{Bundle, SignedEnvelope};
use ed25519_dalek::VerifyingKey;
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};
pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("PRAGMA synchronous=FULL;
    CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),host TEXT NOT NULL, endpoint TEXT NOT NULL,ca BLOB NOT NULL,root BLOB NOT NULL,cert BLOB NOT NULL,key BLOB NOT NULL,grp TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS policy(id INTEGER PRIMARY KEY CHECK(id=1), version INTEGER NOT NULL, envelope BLOB NOT NULL, applied INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS deployment(id INTEGER PRIMARY KEY CHECK(id=1),highest INTEGER NOT NULL);
    INSERT OR IGNORE INTO deployment VALUES(1,0);
    CREATE TABLE IF NOT EXISTS clock(id INTEGER PRIMARY KEY CHECK(id=1),stamp INTEGER NOT NULL);")?;
    db.execute_batch("CREATE TABLE IF NOT EXISTS apply_observed(version INTEGER PRIMARY KEY,observed BLOB NOT NULL);
    CREATE TABLE IF NOT EXISTS apply_error(version INTEGER PRIMARY KEY,error TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS recovery_receipt(version INTEGER PRIMARY KEY,digest BLOB NOT NULL,phase TEXT NOT NULL);")?;
    super::domain::init(db)?;
    super::security_state::init(db)?;
    win_telemetry::init(db)
}
pub fn clock(db: &Connection, now: i64) -> Result<i64> {
    db.execute("INSERT INTO clock VALUES(1,?) ON CONFLICT(id) DO UPDATE SET stamp=max(stamp,excluded.stamp)",[now])?;
    let floor: i64 = db.query_row("SELECT stamp FROM clock", [], |r| r.get(0))?;
    ensure!(now >= floor, "clock behind trusted high-water mark");
    Ok(floor)
}
pub fn version(db: &Connection) -> Result<u64> {
    Ok(db
        .query_row(
            "SELECT max(highest,coalesce((SELECT version FROM policy),0)) FROM deployment",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
fn verify(
    db: &Connection,
    env: &SignedEnvelope,
    key: &VerifyingKey,
    group: &str,
    time: i64,
    highest: u64,
) -> Result<Bundle> {
    Ok(verify_bundle(
        env,
        &Trust {
            roots: std::slice::from_ref(key),
            revoked_key_ids: &super::security_state::key_ids(db)?,
            trusted_unix_seconds: time,
        },
        group,
        highest,
    )?)
}
pub fn stage(
    db: &mut Connection,
    env: &SignedEnvelope,
    key: &VerifyingKey,
    group: &str,
    now: i64,
) -> Result<()> {
    let tx = db.transaction()?;
    ensure!(super::domain::min_domain(&tx)? == 1, "legacy domain closed");
    let bundle = verify(&tx, env, key, group, now, version(&tx)?)?;
    tx.execute(
        "INSERT OR REPLACE INTO policy VALUES(1,?,?,0)",
        params![bundle.version, env.encode_to_vec()],
    )?;
    tx.commit()?;
    Ok(())
}
pub fn cached(
    db: &Connection,
    key: &VerifyingKey,
    group: &str,
    now: i64,
) -> Result<(Bundle, Vec<u8>, bool)> {
    ensure!(super::domain::min_domain(db)? == 1, "legacy domain closed");
    let (v, raw, applied): (u64, Vec<u8>, bool) = db
        .query_row("SELECT version,envelope,applied FROM policy", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .context("no cached policy")?;
    let env = SignedEnvelope::decode(raw.as_slice())?;
    let b = verify(db, &env, key, group, now, 0)?;
    ensure!(
        b.version == v && v == version(db)?,
        "policy version mismatch"
    );
    Ok((b, raw, applied))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn untrusted_or_damaged_cache_cannot_authorize() {
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let other = ed25519_dalek::SigningKey::from_bytes(&[2; 32]).verifying_key();
        let env = SignedEnvelope::decode(&include_bytes!("../fixtures/valid.bin")[..]).unwrap();
        assert!(stage(&mut db, &env, &other, "lab", 150).is_err());
        assert_eq!(version(&db).unwrap(), 0);
        stage(&mut db, &env, &key, "lab", 150).unwrap();
        db.execute("UPDATE deployment SET highest=8", []).unwrap();
        assert!(cached(&db, &key, "lab", 150).is_err());
        db.execute("UPDATE deployment SET highest=7", []).unwrap();
        let mut damaged = env;
        damaged.signature[0] ^= 1;
        db.execute("UPDATE policy SET envelope=?", [damaged.encode_to_vec()])
            .unwrap();
        assert!(cached(&db, &key, "lab", 150).is_err());
    }
    #[test]
    fn rejects_replay_and_expiry() {
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let env = SignedEnvelope::decode(&include_bytes!("../fixtures/valid.bin")[..]).unwrap();
        stage(&mut db, &env, &key, "lab", 150).unwrap();
        assert!(stage(&mut db, &env, &key, "lab", 150).is_err());
        assert_eq!(version(&db).unwrap(), 7);
        assert!(cached(&db, &key, "lab", 150).is_ok());
        assert!(cached(&db, &key, "lab", 201).is_err());
        assert!(cached(&db, &key, "other", 150).is_err());
        clock(&db, 200).unwrap();
        assert!(clock(&db, 199).is_err());
    }
}
