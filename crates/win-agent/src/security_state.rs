use anyhow::{ensure, Result};
use common_crypto::{verify_revocation_set, Trust};
use common_proto::m2::SignedRevocationSet;
use ed25519_dalek::VerifyingKey;
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension};

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS revocations(
        id INTEGER PRIMARY KEY CHECK(id=1), epoch BLOB NOT NULL CHECK(length(epoch)=8), digest BLOB NOT NULL CHECK(length(digest)=32),
        signed BLOB NOT NULL, key_ids TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS acl_report_cursor(id INTEGER PRIMARY KEY CHECK(id=1), grant_id TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS grant_ack(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS recovery_arm(nonce BLOB PRIMARY KEY NOT NULL CHECK(length(nonce)=32),
            bundle_digest BLOB UNIQUE NOT NULL CHECK(length(bundle_digest)=32), claimed INTEGER NOT NULL DEFAULT 0);")?;
    Ok(())
}

pub fn key_ids(db: &Connection) -> Result<Vec<String>> {
    let ids: Option<String> = db
        .query_row("SELECT key_ids FROM revocations WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(match ids {
        Some(s) => serde_json::from_str(&s)?,
        None => Vec::new(),
    })
}

pub fn latest(db: &Connection) -> Result<Option<SignedRevocationSet>> {
    let bytes: Option<Vec<u8>> = db
        .query_row("SELECT signed FROM revocations WHERE id=1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(bytes
        .map(|b| SignedRevocationSet::decode(b.as_slice()))
        .transpose()?)
}

pub fn accept(
    db: &mut Connection,
    root: &VerifyingKey,
    now: i64,
    signed: &SignedRevocationSet,
) -> Result<()> {
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let pin: Option<(u64, [u8; 32])> = tx
        .query_row("SELECT epoch,digest FROM revocations WHERE id=1", [], |r| {
            Ok((u64::from_be_bytes(r.get(0)?), r.get(1)?))
        })
        .optional()?;
    let verified = verify_revocation_set(
        root,
        &signed.raw_payload,
        &signed.signature,
        now.try_into()?,
        pin.map_or(0, |p| p.0),
        pin.as_ref().map(|p| &p.1),
    )?;
    if pin == Some((verified.epoch(), verified.digest())) {
        return Ok(());
    }
    let ids = verified.merged_key_ids(&Trust {
        roots: std::slice::from_ref(root),
        revoked_key_ids: &[],
        trusted_unix_seconds: now,
    });
    tx.execute(
        "INSERT OR REPLACE INTO revocations VALUES(1,?,?,?,?)",
        params![
            verified.epoch().to_be_bytes(),
            verified.digest(),
            signed.encode_to_vec(),
            serde_json::to_string(&ids)?
        ],
    )?;
    tx.commit()?;
    Ok(())
}

pub fn arm(db: &Connection, digest: &[u8], nonce: &[u8]) -> Result<()> {
    ensure!(
        nonce.len() == 32 && nonce != [0; 32],
        "invalid recovery arm nonce"
    );
    db.execute(
        "INSERT INTO recovery_arm(nonce,bundle_digest) VALUES(?,?) ON CONFLICT(nonce) DO NOTHING",
        params![nonce, digest],
    )?;
    ensure!(
        db.query_row(
            "SELECT bundle_digest=? AND claimed=0 FROM recovery_arm WHERE nonce=?",
            params![digest, nonce],
            |r| r.get::<_, bool>(0)
        )?,
        "reused recovery nonce"
    );
    Ok(())
}
