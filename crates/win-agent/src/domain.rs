#[cfg(any(windows, test))]
use anyhow::Context;
use anyhow::{ensure, Result};
#[cfg(any(windows, test))]
use common_crypto::{BundleFloor, BundleTarget, Disposition, Phase, Trust};
#[cfg(any(windows, test))]
use common_proto::m2::BundleV2;
use rusqlite::Connection;
#[cfg(any(windows, test))]
use rusqlite::{params, TransactionBehavior};

pub fn init(db: &Connection) -> Result<()> {
    // Create the floor exactly once. A missing singleton in an existing
    // database is corruption, never an invitation to re-enroll at domain 1.
    if db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? == 0 {
        let tx = db.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE domain_state(
            id INTEGER PRIMARY KEY CHECK(id=1),
            min_domain INTEGER NOT NULL CHECK(min_domain IN (1,2)),
            generation INTEGER NOT NULL, highest INTEGER NOT NULL,
            active INTEGER NOT NULL, phase TEXT NOT NULL,
            digest BLOB NOT NULL CHECK(length(digest)=32), envelope BLOB NOT NULL);
            INSERT INTO domain_state VALUES(1,1,1,0,0,'Applied',zeroblob(32),x'');
            PRAGMA user_version=1;",
        )?;
        tx.commit()?;
    }
    ensure!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))? == 1,
        "unsupported state schema"
    );
    min_domain(db)?;
    db.execute_batch("CREATE TRIGGER IF NOT EXISTS forbid_legacy_policy_insert BEFORE INSERT ON policy
        WHEN (SELECT min_domain FROM domain_state WHERE id=1)=2 BEGIN SELECT RAISE(ABORT,'legacy domain closed'); END;
        CREATE TRIGGER IF NOT EXISTS forbid_legacy_policy_update BEFORE UPDATE ON policy
        WHEN (SELECT min_domain FROM domain_state WHERE id=1)=2 BEGIN SELECT RAISE(ABORT,'legacy domain closed'); END;")?;
    Ok(())
}

pub fn min_domain(db: &Connection) -> Result<u32> {
    Ok(
        db.query_row("SELECT min_domain FROM domain_state WHERE id=1", [], |r| {
            r.get(0)
        })?,
    )
}

#[cfg(any(windows, test))]
pub fn prepare(
    db: &mut Connection,
    trust: &Trust<'_>,
    target: &BundleTarget<'_>,
    raw: &[u8],
) -> Result<(BundleV2, Disposition)> {
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (mut highest, domain, digest, phase, generation): (u64, u32, Vec<u8>, String, u64) = tx
        .query_row(
            "SELECT highest,min_domain,digest,phase,generation FROM domain_state WHERE id=1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
    ensure!(generation == target.generation, "generation mismatch");
    if domain == 1 {
        highest = highest.max(crate::store::version(&tx)?);
    }
    let floor = BundleFloor {
        highest_seen: highest,
        min_domain: domain,
        digest: digest
            .as_slice()
            .try_into()
            .context("invalid floor digest")?,
        phase: match phase.as_str() {
            "Prepared" => Phase::Prepared,
            "Applying" => Phase::Applying,
            "Applied" | "Recovered" => Phase::Applied,
            _ => anyhow::bail!("invalid floor phase"),
        },
    };
    let (v, disposition) = common_crypto::verify_bundle_v2(raw, trust, target, &floor)?;
    if disposition == Disposition::Prepare {
        tx.execute("DELETE FROM policy WHERE id=1", [])?;
        tx.execute("UPDATE domain_state SET min_domain=2,highest=?,digest=?,phase='Prepared',envelope=? WHERE id=1",
            params![v.payload.version,v.raw_envelope_digest,raw])?;
    }
    tx.commit()?;
    Ok((v.payload, disposition))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t02_reopen_resume_equivocation_and_duplicate_ack() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("nal-floor-{}.sqlite", rand::random::<u128>()));
        let raw = include_bytes!("../fixtures/bundle-v2.bin");
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]).verifying_key();
        let trust = Trust {
            roots: &[key],
            revoked_key_ids: &[],
            trusted_unix_seconds: 10,
        };
        let target = BundleTarget {
            host: "host",
            group: "lab",
            features: &[1],
            generation: 1,
        };
        let mut db = Connection::open(&path)?;
        crate::store::init(&db)?;
        assert_eq!(
            prepare(&mut db, &trust, &target, raw)?.1,
            Disposition::Prepare
        );
        drop(db);
        let mut db = Connection::open(&path)?;
        crate::store::init(&db)?;
        assert_eq!(min_domain(&db)?, 2);
        assert!(db
            .execute("INSERT INTO policy VALUES(1,10,x'00',1)", [])
            .is_err());
        assert_eq!(
            prepare(&mut db, &trust, &target, raw)?.1,
            Disposition::Resume
        );
        let mut changed = raw.to_vec();
        changed.extend([0x78, 1]);
        assert!(prepare(&mut db, &trust, &target, &changed).is_err());
        db.execute("UPDATE domain_state SET active=highest,phase='Applied'", [])?;
        assert_eq!(
            prepare(&mut db, &trust, &target, raw)?.1,
            Disposition::Acknowledge
        );
        db.execute("UPDATE domain_state SET highest=8", [])?;
        assert!(prepare(&mut db, &trust, &target, raw).is_err());
        let legacy = common_proto::SignedEnvelope::default();
        assert!(crate::store::stage(&mut db, &legacy, &key, "lab", 10).is_err());
        db.execute("DELETE FROM domain_state", [])?;
        assert!(crate::store::init(&db).is_err());
        drop(db);
        std::fs::remove_file(path)?;
        Ok(())
    }
}
