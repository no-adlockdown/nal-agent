#[cfg(any(windows, test))]
use anyhow::Result;
#[cfg(any(windows, test))]
use anyhow::{ensure, Context};
#[cfg(any(windows, test))]
use rusqlite::Connection;
#[cfg(any(windows, test))]
use rusqlite::{params, OptionalExtension};
#[cfg(any(windows, test))]
use win_acl::{Contribution, Dacl, Sid};

#[cfg(any(windows, test))]
pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS acl_object(
        k BLOB PRIMARY KEY,identity BLOB NOT NULL,base BLOB NOT NULL,last BLOB NOT NULL,path TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS acl_contribution(k BLOB NOT NULL,grant_id TEXT NOT NULL,revision INTEGER NOT NULL,sid BLOB NOT NULL,
        flags INTEGER NOT NULL,mask INTEGER NOT NULL,PRIMARY KEY(k,grant_id,sid,flags));
        CREATE TABLE IF NOT EXISTS acl_mutation(k BLOB PRIMARY KEY,old BLOB NOT NULL,desired BLOB NOT NULL,state TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS acl_history(k BLOB NOT NULL,path TEXT NOT NULL,since INTEGER NOT NULL,until INTEGER,base BLOB NOT NULL,actual BLOB NOT NULL,grants BLOB NOT NULL); CREATE INDEX IF NOT EXISTS acl_history_birth ON acl_history(path,since); CREATE TABLE IF NOT EXISTS acl_expiry(grant_id TEXT PRIMARY KEY,deadline INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS acl_rollback(grant_id TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS acl_report(grant_id TEXT PRIMARY KEY,observed BLOB NOT NULL); CREATE TABLE IF NOT EXISTS acl_registry(grant_id TEXT PRIMARY KEY,raw BLOB NOT NULL,root BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS acl_exclusion(grant_id TEXT NOT NULL,path TEXT NOT NULL,reason TEXT NOT NULL,PRIMARY KEY(grant_id,path));")?;
    Ok(())
}

#[cfg(any(windows, test))]
pub fn open_ledger(state: &Connection, dir: &std::path::Path) -> Result<Connection> {
    state.execute_batch("CREATE TABLE IF NOT EXISTS ledger_identity(id INTEGER PRIMARY KEY CHECK(id=1),token BLOB NOT NULL)")?;
    let stored = state
        .query_row("SELECT token FROM ledger_identity WHERE id=1", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?;
    let path = dir.join("acl_ledger.sqlite");
    if stored.is_some() {
        ensure!(path.is_file(), "enrolled ACL ledger missing");
    }
    let db = Connection::open(path)?;
    db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS identity(id INTEGER PRIMARY KEY CHECK(id=1),token BLOB NOT NULL)")?;
    let token = db
        .query_row("SELECT token FROM identity WHERE id=1", [], |r| {
            r.get::<_, Vec<u8>>(0)
        })
        .optional()?;
    match (stored, token) {
        (Some(a), Some(b)) => ensure!(a == b && a.len() == 32, "ACL ledger identity mismatch"),
        (None, token) => {
            ensure!(
                crate::domain::min_domain(state)? == 1,
                "ACL ledger identity lost after transition"
            );
            let token = token.unwrap_or_else(|| rand::random::<[u8; 32]>().to_vec());
            db.execute("INSERT OR IGNORE INTO identity VALUES(1,?)", [&token])?;
            state.execute("INSERT INTO ledger_identity VALUES(1,?)", [&token])?;
        }
        _ => anyhow::bail!("ACL ledger identity missing"),
    }
    init(&db)?;
    Ok(db)
}

#[cfg(any(windows, test))]
fn contributions(db: &Connection, k: &[u8]) -> Result<Vec<Contribution>> {
    let mut stmt = db.prepare(
        "SELECT sid,flags,mask FROM acl_contribution WHERE k=? ORDER BY sid,flags,grant_id",
    )?;
    let rows = stmt.query_map([k], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get(1)?, r.get(2)?)))?;
    rows.map(|row| {
        let (sid, flags, mask) = row?;
        Ok(Contribution {
            sid: Sid::from_bytes(&sid)?,
            flags,
            mask,
        })
    })
    .collect()
}

#[cfg(any(windows, test))]
pub struct ObjectState<'a> {
    pub key: &'a [u8],
    pub identity: &'a [u8],
    pub dacl: &'a Dacl,
    pub path: &'a str,
}

/// Preserve an unrelated security writer's changes when every previously
/// applied management ACE still has a unique match against its baseline.
#[cfg(any(windows, test))]
pub fn rebase_for_revoke(db: &mut Connection, object: &ObjectState<'_>) -> Result<()> {
    let tx = db.transaction()?;
    let row=tx.query_row("SELECT o.identity,o.path,o.base,o.last,m.desired,m.state FROM acl_object o JOIN acl_mutation m USING(k) WHERE k=?",[object.key],
        |r|Ok((r.get::<_,Vec<u8>>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,Vec<u8>>(4)?,r.get::<_,String>(5)?))).optional()?;
    let Some((identity, path, base, last, desired, phase)) = row else {
        return Ok(());
    };
    let current = object.dacl.to_bytes()?;
    if current == last || phase == "Prepared" || last != desired {
        return Ok(());
    }
    ensure!(
        identity == object.identity && path == object.path,
        "changed ACL object identity"
    );
    let previous = contributions(&tx, object.key)?;
    let baseline = object
        .dacl
        .recompose(&Dacl::from_bytes(&base)?, &previous, &[])?;
    tx.execute(
        "UPDATE acl_object SET base=?,last=? WHERE k=?",
        params![baseline.to_bytes()?, current, object.key],
    )?;
    tx.execute(
        "UPDATE acl_mutation SET old=?,desired=?,state='Applied' WHERE k=?",
        params![current, current, object.key],
    )?;
    tx.commit()?;
    Ok(())
}

// Complete an interrupted mutation before planning any contribution changes.
// The caller supplies a fresh snapshot from the same pinned object after writing.
#[cfg(any(windows, test))]
pub fn resume(db: &mut Connection, object: &ObjectState<'_>) -> Result<Option<Dacl>> {
    let tx = db.transaction()?;
    let row:Option<(Vec<u8>,Vec<u8>,Vec<u8>,String,String)>=tx.query_row(
        "SELECT o.identity,m.old,m.desired,m.state,o.path FROM acl_object o JOIN acl_mutation m USING(k) WHERE k=?",
        [object.key],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let Some((identity, old, desired, phase, path)) = row else {
        return Ok(None);
    };
    let current = object.dacl.to_bytes()?;
    if object.identity != identity
        || path != object.path
        || phase == "Conflict"
        || (current != desired && (phase != "Prepared" || current != old))
    {
        tx.execute(
            "UPDATE acl_mutation SET state='Conflict' WHERE k=?",
            [object.key],
        )?;
        tx.commit()?;
        anyhow::bail!("ACL conflict: object identity, owner, control, path or DACL changed");
    }
    if phase == "Applied" && current == desired {
        return Ok(None);
    }
    if current == desired {
        tx.execute(
            "UPDATE acl_object SET last=? WHERE k=?",
            params![current, object.key],
        )?;
        tx.execute(
            "UPDATE acl_mutation SET state='Applied' WHERE k=?",
            [object.key],
        )?;
        tx.commit()?;
        Ok(None)
    } else {
        Ok(Some(Dacl::from_bytes(&desired)?))
    }
}

#[cfg(any(windows, test))]
pub fn prepare(
    db: &mut Connection,
    object: &ObjectState<'_>,
    grant: &str,
    revision: u64,
    aces: &[Contribution],
) -> Result<Dacl> {
    ensure!(
        resume(db, object)?.is_none(),
        "previous ACL mutation requires readback"
    );
    let tx = db.transaction()?;
    let old = object.dacl.to_bytes()?;
    tx.execute(
        "INSERT OR IGNORE INTO acl_object VALUES(?,?,?,?,?)",
        params![object.key, object.identity, old, old, object.path],
    )?;
    let (base, last, identity, path): (Vec<u8>, Vec<u8>, Vec<u8>, String) = tx.query_row(
        "SELECT base,last,identity,path FROM acl_object WHERE k=?",
        [object.key],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    ensure!(
        identity == object.identity && last == old && path == object.path,
        "ACL baseline changed"
    );
    let previous = contributions(&tx, object.key)?;
    tx.execute(
        "DELETE FROM acl_contribution WHERE k=? AND grant_id=?",
        params![object.key, grant],
    )?;
    for a in aces {
        tx.execute("INSERT INTO acl_contribution VALUES(?,?,?,?,?,?) ON CONFLICT(k,grant_id,sid,flags) DO UPDATE SET mask=mask|excluded.mask",
            params![object.key,grant,revision,a.sid.as_bytes(),a.flags,a.mask])?;
    }
    let next = contributions(&tx, object.key)?;
    #[cfg(windows)]
    if next != previous {
        crate::acl_birth::close(&tx, object.key)?;
    }
    let desired = object
        .dacl
        .recompose(&Dacl::from_bytes(&base)?, &previous, &next)?;
    tx.execute(
        "INSERT OR REPLACE INTO acl_mutation VALUES(?,?,?,'Prepared')",
        params![object.key, old, desired.to_bytes()?],
    )?;
    tx.commit()?;
    Ok(desired)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn external_group_allow_survives_revocation() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        init(&db)?;
        let base = Dacl::from_bytes(&[2, 0, 8, 0, 0, 0, 0, 0])?;
        let object = |dacl| ObjectState {
            key: b"k",
            identity: b"i",
            path: "p",
            dacl,
        };
        let ace = |sid| win_acl::Contribution {
            sid,
            flags: 0,
            mask: win_acl::READ,
        };
        let managed = prepare(
            &mut db,
            &object(&base),
            "grant",
            1,
            &[ace("S-1-5-21-1".parse()?)],
        )?;
        resume(&mut db, &object(&managed))?;
        let external = ace("S-1-5-21-2".parse()?);
        let edited = managed.recompose(&managed, &[], &[external])?;
        let state = ObjectState {
            key: b"k",
            identity: b"i",
            path: "p",
            dacl: &edited,
        };
        rebase_for_revoke(&mut db, &state)?;
        assert_eq!(
            prepare(&mut db, &state, "grant", 1, &[])?
                .allow_aces()
                .collect::<Vec<_>>(),
            vec![external]
        );
        Ok(())
    }
    #[test]
    fn missing_enrolled_ledger_stays_missing() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("nal-ledger-{}", rand::random::<u128>()));
        std::fs::create_dir(&dir)?;
        let state = Connection::open_in_memory()?;
        crate::store::init(&state)?;
        drop(open_ledger(&state, &dir)?);
        drop(open_ledger(&state, &dir)?);
        std::fs::remove_file(dir.join("acl_ledger.sqlite"))?;
        assert!(open_ledger(&state, &dir).is_err());
        std::fs::remove_dir(dir)?;
        Ok(())
    }
    #[test]
    fn t11_new_file_and_directory_inherit_only_descendant_mask() -> Result<()> {
        let empty = Dacl::from_bytes(&[2, 0, 8, 0, 0, 0, 0, 0])?;
        let sid = "S-1-5-21-12".parse()?;
        let mut aces = win_acl::grant_aces(
            win_acl::Scope::Tree,
            win_acl::Location::TargetDirectory,
            sid,
            win_acl::MODIFY,
        )?;
        aces.push(win_acl::owner_rights_baseline());
        let parent = empty.recompose(&empty, &[], &aces)?;
        for (dir, flags) in [(true, 19), (false, 16)] {
            let child = inherited_dacl(&parent, dir)?;
            let trustee: Vec<_> = child.allow_aces().filter(|a| a.sid == sid).collect();
            assert_eq!(trustee.len(), 1);
            assert_eq!(
                (trustee[0].flags, trustee[0].mask),
                (flags, win_acl::MODIFY)
            );
            assert_eq!(
                child
                    .allow_aces()
                    .filter(|a| a.sid == win_acl::OWNER_RIGHTS)
                    .count(),
                1
            );
        }
        Ok(())
    }
    #[test]
    fn t13_t14_resume_overlap_revoke_and_conflict() -> Result<()> {
        let mut db = Connection::open_in_memory()?;
        init(&db)?;
        let mut current = Dacl::from_bytes(&[2, 0, 8, 0, 0, 0, 0, 0])?;
        let original = current.clone();
        let sid = "S-1-5-21-123".parse()?;
        let obj = |dacl| ObjectState {
            key: b"key",
            identity: b"owner and birth",
            path: "root",
            dacl,
        };
        let add = |mask| {
            win_acl::grant_aces(
                win_acl::Scope::Tree,
                win_acl::Location::TargetDirectory,
                sid,
                mask,
            )
        };
        let desired = prepare(&mut db, &obj(&current), "a", 1, &add(win_acl::MODIFY)?)?;
        assert_eq!(resume(&mut db, &obj(&current))?, Some(desired.clone()));
        assert!(resume(&mut db, &obj(&desired))?.is_none());
        current = desired;
        let second = prepare(
            &mut db,
            &ObjectState {
                key: b"key",
                identity: b"owner and birth",
                path: "root",
                dacl: &current,
            },
            "b",
            1,
            &add(win_acl::READ)?,
        )?;
        let state = |d| ObjectState {
            key: b"key",
            identity: b"owner and birth",
            path: "root",
            dacl: d,
        };
        let kept = prepare(&mut db, &state(&second), "a", 1, &[])?;
        assert!(kept.allow_aces().all(|a| a.mask == win_acl::READ));
        let restored = prepare(
            &mut db,
            &ObjectState {
                key: b"key",
                identity: b"owner and birth",
                path: "root",
                dacl: &kept,
            },
            "b",
            1,
            &[],
        )?;
        assert_eq!(restored, original);
        assert!(resume(
            &mut db,
            &ObjectState {
                key: b"key",
                identity: b"changed",
                path: "root",
                dacl: &restored
            }
        )
        .is_err());
        assert_eq!(
            db.query_row("SELECT state FROM acl_mutation", [], |r| r
                .get::<_, String>(0))?,
            "Conflict"
        );
        Ok(())
    }
}

// Reproduce ordinary NTFS inheritance from the registered parent. Callback,
// object-specific, creator-substitution, and noncanonical ACLs need independent evidence.
#[cfg(any(windows, test))]
pub fn inherited_dacl(parent: &Dacl, directory: bool) -> Result<Dacl> {
    let input = parent.to_bytes()?;
    let mut out = input[..8].to_vec();
    let mut count = 0u16;
    let mut pos = 8;
    while pos < input.len() {
        let size = u16::from_le_bytes(input[pos + 2..pos + 4].try_into()?) as usize;
        ensure!(size >= 8 && pos + size <= input.len(), "invalid ACE");
        let ace = &input[pos..pos + size];
        let flags = ace[1];
        let mut inherited = if directory {
            flags & 3 != 0
        } else {
            flags & 1 != 0
        };
        if directory && flags & 2 == 0 && flags & 4 != 0 {
            inherited = false;
        }
        if inherited {
            ensure!(ace[0] <= 1 && flags & !31 == 0, "nonstandard inherited ACE");
            let mut projected = ace.to_vec();
            projected[1] = if directory {
                let propagation = if flags & 4 != 0 { 0 } else { flags & 3 };
                propagation | 16 | if flags & 2 == 0 { 8 } else { 0 }
            } else {
                16
            };
            // CREATOR OWNER and CREATOR GROUP are replaced when the OS creates a child.
            ensure!(
                ![
                    &[1u8, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0][..],
                    &[1u8, 1, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0]
                ]
                .contains(&&ace[8..]),
                "creator substitution requires owner evidence"
            );
            count = count.checked_add(1).context("too many ACEs")?;
            out.extend(projected);
        }
        pos += size;
    }
    let size = u16::try_from(out.len())?;
    out[2..4].copy_from_slice(&size.to_le_bytes());
    out[4..6].copy_from_slice(&count.to_le_bytes());
    Ok(Dacl::from_bytes(&out)?)
}
