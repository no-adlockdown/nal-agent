use super::*;
use crate::acl::inherited_dacl;
use rusqlite::OptionalExtension;
use serde_json::Value;
use std::time::{SystemTime, UNIX_EPOCH};
use win_acl::{Contribution, Dacl, Sid};

fn filetime() -> Result<i64> {
    Ok(
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() / 100)?
            + 116444736000000000,
    )
}
pub fn close(db: &Connection, k: &[u8]) -> Result<()> {
    db.execute(
        "UPDATE acl_history SET until=? WHERE k=? AND until IS NULL",
        params![filetime()?, k],
    )?;
    Ok(())
}
pub fn record(db: &Connection, k: &[u8], since: Option<i64>) -> Result<()> {
    let active: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM acl_history WHERE k=? AND until IS NULL)",
        [k],
        |r| r.get(0),
    )?;
    if active {
        return Ok(());
    }
    let grants = db
        .prepare("SELECT grant_id,revision,sid,flags,mask FROM acl_contribution WHERE k=?")?
        .query_map([k], |r| {
            Ok(serde_json::json!([
                r.get::<_, String>(0)?,
                r.get::<_, u64>(1)?,
                hex::encode(r.get::<_, Vec<u8>>(2)?),
                r.get::<_, u8>(3)?,
                r.get::<_, u32>(4)?
            ]))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    db.execute("INSERT INTO acl_history(k,path,since,base,actual,grants) SELECT k,path,?,base,last,? FROM acl_object WHERE k=?",params![since.unwrap_or(filetime()?),serde_json::to_vec(&grants)?,k])?;
    Ok(())
}
pub fn adopt(
    db: &mut Connection,
    k: &[u8],
    identity: &[u8],
    path: &Path,
    s: &win_acl::Snapshot,
) -> Result<bool> {
    let parent = path
        .parent()
        .and_then(Path::to_str)
        .context("missing parent")?;
    let birth = i64::try_from(s.identity.creation_filetime)?;
    type History = (Vec<u8>, Vec<u8>, Vec<u8>);
    let history:Option<History>=db.query_row("SELECT base,actual,grants FROM acl_history WHERE path=? AND since<? AND (until IS NULL OR until>?) ORDER BY since DESC LIMIT 1",params![parent,birth,birth],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
    let Some((base, actual, grants)) = history else {
        return Ok(false);
    };
    let directory = s.identity.is_directory;
    ensure!(
        s.has_auto_inherited_dacl()
            && !s.is_protected()
            && inherited_dacl(&Dacl::from_bytes(&actual)?, directory)? == s.dacl,
        "child DACL provenance mismatch"
    );
    let base = inherited_dacl(&Dacl::from_bytes(&base)?, directory)?;
    let mut all = Vec::new();
    let tx = db.transaction()?;
    tx.execute(
        "INSERT INTO acl_object VALUES(?,?,?,?,?)",
        params![
            k,
            identity,
            base.to_bytes()?,
            s.dacl.to_bytes()?,
            path.to_str().context("invalid path")?
        ],
    )?;
    for row in serde_json::from_slice::<Vec<Value>>(&grants)? {
        let id = row[0].as_str().context("invalid grant")?;
        let revision = row[1].as_u64().context("invalid revision")?;
        let sid = Sid::from_bytes(&hex::decode(row[2].as_str().context("invalid SID")?)?)?;
        let flags = u8::try_from(row[3].as_u64().context("invalid flags")?)?;
        if (directory && flags & 2 == 0) || (!directory && flags & 1 == 0) {
            continue;
        }
        let flags = 16 | if directory { flags & 3 } else { 0 };
        let mask = u32::try_from(row[4].as_u64().context("invalid mask")?)?;
        tx.execute("INSERT INTO acl_contribution VALUES(?,?,?,?,?,?) ON CONFLICT(k,grant_id,sid,flags) DO UPDATE SET mask=mask|excluded.mask",params![k,id,revision,sid.as_bytes(),flags,mask])?;
        all.push(Contribution { sid, flags, mask });
    }
    ensure!(
        s.dacl.recompose(&base, &all, &[])? == base,
        "ambiguous inherited contribution"
    );
    // A directory may have created children between its birth and first scan.
    if directory {
        record(&tx, k, Some(birth))?;
    }
    tx.commit()?;
    Ok(true)
}
