use super::*;
use crate::acl::{self, ObjectState};
use common_proto::m2::{AclRule, BundleV2, ManagedRoot};
use prost::Message;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    io,
};
use win_acl::{Dacl, Location, ManagedObject, Object, PinnedPath, Scope};

fn path_text(p: &Path) -> Result<&str> {
    p.to_str().context("non-Unicode ACL path")
}
fn key(id: win_acl::Identity) -> Vec<u8> {
    [id.volume.to_le_bytes().as_slice(), id.file_id.as_slice()].concat()
}

fn mutate(
    db: &mut Connection,
    obj: &Object<'_>,
    rule: &AclRule,
    scope: Scope,
    location: Location,
    remove: bool,
) -> Result<()> {
    let initial = obj.snapshot()?;
    let k = key(initial.identity);
    let path = path_text(obj.path())?;
    let identity = [
        &initial.identity.creation_filetime.to_le_bytes()[..],
        initial.owner.as_bytes(),
        initial.group.as_bytes(),
        &initial.control.to_le_bytes(),
    ]
    .concat();
    let snapshot = |dacl| ObjectState {
        key: &k,
        identity: &identity,
        dacl,
        path,
    };
    // The protected registration attests exclusive security writers and controlled links and moves.
    // PinnedPath verifies each path component, link count, birth and object ID before this call.
    let write = |before: &win_acl::Snapshot, desired: &Dacl| -> Result<win_acl::Snapshot> {
        let authority = unsafe { ManagedObject::attest(before.identity) };
        Ok(obj.write_dacl(authority, before, desired)?)
    };
    if remove {
        acl::rebase_for_revoke(db, &snapshot(&initial.dacl))?;
    }
    let resumed = if let Some(desired) = acl::resume(db, &snapshot(&initial.dacl))? {
        let actual = write(&initial, &desired)?;
        ensure!(
            acl::resume(
                db,
                &ObjectState {
                    key: &k,
                    identity: &identity,
                    dacl: &actual.dacl,
                    path
                }
            )?
            .is_none(),
            "ACL readback failed"
        );
        actual
    } else {
        initial.clone()
    };
    let sid = rule.trustee_sid.parse()?;
    let inherited = resumed
        .dacl
        .allow_aces()
        .any(|a| a.sid == sid && a.flags & win_acl::INHERITED != 0 && a.mask & rule.mask != 0);
    let known: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM acl_object WHERE k=?)",
        [&k],
        |r| r.get(0),
    )?;
    let known = if !known && inherited {
        ensure!(
            crate::acl_birth::adopt(db, &k, &identity, obj.path(), &resumed)?,
            "unproven inherited ACE provenance"
        );
        true
    } else {
        known
    };
    if remove && !known {
        return Ok(());
    }
    let mut aces = if remove {
        Vec::new()
    } else {
        win_acl::grant_aces(scope, location, sid, rule.mask)?
    };
    let existing_inherited: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM acl_contribution WHERE k=? AND grant_id=? AND flags&16!=0)",
        params![k, rule.rule_id],
        |r| r.get(0),
    )?;
    if existing_inherited {
        for ace in &mut aces {
            ace.flags |= 16;
        }
    }
    let state = ObjectState {
        key: &k,
        identity: &identity,
        dacl: &resumed.dacl,
        path,
    };
    let desired = acl::prepare(db, &state, &rule.rule_id, rule.revision, &aces)?;
    let actual = write(&resumed, &desired)?;
    ensure!(
        acl::resume(
            db,
            &ObjectState {
                key: &k,
                identity: &identity,
                dacl: &actual.dacl,
                path
            }
        )?
        .is_none(),
        "missing ACL commit"
    );
    if resumed.identity.is_directory {
        crate::acl_birth::record(db, &k, None)?;
    }
    Ok(())
}

fn scan_rule(local: &mut Local, root: &ManagedRoot, rule: &AclRule, remove: bool) -> Result<Value> {
    let protected = vec![
        local.dir.parent().context("state parent")?.to_owned(),
        std::env::current_exe()?
            .parent()
            .context("install path")?
            .to_owned(),
    ];
    let pin = PinnedPath::open(Path::new(&root.path), &protected)?;
    let root_id = pin.target().identity();
    ensure!(
        root_id.is_directory
            && root_id.volume == root.volume
            && root_id.file_id.as_slice() == root.file_id,
        "registered root changed"
    );
    let registration: Value = serde_json::from_slice(&fs::read(
        local
            .dir
            .join("acl-roots")
            .join(hex::encode(root.root_id.as_bytes())),
    )?)?;
    ensure!(
        registration["volume"].as_u64() == Some(root.volume)
            && registration["file_id"] == hex::encode(&root.file_id)
            && registration["birth"].as_u64() == Some(root_id.creation_filetime)
            && registration["exclusive_security_writer"] == true
            && registration["controlled_moves_and_links"] == true,
        "missing exclusive ACL registration"
    );
    let scope = if rule.scope == "tree" {
        Scope::Tree
    } else {
        Scope::SelfOnly
    };
    if !remove && rule.coverage == "strict" {
        ensure!(
            registration["strict"] == true && !(scope == Scope::Tree && rule.mask & 6 != 0),
            "BlockedUnmanagedAclWriter"
        );
    }
    let root_sd = pin.target().snapshot()?;
    if scope == Scope::Tree {
        ensure!(
            root_sd.has_auto_inherited_dacl()
                && root_sd
                    .dacl
                    .allow_aces()
                    .any(|a| a == win_acl::owner_rights_baseline()),
            "registered root missing permanent OWNER RIGHTS baseline"
        );
    }
    let components = rule
        .relative_components
        .iter()
        .map(OsString::from)
        .collect::<Vec<_>>();
    let path = components
        .iter()
        .fold(PathBuf::from(&root.path), |p, n| p.join(n));
    let initial = PinnedPath::open(&path, &protected)?;
    let id = initial.target().identity();
    let expected = rule
        .target_volume_file_id
        .as_ref()
        .context("missing ACL object identity")?;
    ensure!(
        id.volume == expected.volume
            && id.file_id.as_slice() == expected.file_id
            && id.is_directory == (rule.kind == "directory"),
        "ACL target changed"
    );
    let target = pin.open_beneath(&components, id)?;
    if !remove && rule.coverage == "strict" {
        target.visit_scope(scope, |_, entry| entry.map(|_| ()))?;
    }
    let mut conflicts = 0u64;
    let mut excluded = 0u64;
    let token = if remove {
        crate::acl_probe::token(&rule.trustee_sid).ok().flatten()
    } else {
        None
    };
    let mut io_counts = crate::acl_probe::Counts::default();
    let mut visited = BTreeSet::new();
    target.visit_scope(scope, |p, result| {
        let res = (|| -> Result<()> {
            let o = result?;
            let oid = o.identity();
            visited.insert(key(oid));
            let location = match (oid == id, oid.is_directory) {
                (true, true) => Location::TargetDirectory,
                (true, false) => Location::TargetFile,
                (false, true) => Location::DescendantDirectory,
                (false, false) => Location::DescendantFile,
            };
            let held = if remove && !oid.is_directory {
                crate::acl_probe::before(token.as_ref(), p)
            } else {
                None
            };
            mutate(&mut local.acl_db, &o, rule, scope, location, remove)?;
            if remove {
                io_counts.after(token.as_ref(), held, p, oid.is_directory, rule.mask);
            }
            Ok(())
        })();
        if let Err(e) = res {
            let msg = format!("{e:#}");
            if msg.contains("protected child DACL") {
                excluded += 1
            } else {
                conflicts += 1
            }
            local
                .acl_db
                .execute(
                    "INSERT OR REPLACE INTO acl_exclusion VALUES(?,?,?)",
                    params![rule.rule_id, p.to_string_lossy(), msg],
                )
                .map_err(io::Error::other)?;
            if p == target.target().path() || (!remove && rule.coverage == "strict") {
                return Err(io::Error::other(msg));
            }
        }
        Ok(())
    })?;
    let remaining = local
        .acl_db
        .prepare("SELECT DISTINCT k FROM acl_contribution WHERE grant_id=?")?
        .query_map([&rule.rule_id], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    conflicts += remaining.iter().filter(|k| !visited.contains(*k)).count() as u64;
    let counts = json!({"new_handle_io_denied":io_counts.denied,"fresh_write_handle_denied":io_counts.fresh_write_denied,"existing_open_handles":io_counts.open,"protected_children_excluded":excluded,"other_rights_preserved":io_counts.retained,"unobserved":io_counts.unavailable,"conflict_unrecovered":conflicts});
    Ok(
        json!({"rule_id":rule.rule_id,"revision":rule.revision,"counts":counts,"io_observation":"interactive trustee token","revoking":remove}),
    )
}

fn apply_rule(
    local: &mut Local,
    root: &ManagedRoot,
    rule: &AclRule,
    remove: bool,
) -> Result<Value> {
    match scan_rule(local, root, rule, remove) {
        Ok(v) => Ok(v),
        Err(e) => {
            save_report(
                local,
                &json!({"rule_id":rule.rule_id,"revision":rule.revision,"counts":{"new_handle_io_denied":0,"existing_open_handles":0,"protected_children_excluded":0,"other_rights_preserved":0,"conflict_unrecovered":1},"conflict_cursor":format!("{e:#}").chars().take(512).collect::<String>(),"revoking":remove}),
            )?;
            Err(e)
        }
    }
}

pub fn withdraw_superseded(
    local: &mut Local,
    b: &BundleV2,
    host: &str,
    time: i64,
) -> Result<Vec<Value>> {
    let desired: BTreeMap<_, _> = b
        .acl
        .iter()
        .filter(|r| r.host == host && (r.nbf..r.exp).contains(&time))
        .map(|r| (r.rule_id.clone(), r))
        .collect();
    let prior = local
        .acl_db
        .prepare("SELECT grant_id,raw,root FROM acl_registry ORDER BY grant_id")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut observations = Vec::new();
    for (id, raw, root) in prior {
        let rule = AclRule::decode(raw.as_slice())?;
        let root = ManagedRoot::decode(root.as_slice())?;
        let rollback: bool = local.acl_db.query_row(
            "SELECT EXISTS(SELECT 1 FROM acl_rollback WHERE grant_id=?)",
            [&id],
            |r| r.get(0),
        )?;
        if !rollback && desired.get(&id) == Some(&&rule) && b.roots.contains(&root) {
            continue;
        }
        let obs = apply_rule(local, &root, &rule, true)?;
        save_report(local, &obs)?;
        ensure!(
            obs["counts"]["conflict_unrecovered"] == 0,
            "unrecovered ACL contributions"
        );
        let tx = local.acl_db.transaction()?;
        tx.execute("DELETE FROM acl_registry WHERE grant_id=?", [&id])?;
        tx.execute("DELETE FROM acl_rollback WHERE grant_id=?", [&id])?;
        tx.commit()?;
        observations.push(obs);
    }
    Ok(observations)
}

pub fn reconcile(local: &mut Local, b: &BundleV2, host: &str, time: i64) -> Result<Vec<Value>> {
    let desired: BTreeMap<_, _> = b
        .acl
        .iter()
        .filter(|r| r.host == host && (r.nbf..r.exp).contains(&time))
        .map(|r| (r.rule_id.clone(), r))
        .collect();
    let mut observations = withdraw_superseded(local, b, host, time)?;
    for (id, rule) in desired {
        let root = b
            .roots
            .iter()
            .find(|r| r.root_id == rule.root_id && r.host == host)
            .context("invalid ACL root")?;
        let tx = local.acl_db.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO acl_expiry VALUES(?,?)",
            params![id, b.expires.min(rule.exp)],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO acl_registry VALUES(?,?,?)",
            params![id, rule.encode_to_vec(), root.encode_to_vec()],
        )?;
        tx.commit()?;
        let obs = match apply_rule(local, root, rule, false) {
            Ok(obs) => obs,
            Err(e) if rule.coverage == "strict" => {
                local
                    .acl_db
                    .execute("INSERT OR IGNORE INTO acl_rollback VALUES(?)", [&id])?;
                apply_rule(local, root, rule, true)
                    .context("partial strict grant requires recovery")?;
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        save_report(local, &obs)?;
        ensure!(
            obs["counts"]["conflict_unrecovered"] == 0,
            "ACL scan incomplete"
        );
        observations.push(obs);
    }
    Ok(observations)
}
fn save_report(local: &Local, obs: &Value) -> Result<()> {
    local.acl_db.execute(
        "INSERT OR REPLACE INTO acl_report VALUES(?,?)",
        params![obs["rule_id"].as_str(), serde_json::to_vec(obs)?],
    )?;
    Ok(())
}

pub fn revoke_due(local: &mut Local, time: Option<i64>) -> Result<()> {
    let prior = local
        .acl_db
        .prepare("SELECT raw,root FROM acl_registry")?
        .query_map([], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut failures = Vec::new();
    for (raw, root) in prior {
        let rule = AclRule::decode(raw.as_slice())?;
        let rollback: bool = local.acl_db.query_row(
            "SELECT EXISTS(SELECT 1 FROM acl_rollback WHERE grant_id=?)",
            [&rule.rule_id],
            |r| r.get(0),
        )?;
        let deadline = local
            .acl_db
            .query_row(
                "SELECT deadline FROM acl_expiry WHERE grant_id=?",
                [&rule.rule_id],
                |r| r.get::<_, i64>(0),
            )
            .unwrap_or(0);
        if !rollback && time.is_some_and(|t| (rule.nbf..deadline.min(rule.exp)).contains(&t)) {
            continue;
        }
        let root = ManagedRoot::decode(root.as_slice())?;
        match apply_rule(local, &root, &rule, true) {
            Ok(obs) => {
                save_report(local, &obs)?;
                if obs["counts"]["conflict_unrecovered"] == 0 {
                    local
                        .acl_db
                        .execute("DELETE FROM acl_rollback WHERE grant_id=?", [&rule.rule_id])?;
                    local
                        .acl_db
                        .execute("DELETE FROM acl_registry WHERE grant_id=?", [&rule.rule_id])?;
                } else {
                    failures.push(rule.rule_id)
                }
            }
            Err(e) => failures.push(format!("{}: {e:#}", rule.rule_id)),
        }
    }
    ensure!(
        failures.is_empty(),
        "ACL revocation pending: {}",
        failures.join(", ")
    );
    Ok(())
}

pub fn register(
    local: &mut Local,
    root_id: &str,
    path: &Path,
    controlled: bool,
    strict: bool,
) -> Result<()> {
    use std::io::Write;
    ensure!(
        controlled && !root_id.is_empty() && root_id.len() <= 100,
        "controlled writer, move and link boundaries must be attested"
    );
    let protected = vec![
        local.dir.parent().context("state parent")?.to_owned(),
        std::env::current_exe()?
            .parent()
            .context("install path")?
            .to_owned(),
    ];
    let pin = PinnedPath::open(path, &protected)?;
    let object = pin.target();
    let before = object.snapshot()?;
    ensure!(
        before.identity.is_directory && before.has_auto_inherited_dacl(),
        "registered tree requires an NTFS directory with automatic DACL inheritance"
    );
    let id = before.identity;
    fs::create_dir_all(local.dir.join("acl-roots"))?;
    let dest = local
        .dir
        .join("acl-roots")
        .join(hex::encode(root_id.as_bytes()));
    let identity = json!({"path":path_text(path)?,"volume":id.volume,"file_id":hex::encode(id.file_id),"birth":id.creation_filetime,"exclusive_security_writer":true,"controlled_moves_and_links":true,"strict":strict});
    if dest.try_exists()? {
        ensure!(
            serde_json::from_slice::<Value>(&fs::read(&dest)?)? == identity,
            "different root registration exists"
        );
    }
    let backup = dest.with_extension("original-sd");
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&backup)
    {
        Ok(mut f) => {
            f.write_all(&before.descriptor)?;
            f.sync_all()?;
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            ensure!(
                dest.exists()
                    || fs::read(&backup)? == before.descriptor
                    || before
                        .dacl
                        .allow_aces()
                        .any(|a| a == win_acl::owner_rights_baseline()),
                "registration backup conflict"
            );
        }
        Err(e) => return Err(e.into()),
    }
    if !before
        .dacl
        .allow_aces()
        .any(|a| a == win_acl::owner_rights_baseline())
    {
        let desired =
            before
                .dacl
                .recompose(&before.dacl, &[], &[win_acl::owner_rights_baseline()])?;
        // SYSTEM operator attested writer and move exclusivity for this registered root.
        let authority = unsafe { ManagedObject::attest(id) };
        object.write_dacl(authority, &before, &desired)?;
    }
    let tmp = dest.with_extension("new");
    let mut f = fs::File::create(&tmp)?;
    f.write_all(&serde_json::to_vec(&identity)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(tmp, dest)?;
    println!("{identity}");
    Ok(())
}
