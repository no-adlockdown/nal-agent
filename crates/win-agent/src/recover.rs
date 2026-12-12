use anyhow::Result;
use clap::Parser;
use std::path::PathBuf;
#[cfg(windows)]
use win_agent::security_state;

#[derive(Parser)]
#[command(version)]
struct Options {
    #[arg(long)]
    state: Option<PathBuf>,
    #[arg(long)]
    manifest: Option<PathBuf>,
    #[arg(long)]
    artifacts_dir: Option<PathBuf>,
    /// Periodic health check. Starts stopped NAL services via SCM.
    #[arg(long)]
    health_check: bool,
    /// Read back an already recovered policy, including after reboot.
    #[arg(long, conflicts_with = "health_check")]
    verify: bool,
}

#[cfg(windows)]
fn execute(o: Options) -> Result<()> {
    use anyhow::{ensure, Context};
    use common_crypto::{BundleFloor, BundleTarget, Phase, Trust};
    use rusqlite::{params, Connection, OpenFlags};
    use std::{
        fs,
        time::{SystemTime, UNIX_EPOCH},
    };
    let state = match o.state {
        Some(s) => s,
        None => PathBuf::from(std::env::var_os("ProgramData").context("ProgramData")?)
            .join("NAL")
            .join("state"),
    };
    wdac_engine::verify_state_dir(&state)?;
    let caller = win_common::AccessToken::current_user()?.identity()?;
    if o.health_check {
        ensure!(
            caller.user.as_str() == "S-1-5-18",
            "SYSTEM required for boot health check"
        );
        // The independent recovery operator holds this lock across the OS transition.
        let guard = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(state.join("recovery.lock"))?;
        if let Err(e) = fs2::FileExt::try_lock_exclusive(&guard) {
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(e.into());
        }
        let db = Connection::open_with_flags(
            state.join("state.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let pending = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM recovery_receipt WHERE phase='Applying')",
            [],
            |r| r.get::<_, bool>(0),
        )?;
        ensure!(!pending, "offline recovery requires completion");
        win_common::start_peer_if_stopped("NalAgent")?;
        win_common::start_peer_if_stopped("NalBroker")?;
        return Ok(());
    }
    let guard = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state.join("recovery.lock"))?;
    fs2::FileExt::try_lock_exclusive(&guard)?;
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(state.join("agent.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)?;
    for service in ["NalAgent", "NalBroker"] {
        ensure!(
            win_common::service_status(service)?.state.0 == 1,
            "stop {service} for independent recovery"
        );
    }
    let mut db = Connection::open_with_flags(
        state.join("state.sqlite"),
        OpenFlags::SQLITE_OPEN_READ_WRITE,
    )?;
    let (host, group, key): (String, String, Vec<u8>) =
        db.query_row("SELECT host,grp,root FROM identity WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?;
    let (version, generation, digest, raw): (u64, u64, Vec<u8>, Vec<u8>) = db.query_row(
        "SELECT highest,generation,digest,envelope FROM domain_state WHERE id=1 AND min_domain=2",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
    )?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?;
    let last: i64 = db.query_row("SELECT stamp FROM clock WHERE id=1", [], |r| r.get(0))?;
    ensure!(now >= last, "clock rollback");
    let revoked = security_state::key_ids(&db)?;
    let trust = Trust {
        roots: &[ed25519_dalek::VerifyingKey::try_from(key.as_slice())?],
        revoked_key_ids: &revoked,
        trusted_unix_seconds: now,
    };
    let recovered: bool = db.query_row(
        "SELECT phase='Recovered' FROM domain_state WHERE id=1",
        [],
        |r| r.get(0),
    )?;
    ensure!(!o.verify || recovered, "no recovered policy for readback");
    let floor = BundleFloor {
        highest_seen: if recovered {
            version.checked_sub(1).context("invalid recovery floor")?
        } else {
            version
        },
        phase: Phase::Applying,
        min_domain: 2,
        digest: digest.as_slice().try_into()?,
    };
    let target = BundleTarget {
        host: &host,
        group: &group,
        generation,
        features: &[1, 2, 3, 4, 5, 6, 7],
    };
    let (nonce, claimed): ([u8; 32], bool) = db
        .query_row(
            "SELECT nonce,claimed FROM recovery_arm WHERE bundle_digest=?",
            [&digest],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .context("no armed recovery kit for the durable policy")?;
    let mut sids = vec![caller.user.as_str()];
    sids.extend(
        caller
            .groups
            .iter()
            .filter(|g| g.is_enabled())
            .map(|g| g.sid.as_str()),
    );
    let profile = fs::read_to_string(state.join("build-profile"))?;
    let kit = wdac_engine::kit::load_for_break_glass(
        &o.artifacts_dir.unwrap_or_else(|| state.join("artifacts")),
        o.manifest.as_deref(),
        &raw,
        &trust,
        &target,
        &floor,
        &nonce,
        &sids,
        profile.trim(),
    )?;
    if recovered {
        ensure!(
            claimed && kit.manifest.recovery_bundle_version == version,
            "recovery version mismatch"
        );
        wdac_engine::verify_cips(&kit.policies, true)?;
        wdac_engine::verify_audit_apps(&kit.manifest.applocker_audit_xml)?;
        db.execute(
            "INSERT OR REPLACE INTO recovery_readback VALUES(?,?)",
            params![version, now],
        )?;
        println!("Recovery readback verified at version {version}");
        return Ok(());
    }
    db.execute_batch("PRAGMA synchronous=FULL; CREATE TABLE IF NOT EXISTS recovery_readback(version INTEGER PRIMARY KEY,stamp INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS recovery_receipt(version INTEGER PRIMARY KEY,digest BLOB NOT NULL,phase TEXT NOT NULL);")?;
    let tx = db.transaction()?;
    if claimed {
        ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM recovery_receipt WHERE version=? AND digest=? AND phase='Applying')",
            params![kit.manifest.recovery_bundle_version,digest], |r| r.get::<_,bool>(0))?, "nonce already consumed");
    } else {
        ensure!(
            tx.execute(
                "UPDATE recovery_arm SET claimed=1 WHERE nonce=? AND claimed=0",
                [nonce]
            )? == 1,
            "recovery nonce unavailable"
        );
        tx.execute(
            "INSERT INTO recovery_receipt VALUES(?,?,'Applying')",
            params![kit.manifest.recovery_bundle_version, digest],
        )?;
    }
    tx.execute("UPDATE clock SET stamp=? WHERE id=1", [now])?;
    tx.commit()?;
    wdac_engine::apply_app_xml(&mut db, &kit.manifest.applocker_audit_xml, true)?;
    wdac_engine::install_cips(&state, &kit.policies, true)?;
    wdac_engine::remove_cips(&kit.manifest.remove_policy_guids, &kit.policies)?;
    let tx = db.transaction()?;
    tx.execute(
        "UPDATE recovery_receipt SET phase='Applied' WHERE version=? AND digest=?",
        params![kit.manifest.recovery_bundle_version, digest],
    )?;
    tx.execute(
        "UPDATE domain_state SET phase='Recovered',highest=?,active=? WHERE id=1",
        params![
            kit.manifest.recovery_bundle_version,
            kit.manifest.recovery_bundle_version
        ],
    )?;
    tx.commit()?;
    println!(
        "Recovery applied at version {}",
        kit.manifest.recovery_bundle_version
    );
    Ok(())
}
fn main() -> Result<()> {
    let opts = Options::parse();
    #[cfg(windows)]
    return execute(opts);
    #[cfg(not(windows))]
    {
        let _ = opts;
        anyhow::bail!("Windows required")
    }
}
