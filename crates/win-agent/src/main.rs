mod acl;
#[cfg(windows)]
mod acl_birth;
#[cfg(windows)]
mod acl_probe;
#[cfg(windows)]
mod acl_windows;
#[cfg(windows)]
mod admins;
#[cfg(windows)]
mod broker;
mod domain;
#[cfg(windows)]
use win_agent::grant_receipts;
mod secrets;
use win_agent::security_state;
#[cfg(windows)]
mod service;
mod store;
#[cfg(windows)]
mod sync_v2;
use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use common_proto::{agent_gateway_client::AgentGatewayClient, *};
use ed25519_dalek::VerifyingKey;
use rusqlite::{params, Connection};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint, Identity};

#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Fresh SYSTEM-only directory for enrollment, reused by subsequent runs
    #[arg(long,global=true,default_value_os_t=default_state())]
    state: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}
fn default_state() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("NAL")
        .join("state")
}
#[derive(Subcommand)]
enum Cmd {
    #[cfg(windows)]
    RegisterRoot {
        #[arg(long)]
        root_id: String,
        #[arg(long)]
        path: PathBuf,
        /// Confirm other principals cannot edit security, replace/move objects, or create external links in this root.
        #[arg(long)]
        controlled: bool,
        #[arg(long)]
        strict: bool,
    },
    #[cfg(windows)]
    ConfigureV2 {
        /// Attest that all existing local AppLocker rules are owned by NAL.
        #[arg(long)]
        adopt_local_gpo: bool,
        #[arg(long)]
        build_profile: String,
        #[arg(long, default_value_t = 1)]
        generation: u64,
    },
    Enroll {
        #[arg(long)]
        server: String,
        #[arg(long)]
        ca: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long, env = "NAL_BOOTSTRAP_TOKEN", hide_env_values = true)]
        token: String,
        #[arg(long, default_value = "default")]
        group: String,
    },
    Run {
        #[arg(long)]
        once: bool,
        #[arg(long)]
        enforce_applocker: bool,
    },
    #[cfg(windows)]
    Service {
        #[arg(long)]
        enforce_applocker: bool,
    },
}
pub struct Local {
    db: Connection,
    #[cfg(windows)]
    acl_db: Connection,
    dir: PathBuf,
    _lock: fs::File,
    #[cfg(windows)]
    trusted: Option<(i64, i64, std::time::Instant)>,
}
impl Local {
    fn open(dir: PathBuf, enroll: bool) -> Result<Self> {
        if enroll && !dir.exists() {
            #[cfg(windows)]
            win_common::create_system_staging_dir(
                dir.parent().context("protected install parent required")?,
                dir.file_name().context("directory name")?,
            )?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&dir)?;
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ensure!(
                fs::metadata(&dir)?.permissions().mode() & 0o077 == 0,
                "state directory must be private"
            );
        }
        #[cfg(windows)]
        wdac_engine::verify_state_dir(&dir)?;
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("agent.lock"))?;
        fs2::FileExt::try_lock_exclusive(&lock).context("agent state already in use")?;
        let marker = dir.join("enrolled");
        ensure!(
            !enroll || !marker.try_exists()?,
            "already enrolled; retain protected identity and policy floor"
        );
        let db = if enroll {
            Connection::open(dir.join("state.sqlite"))?
        } else {
            Connection::open_with_flags(
                dir.join("state.sqlite"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
            )?
        };
        store::init(&db)?;
        #[cfg(windows)]
        let acl_db = acl::open_ledger(&db, &dir)?;
        if !enroll && !marker.try_exists()? {
            ensure!(
                db.query_row("SELECT count(*) FROM identity", [], |r| r.get::<_, u32>(0))? == 1,
                "missing enrollment identity"
            );
            let f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(marker)?;
            f.sync_all()?;
        }
        Ok(Self {
            db,
            dir,
            _lock: lock,
            #[cfg(windows)]
            acl_db,
            #[cfg(windows)]
            trusted: None,
        })
    }
}
struct CredentialsLocal {
    host: String,
    server: String,
    ca: Vec<u8>,
    root: VerifyingKey,
    cert: Vec<u8>,
    key: String,
    group: String,
}
impl CredentialsLocal {
    fn read(db: &Connection) -> Result<Self> {
        let (host, server, ca, root, cert, key, group) = db.query_row(
            "SELECT host,endpoint,ca,root,cert,key,grp FROM identity",
            [],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get::<_, Vec<u8>>(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            },
        )?;
        Ok(Self {
            host,
            server,
            ca,
            root: VerifyingKey::try_from(root.as_slice())?,
            cert,
            key: secrets::open(key)?,
            group,
        })
    }
}
async fn connect(
    server: &str,
    ca: &[u8],
    id: Option<Identity>,
) -> Result<AgentGatewayClient<Channel>> {
    let endpoint = Endpoint::from_shared(server.to_owned())?;
    ensure!(
        endpoint.uri().scheme_str() == Some("https"),
        "HTTPS required"
    );
    let mut tls = ClientTlsConfig::new().ca_certificate(Certificate::from_pem(ca));
    if let Some(id) = id {
        tls = tls.identity(id);
    }
    Ok(AgentGatewayClient::new(
        endpoint
            .tls_config(tls)?
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .connect()
            .await?,
    )
    .max_encoding_message_size(common_proto::MAX_GRPC_MESSAGE)
    .max_decoding_message_size(common_proto::MAX_GRPC_MESSAGE))
}
fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
fn capabilities() -> Result<OsCapabilities> {
    #[cfg(windows)]
    {
        wdac_engine::capabilities()
    }
    #[cfg(not(windows))]
    {
        Ok(OsCapabilities::default())
    }
}
async fn enroll(
    local: &mut Local,
    server: String,
    ca: &Path,
    root: &Path,
    token: String,
    group: String,
) -> Result<()> {
    ensure!(
        local
            .db
            .query_row("SELECT count(*) FROM identity", [], |r| r.get::<_, u32>(0))?
            == 0,
        "already enrolled"
    );
    let ca = fs::read(ca)?;
    let root = fs::read(root)?;
    let verify_key = VerifyingKey::try_from(root.as_slice())?;
    let key = rcgen::KeyPair::generate()?;
    let hostname = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME"))?;
    let csr = rcgen::CertificateParams::default().serialize_request(&key)?;
    let result = connect(&server, &ca, None)
        .await?
        .enroll(EnrollRequest {
            hostname,
            token,
            csr: csr.der().to_vec(),
            capabilities: Some(capabilities()?),
            ..Default::default()
        })
        .await?
        .into_inner();
    let cred = match result.result {
        Some(enroll_response::Result::Credentials(c)) => c,
        other => anyhow::bail!("enrollment deferred or missing credentials: {other:?}"),
    };
    ensure!(
        !cred.host_id.is_empty() && !cred.certificate.is_empty(),
        "invalid identity"
    );
    local.db.execute(
        "INSERT INTO identity VALUES(1,?,?,?,?,?,?,?)",
        params![
            cred.host_id,
            server,
            ca,
            root,
            cred.certificate,
            secrets::seal(key.serialize_pem())?,
            group
        ],
    )?;
    let marker = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(local.dir.join("enrolled"))?;
    marker.sync_all()?;
    println!("Enrolled host {}", cred.host_id);
    if let Some(env) = cred.first_bundle {
        store::stage(&mut local.db, &env, &verify_key, &group, now()?)?;
    }
    Ok(())
}
fn reconcile(local: &mut Local, cred: &CredentialsLocal, enforce: bool) -> Result<()> {
    let time = store::clock(&local.db, now()?)?;
    let (policy, _, applied) = store::cached(&local.db, &cred.root, &cred.group, time)?;
    let mode: i64 = local
        .db
        .query_row("SELECT applied FROM policy", [], |r| r.get(0))?;
    let desired = if enforce { 2 } else { 1 };
    if applied && mode == desired {
        return Ok(());
    }
    local.db.execute("UPDATE policy SET applied=0", [])?;
    #[cfg(windows)]
    {
        wdac_engine::apply(
            &mut wdac_engine::WindowsAdapter(&local.dir),
            &capabilities()?,
            &policy,
            &wdac_engine::elevation_marker()?,
            enforce,
        )?;
        let tx = local.db.transaction()?;
        tx.execute(
            "UPDATE policy SET applied=? WHERE version=?",
            params![desired, policy.version],
        )?;
        tx.execute(
            "UPDATE deployment SET highest=max(highest,?)",
            [policy.version],
        )?;
        tx.commit()?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (&local.dir, policy);
        anyhow::bail!("deployment requires Windows")
    }
}

fn heartbeat_status(db: &Connection, beat: HeartbeatRequest) -> tonic::Request<HeartbeatRequest> {
    let mut request = tonic::Request::new(beat);
    match win_telemetry::health(db).and_then(|v| Ok(v.parse()?)) {
        Ok(value) => {
            request.metadata_mut().insert("nal-health-v1", value);
        }
        Err(_) => eprintln!("telemetry status unavailable, sending heartbeat without diagnostics"),
    }
    request
}

#[test]
fn diagnostics_are_optional() -> Result<()> {
    let db = Connection::open_in_memory()?;
    win_telemetry::init(&db)?;
    let beat = HeartbeatRequest {
        nonce: vec![42],
        current_version: 7,
        ..Default::default()
    };
    let request = heartbeat_status(&db, beat.clone());
    assert_eq!(
        request.metadata().get("nal-health-v1").unwrap(),
        "0,0,0,0,0,0,0"
    );
    assert_eq!(request.into_inner(), beat);
    db.execute_batch("DROP TABLE collection")?;
    let request = heartbeat_status(&db, beat.clone());
    assert!(request.metadata().get("nal-health-v1").is_none());
    assert_eq!(request.into_inner(), beat);
    Ok(())
}

async fn tick(local: &mut Local, cred: &CredentialsLocal, enforce: bool) -> Result<()> {
    #[cfg(windows)]
    if let Err(e) = win_telemetry::collect(&mut local.db) {
        eprintln!("Windows events: {e:#}");
    }
    let client = connect(
        &cred.server,
        &cred.ca,
        Some(Identity::from_pem(&cred.cert, &cred.key)),
    )
    .await;
    let mut failures = vec![];
    let mut client = match client {
        Ok(client) => Some(client),
        Err(e) => {
            failures.push(format!("gateway: {e:#}"));
            None
        }
    };
    #[allow(unused_mut)]
    let mut v2_contact = false;
    #[cfg(windows)]
    if let Some(c) = client.as_mut() {
        match sync_v2::sync(local, cred, c).await {
            Ok(contact) => v2_contact = contact.is_some(),
            Err(e) => {
                let message = format!("{e:#}").chars().take(500).collect::<String>();
                local.db.execute("INSERT OR REPLACE INTO apply_error SELECT highest,? FROM domain_state WHERE min_domain=2 AND phase IN ('Prepared','Applying')",[&message])?;
                failures.push(format!("v2 synchronization: {message}"));
            }
        }
    }
    if domain::min_domain(&local.db)? == 1 {
        if let Some(c) = client.as_mut() {
            let fetch = async {
                let res = c
                    .get_bundle(GetBundleRequest {
                        current_version: store::version(&local.db)?,
                    })
                    .await?
                    .into_inner();
                match res.result {
                    Some(get_bundle_response::Result::Bundle(env)) => {
                        let time = store::clock(&local.db, now()?)?;
                        store::stage(&mut local.db, &env, &cred.root, &cred.group, time)?;
                    }
                    Some(get_bundle_response::Result::NotModified(true)) => (),
                    _ => anyhow::bail!("invalid policy reply"),
                }
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(e) = fetch {
                failures.push(format!("policy: {e:#}"))
            }
        }
        let usable = reconcile(local, cred, enforce);
        #[cfg(windows)]
        if let Err(e) = broker::exchange(local, cred, usable.is_ok()).await {
            eprintln!("broker: {e:#}");
        }
        if let Err(e) = usable {
            failures.push(format!("deployment: {e:#}"))
        }
    }
    if let Some(c) = client.as_mut() {
        if !v2_contact && domain::min_domain(&local.db)? == 1 {
            let nonce = rand::random::<[u8; 32]>().to_vec();
            let version = local
                .db
                .query_row("SELECT highest FROM deployment", [], |r| r.get(0))?;
            let beat = c
                .heartbeat(heartbeat_status(
                    &local.db,
                    HeartbeatRequest {
                        nonce: nonce.clone(),
                        current_version: version,
                        capabilities: Some(capabilities()?),
                        ..Default::default()
                    },
                ))
                .await;
            let check = async {
                let beat = beat?.into_inner();
                if let Some(set) = beat.revocations {
                    let wall = store::clock(&local.db, now()?)?;
                    security_state::accept(&mut local.db, &cred.root, wall, &set)?;
                }
                let revoked = security_state::key_ids(&local.db)?;
                let env = beat.time_token.context("missing time token")?;
                let verify = |time| {
                    common_crypto::verify_time_token(
                        &env,
                        &common_crypto::Trust {
                            roots: &[cred.root],
                            revoked_key_ids: &revoked,
                            trusted_unix_seconds: time,
                        },
                        &cred.host,
                        &nonce,
                    )
                };
                // A domain guest can trail the gateway across a second boundary.
                // Retry against the real clock, preserving signature and validity checks.
                let token = match verify(now()?) {
                    Err(common_crypto::Error::Time) => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        verify(now()?)?
                    }
                    result => result?,
                };
                store::clock(&local.db, token.server_time.max(now()?))?;
                Ok::<_, anyhow::Error>(())
            }
            .await;
            if let Err(e) = check {
                failures.push(format!("heartbeat: {e:#}"))
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        for _ in 0..64 {
            let Some(b) = win_telemetry::next(&local.db)? else {
                break;
            };
            let ack =
                tokio::time::timeout_at(deadline, c.report_events(tokio_stream::iter([b.clone()])))
                    .await
                    .context("event upload budget exhausted; retaining head for retry")??
                    .into_inner();
            win_telemetry::ack(&local.db, &b, &ack)?;
        }
    }
    ensure!(failures.is_empty(), "{}", failures.join(", "));
    if win_telemetry::synchronized(&local.db).is_err() {
        eprintln!("could not save synchronization timestamp");
    }
    Ok(())
}
async fn run(
    state: PathBuf,
    once: bool,
    enforce: bool,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let mut local = Local::open(state, false)?;

    let cred = CredentialsLocal::read(&local.db)?;
    #[cfg(windows)]
    let monitor = matches!(Cli::parse().command, Cmd::Service { .. });
    loop {
        #[cfg(windows)]
        if monitor {
            if let Err(error) = service::monitor_broker(&mut local.db) {
                eprintln!("broker service monitor: {error:#}");
            }
        }
        let result = tick(&mut local, &cred, enforce).await;
        #[cfg(windows)]
        {
            let time = local.trusted.and_then(|(start, exp, t)| {
                start
                    .checked_add(t.elapsed().as_secs().try_into().ok()?)
                    .filter(|now| *now <= exp)
            });
            acl_windows::revoke_due(&mut local, time).or_else(|e| {
                if once {
                    Err(e)
                } else {
                    eprintln!("ACL revocation: {e:#}");
                    Ok(())
                }
            })?;
        }
        if once {
            return result;
        }
        let delay = if let Err(e) = result {
            eprintln!("{e:#}");
            // Retry on the next service cycle without synchronizing a fleet.
            25 + rand::random::<u64>() % 6
        } else {
            30
        };
        tokio::select! {_=tokio::time::sleep(Duration::from_secs(delay))=>(),_=stop.changed()=>return Ok(())}
    }
}
fn main() -> Result<()> {
    let cli = Cli::parse();
    #[cfg(windows)]
    if let Cmd::Service { .. } = cli.command {
        return service::dispatch();
    }
    tokio::runtime::Runtime::new()?.block_on(async {
        match cli.command {
            Cmd::Enroll {
                server,
                ca,
                root,
                token,
                group,
            } => {
                enroll(
                    &mut Local::open(cli.state, true)?,
                    server,
                    &ca,
                    &root,
                    token,
                    group,
                )
                .await
            }
            #[cfg(windows)]
            Cmd::RegisterRoot {
                root_id,
                path,
                controlled,
                strict,
            } => acl_windows::register(
                &mut Local::open(cli.state, false)?,
                &root_id,
                &path,
                controlled,
                strict,
            ),
            #[cfg(windows)]
            Cmd::ConfigureV2 {
                adopt_local_gpo,
                build_profile,
                generation,
            } => {
                ensure!(
                    !build_profile.trim().is_empty()
                        && build_profile.len() < 256
                        && !build_profile.chars().any(char::is_control)
                        && generation > 0,
                    "invalid build profile or generation"
                );
                let mut local = Local::open(cli.state, false)?;
                ensure!(
                    domain::min_domain(&local.db)? == 1,
                    "already transitioned to v2"
                );
                if adopt_local_gpo {
                    wdac_engine::adopt_apps(&mut local.db)?;
                }
                let tmp = local.dir.join("build-profile.new");
                {
                    use std::io::Write;
                    let mut f = fs::File::create(&tmp)?;
                    f.write_all(build_profile.as_bytes())?;
                    f.sync_all()?;
                }
                fs::rename(tmp, local.dir.join("build-profile"))?;
                local.db.execute(
                    "UPDATE domain_state SET generation=? WHERE id=1",
                    [generation],
                )?;
                Ok(())
            }
            Cmd::Run {
                once,
                enforce_applocker,
            } => {
                let (_stop, rx) = tokio::sync::watch::channel(false);
                run(cli.state, once, enforce_applocker, rx).await
            }
            #[cfg(windows)]
            Cmd::Service { .. } => Err(anyhow::anyhow!("service dispatcher required")),
        }
    })
}
