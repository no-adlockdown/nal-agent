//! Linux integration only. Windows policy application is intentionally unavailable.
#![cfg(target_os = "linux")]

use anyhow::{ensure, Result};
use rusqlite::Connection;
use serde_json::Value;
use std::{
    net::TcpListener,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Server(Child);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
#[ignore = "requires NAL_TEST_SERVER pointing at the policy-server binary, and curl"]
fn reconnect_after_local_ack_failure() -> Result<()> {
    let binary = std::fs::canonicalize(std::env::var("NAL_TEST_SERVER")?)?;
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let keys = root.join("keys");
    let state = root.join("agent");
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut setup = Command::new(&binary);
    ensure!(
        setup
            .env_clear()
            .env("PATH", &path)
            .arg("init-keys")
            .arg(&keys)
            .arg(root.join("offline"))
            .arg("localhost")
            .status()?
            .success(),
        "key initialization"
    );
    let admin = TcpListener::bind("127.0.0.1:0")?;
    let grpc = TcpListener::bind("127.0.0.1:0")?;
    let (web, rpc) = (admin.local_addr()?.port(), grpc.local_addr()?.port());
    drop((admin, grpc));
    let token = format!("{:064x}", rand::random::<u128>());
    let start = || -> Result<Server> {
        Ok(Server(
            Command::new(&binary)
                .arg("serve")
                .env_clear()
                .env("PATH", &path)
                .env("NAL_KEYS", &keys)
                .env("NAL_DB", root.join("server.sqlite"))
                .env("NAL_ADMIN_TOKEN", &token)
                .env("NAL_ADMIN_ADDR", format!("127.0.0.1:{web}"))
                .env("NAL_GRPC_ADDR", format!("127.0.0.1:{rpc}"))
                .spawn()?,
        ))
    };
    let api = |route: &str| -> Result<Value> {
        let result = Command::new("curl")
            .env_clear()
            .env("PATH", &path)
            .args([
                "--disable",
                "-fs",
                "--max-time",
                "3",
                "--noproxy",
                "*",
                "--cacert",
            ])
            .arg(keys.join("ca.pem"))
            .args([
                "-H",
                &format!("Authorization: Bearer {token}"),
                "-X",
                if route == "tokens" { "POST" } else { "GET" },
            ])
            .arg(format!("https://localhost:{web}/{route}"))
            .output()?;
        ensure!(result.status.success(), "management endpoint unavailable");
        Ok(serde_json::from_slice(&result.stdout)?)
    };
    let ready = || -> Result<()> {
        for _ in 0..100 {
            if api("hosts").is_ok() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        anyhow::bail!("startup timeout")
    };
    let agent = || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nal-agent"));
        cmd.env_clear()
            .env("PATH", &path)
            .env("COMPUTERNAME", "Demo-01")
            .arg("--state")
            .arg(&state)
            .stdout(Stdio::null());
        cmd
    };
    let server = start()?;
    ready()?;
    let enrollment = api("tokens")?;
    ensure!(
        agent()
            .env("NAL_BOOTSTRAP_TOKEN", enrollment["token"].as_str().unwrap())
            .args([
                "enroll",
                "--server",
                &format!("https://localhost:{rpc}"),
                "--ca"
            ])
            .arg(keys.join("ca.pem"))
            .arg("--root")
            .arg(keys.join("root.pub"))
            .status()?
            .success(),
        "enrollment failed"
    );
    drop(server);
    let db = Connection::open(state.join("state.sqlite"))?;
    let xml=(8002..=8007).map(|id|format!(r#"<Event><System><Provider Name="Microsoft-Windows-AppLocker"/><EventID>{id}</EventID><EventRecordID>{id}</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System></Event>"#)).collect::<String>();
    let events = win_telemetry::parse(&format!("<Events>{xml}</Events>"))?;
    let tx = db.unchecked_transaction()?;
    win_telemetry::enqueue(&tx, events.into_iter().map(|(_, e)| e).collect())?;
    tx.commit()?;
    let batch = win_telemetry::next(&db)?.unwrap();
    let tick = || -> Result<()> {
        // No deployable Windows policy in this synthetic fixture. Verify the event
        // path via both ledgers, independently of the expected deployment error.
        let status = agent()
            .args(["run", "--once"])
            .stderr(Stdio::null())
            .status()?;
        ensure!(status.code() == Some(1), "unexpected agent result");
        Ok(())
    };
    tick()?;
    assert_eq!(win_telemetry::next(&db)?.as_ref(), Some(&batch));
    let server = start()?;
    ready()?;
    db.execute_batch("CREATE TRIGGER simulate_full BEFORE DELETE ON queue BEGIN SELECT raise(ABORT,'simulated disk failure'); END;")?;
    tick()?;
    assert_eq!(api("events")?.as_array().unwrap().len(), 6);
    assert_eq!(win_telemetry::next(&db)?.as_ref(), Some(&batch));
    drop(server);
    db.execute_batch("DROP TRIGGER simulate_full")?;
    let _server = start()?;
    ready()?;
    tick()?;
    assert!(win_telemetry::next(&db)?.is_none());
    let events = api("events")?;
    let ids = events
        .as_array()
        .unwrap()
        .iter()
        .rev()
        .map(|v| v["event"]["event_id"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids, (8002..=8007).collect::<Vec<_>>());
    let hosts = api("hosts")?;
    assert_eq!(hosts[0]["last_seq"], 6);
    assert_eq!(hosts[0]["status"]["telemetry_v1"][0], 1);
    // Heartbeats precede uploads. The drained queue is visible next cycle.
    tick()?;
    let current = api("hosts")?;
    assert_eq!(current[0]["status"]["telemetry_v1"][0], 0);
    assert_eq!(current[0]["status"]["telemetry_v1"][1], 0);
    assert_eq!(current[0]["last_seq"], 6);
    assert_eq!(api("events")?.as_array().unwrap().len(), 6);
    Ok(())
}
