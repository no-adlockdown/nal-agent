use super::*;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};
const NAME: &str = "NalAgent";
define_windows_service!(entry, main_service);
pub fn dispatch() -> Result<()> {
    Ok(service_dispatcher::start(NAME, entry)?)
}
fn main_service(_: Vec<std::ffi::OsString>) {
    if let Err(e) = serve() {
        eprintln!("{e:#}")
    }
}
fn serve() -> Result<()> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handler = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |current_state, exit| ServiceStatus {
        current_state,
        service_type: ServiceType::OWN_PROCESS,
        controls_accepted: if current_state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(exit),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    };
    win_common::configure_service_recovery(NAME)?;
    handler.set_service_status(status(ServiceState::Running, 0))?;
    let cli = Cli::parse();
    register_guard(&cli.state)?;
    let result = tokio::runtime::Runtime::new()?.block_on(run(
        cli.state,
        false,
        matches!(
            cli.command,
            Cmd::Service {
                enforce_applocker: true
            }
        ),
        rx,
    ));
    handler.set_service_status(status(
        ServiceState::Stopped,
        if result.is_ok() { 0 } else { 1 },
    ))?;
    result
}

pub fn monitor_broker(db: &mut Connection) -> Result<()> {
    let outcome = win_common::start_peer_if_stopped("NalBroker");
    let (event_id, detail) = match &outcome {
        Ok(false) => return Ok(()),
        Ok(true) => (1, "SCM accepted restart of stopped NalBroker".to_owned()),
        Err(error) => (2, format!("NalBroker SCM check/start failed: {error}")),
    };
    let tx = db.transaction()?;
    win_telemetry::enqueue(
        &tx,
        vec![Event {
            provider: "NAL-ServiceHealth".into(),
            timestamp: now()?,
            event_id,
            path: "NalBroker".into(),
            rule_id: detail,
            ..Event::default()
        }],
    )?;
    tx.commit()?;
    outcome?;
    Ok(())
}

pub fn register_guard(state: &Path) -> Result<()> {
    use std::process::Command;
    let recover = std::env::current_exe()?.with_file_name("nal-recover.exe");
    ensure!(
        recover.is_file() && state.is_absolute(),
        "install nal-recover and use absolute state path"
    );
    let task = r"\NAL\BootHealthGuard";
    let action = format!(
        "\"{}\" --health-check --state \"{}\"",
        recover.display(),
        state.display()
    );
    let tool = wdac_engine::system32()?.join("schtasks.exe");
    let query = || -> Result<bool> {
        let output = Command::new(&tool)
            .args(["/Query", "/TN", task, "/XML"])
            .output()?;
        if !output.status.success() {
            return Ok(false);
        }
        let bytes = output.stdout;
        let xml = if bytes.starts_with(&[0xff, 0xfe]) || bytes.get(1) == Some(&0) {
            String::from_utf16(
                &bytes
                    .strip_prefix(&[0xff, 0xfe])
                    .unwrap_or(&bytes)
                    .chunks_exact(2)
                    .map(|b| u16::from_le_bytes([b[0], b[1]]))
                    .collect::<Vec<_>>(),
            )?
        } else {
            String::from_utf8(bytes)?
        };
        let doc = roxmltree::Document::parse(xml.trim_start_matches('\u{feff}'))?;
        let field = |name: &str| {
            doc.descendants()
                .find(|n| n.has_tag_name(name))
                .and_then(|n| n.text())
        };
        Ok(matches!(field("UserId"), Some("S-1-5-18" | "SYSTEM"))
            && field("Interval") == Some("PT15M")
            && field("Command").is_some_and(|c| Path::new(c.trim_matches('"')) == recover)
            && field("Arguments")
                == Some(&format!("--health-check --state \"{}\"", state.display()))
            && doc.descendants().filter(|n| n.has_tag_name("Exec")).count() == 1)
    };
    if !query()? {
        ensure!(
            Command::new(&tool)
                .args([
                    "/Create", "/F", "/TN", task, "/SC", "MINUTE", "/MO", "15", "/RU", "SYSTEM",
                    "/RL", "HIGHEST", "/TR", &action
                ])
                .status()?
                .success(),
            "BootHealthGuard registration failed"
        );
        ensure!(query()?, "BootHealthGuard readback mismatch");
    }
    Ok(())
}
