use super::*;
use serde_json::{json, Value};
use win_ipc::{Frame, PipeClient};
pub async fn exchange(local: &mut Local, cred: &CredentialsLocal, usable: bool) -> Result<()> {
    let image = std::env::current_exe()?.with_file_name("nal-broker.exe");
    let client = PipeClient::internal(image)?;
    let raw = if usable {
        let (_, raw, applied) = store::cached(
            &local.db,
            &cred.root,
            &cred.group,
            store::clock(&local.db, now()?)?,
        )?;
        ensure!(applied, "pending policy");
        hex::encode(raw)
    } else {
        String::new()
    };
    let policy =
        |hex: &str| Frame::json(&json!({"op":"policy","host_id":cred.host,"envelope_hex":hex}));
    let frame = policy(&raw)?;
    let deadline = Duration::from_secs(3);
    let reply: Value = client.exchange(&frame, deadline).await?.decode_json()?;
    let batch = reply["batch_id"]
        .as_str()
        .context("missing broker batch ID")?;
    let events: Vec<Event> = serde_json::from_value(reply["events"].clone())?;
    if events.is_empty() {
        return Ok(());
    }
    ensure!(!batch.is_empty(), "empty broker batch ID");
    {
        let tx = local.db.transaction()?;
        if tx.execute("INSERT OR IGNORE INTO receipts VALUES(?)", [batch])? != 0 {
            win_telemetry::enqueue(&tx, events)?;
        }
        tx.commit()?;
    }
    let ack = Frame::json(&json!({"op":"ack","batch_id":batch}))?;
    let reply: Value = client.exchange(&ack, deadline).await?.decode_json()?;
    ensure!(reply == json!({}), "invalid broker acknowledgment");
    Ok(())
}
