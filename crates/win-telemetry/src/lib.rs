use anyhow::{ensure, Context, Result};
use common_proto::{Event, EventAck, EventBatch};
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension, Transaction};

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS chain(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, hash BLOB NOT NULL);
      INSERT OR IGNORE INTO chain VALUES(1,0,zeroblob(32));
      CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY, batch BLOB NOT NULL);
      CREATE TABLE IF NOT EXISTS cursor(channel TEXT PRIMARY KEY, record INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(batch_id TEXT PRIMARY KEY);")?;
    Ok(())
}
pub fn enqueue(tx: &Transaction, mut events: Vec<Event>) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    let (seq, prev): (u64, Vec<u8>) =
        tx.query_row("SELECT seq,hash FROM chain WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    for (i, e) in events.iter_mut().enumerate() {
        e.sequence = seq + 1 + i as u64;
    }
    let last = events.last().unwrap().sequence;
    let mut batch = EventBatch {
        first_seq: seq + 1,
        events,
        prev_hash: prev,
        batch_hash: vec![],
    };
    batch.batch_hash = common_crypto::batch_digest(&batch).to_vec();
    tx.execute(
        "INSERT INTO queue VALUES(?,?)",
        params![batch.first_seq, batch.encode_to_vec()],
    )?;
    tx.execute(
        "UPDATE chain SET seq=?,hash=? WHERE id=1",
        params![last, batch.batch_hash],
    )?;
    Ok(())
}
pub fn next(db: &Connection) -> Result<Option<EventBatch>> {
    let raw: Option<Vec<u8>> = db
        .query_row("SELECT batch FROM queue ORDER BY seq LIMIT 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(raw.map(|b| EventBatch::decode(b.as_slice())).transpose()?)
}
pub fn ack(db: &Connection, b: &EventBatch, a: &EventAck) -> Result<()> {
    ensure!(
        Some(a.last_seq) == b.events.last().map(|e| e.sequence) && a.ack_hash == b.batch_hash,
        "incorrect event acknowledgement"
    );
    db.execute(
        "DELETE FROM queue WHERE seq=? AND batch=?",
        params![b.first_seq, b.encode_to_vec()],
    )?;
    Ok(())
}
pub fn parse(xml: &str) -> Result<Vec<(u64, Event)>> {
    let doc = roxmltree::Document::parse(xml)?;
    let mut parsed = Vec::new();
    for node in doc.descendants().filter(|n| n.tag_name().name() == "Event") {
        let sys = node
            .children()
            .find(|n| n.tag_name().name() == "System")
            .context("missing System")?;
        let field = |name: &str| sys.children().find(|n| n.tag_name().name() == name);
        let attr = |name, key| field(name).and_then(|n| n.attribute(key)).unwrap_or("");
        let provider = attr("Provider", "Name");
        let id: u32 = field("EventID")
            .and_then(|n| n.text())
            .context("EventID")?
            .parse()?;
        if !matches!(
            (provider, id),
            ("Microsoft-Windows-CodeIntegrity", 3076 | 3077)
                | ("Microsoft-Windows-AppLocker", 8002..=8004)
                | ("Microsoft-Windows-Security-Auditing", 4688)
        ) {
            continue;
        }
        let record = field("EventRecordID")
            .and_then(|n| n.text())
            .context("EventRecordID")?
            .parse()?;
        let data = |names: &[&str]| {
            node.descendants()
                .filter(|n| n.is_element())
                .find(|n| names.contains(&n.attribute("Name").unwrap_or(n.tag_name().name())))
                .and_then(|n| n.text())
                .unwrap_or("")
        };
        let sid = data(&["TargetUser", "SubjectUserSid", "UserSid"]);
        parsed.push((
            record,
            Event {
                event_id: id,
                provider: provider.into(),
                timestamp: chrono::DateTime::parse_from_rfc3339(attr("TimeCreated", "SystemTime"))?
                    .timestamp(),
                path: data(&["NewProcessName", "FilePath", "File Name", "FileName"]).into(),
                user_sid: if sid.is_empty() {
                    attr("Security", "UserID")
                } else {
                    sid
                }
                .into(),
                authenticode_sha256: hex::decode(
                    data(&["SHA256 Hash", "FileHash"]).trim_start_matches("0x"),
                )
                .ok()
                .filter(|v| v.len() == 32)
                .unwrap_or_default(),
                rule_id: data(&["RuleId"]).into(),
                publisher: data(&["Fqbn", "PublisherName"]).into(),
                token_elevation_type: data(&["TokenElevationType"]).into(),
                ..Default::default()
            },
        ));
    }
    Ok(parsed)
}
#[cfg(windows)]
pub fn collect(db: &mut Connection) -> Result<()> {
    use std::{path::PathBuf, process::Command};
    let exe = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?)
        .join(r"System32\wevtutil.exe");
    let mut errors = vec![];
    for (channel, ids) in [
        (
            "Microsoft-Windows-CodeIntegrity/Operational",
            "EventID=3076 or EventID=3077",
        ),
        (
            "Microsoft-Windows-AppLocker/EXE and DLL",
            "EventID=8002 or EventID=8003 or EventID=8004",
        ),
        (
            "Microsoft-Windows-AppLocker/MSI and Script",
            "EventID=8002 or EventID=8003 or EventID=8004",
        ),
        ("Security", "EventID=4688"),
    ] {
        let cursor: u64 = db
            .query_row(
                "SELECT record FROM cursor WHERE channel=?",
                [channel],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let out = Command::new(&exe)
            .args([
                "qe",
                channel,
                "/f:xml",
                "/e:Events",
                "/uni:true",
                "/c:64",
                &format!("/q:*[System[({ids}) and EventRecordID > {cursor}]]"),
            ])
            .output()?;
        if !out.status.success() {
            errors.push(channel);
            continue;
        }
        let units = out
            .stdout
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>();
        let xml = String::from_utf16(&units)?;
        if xml.trim_matches('\u{feff}').trim().is_empty() {
            continue;
        }
        let items = parse(xml.trim_start_matches('\u{feff}'))?;
        if let Some(last) = items.last().map(|(r, _)| *r) {
            let tx = db.transaction()?;
            enqueue(&tx, items.into_iter().map(|(_, e)| e).collect())?;
            tx.execute(
                "INSERT OR REPLACE INTO cursor VALUES(?,?)",
                params![channel, last],
            )?;
            tx.commit()?;
        }
    }
    ensure!(errors.is_empty(), "failed to read channels {errors:?}");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collects_and_retries() {
        let sample = r#"<Event><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4688</EventID><EventRecordID>44</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><EventData><Data Name="NewProcessName">C:\a.exe</Data></EventData></Event>"#;
        let mut events = parse(sample).unwrap();
        let (id, e) = events.pop().unwrap();
        assert_eq!(id, 44);
        assert_eq!(e.path, r"C:\a.exe");
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        let tx = db.transaction().unwrap();
        enqueue(&tx, vec![e.clone()]).unwrap();
        enqueue(&tx, vec![e]).unwrap();
        tx.commit().unwrap();
        let b = next(&db).unwrap().unwrap();
        assert_eq!(b.prev_hash, vec![0; 32]);
        assert!(ack(&db, &b, &EventAck::default()).is_err());
        assert_eq!(next(&db).unwrap(), Some(b.clone()));
        ack(
            &db,
            &b,
            &EventAck {
                last_seq: 1,
                ack_hash: b.batch_hash.clone(),
            },
        )
        .unwrap();
        assert_eq!(next(&db).unwrap().unwrap().prev_hash, b.batch_hash);
    }
}
