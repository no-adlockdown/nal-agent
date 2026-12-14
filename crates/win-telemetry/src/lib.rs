use anyhow::{ensure, Context, Result};
use common_proto::{Event, EventAck, EventBatch};
use prost::Message;
use rusqlite::{params, Connection, OptionalExtension, Transaction};

pub fn init(db: &Connection) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS chain(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, hash BLOB NOT NULL);
      INSERT OR IGNORE INTO chain VALUES(1,0,zeroblob(32));
      CREATE TABLE IF NOT EXISTS queue(seq INTEGER PRIMARY KEY, batch BLOB NOT NULL);
      CREATE TABLE IF NOT EXISTS queued_at(seq INTEGER PRIMARY KEY, stamp INTEGER NOT NULL);
      CREATE TRIGGER IF NOT EXISTS stamp_queue AFTER INSERT ON queue BEGIN
        INSERT INTO queued_at VALUES(new.seq,unixepoch());
      END;
      CREATE TRIGGER IF NOT EXISTS clear_queue AFTER DELETE ON queue BEGIN
        DELETE FROM queued_at WHERE seq=old.seq;
      END;
      CREATE TABLE IF NOT EXISTS collection(channel TEXT PRIMARY KEY, stamp INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS anchor(channel TEXT PRIMARY KEY,record INTEGER NOT NULL,stamp INTEGER NOT NULL,event_id INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS cursor(channel TEXT PRIMARY KEY, record INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS receipts(batch_id TEXT PRIMARY KEY);")?;
    Ok(())
}
pub fn enqueue(tx: &Transaction, mut events: Vec<Event>) -> Result<()> {
    if events.is_empty() {
        return Ok(());
    }
    ensure!(
        !tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM queue LIMIT 1 OFFSET 4095)",
            [],
            |r| r.get::<_, bool>(0)
        )?,
        "telemetry backlog full (4096 batches), cursor retained"
    );
    let (seq, prev): (u64, Vec<u8>) =
        tx.query_row("SELECT seq,hash FROM chain WHERE id=1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    for (i, e) in events.iter_mut().enumerate() {
        e.sequence = seq
            .checked_add(i as u64 + 1)
            .filter(|n| *n <= i64::MAX as u64)
            .context("sequence exhausted")?;
    }
    let last = events.last().unwrap().sequence;
    let mut batch = EventBatch {
        first_seq: seq + 1,
        events,
        prev_hash: prev,
        batch_hash: vec![],
    };
    batch.batch_hash = common_crypto::batch_digest(&batch).to_vec();
    ensure!(
        batch.encoded_len() <= common_proto::MAX_GRPC_MESSAGE,
        "event batch exceeds transport limit"
    );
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
    let deleted = db.execute(
        "DELETE FROM queue WHERE seq=? AND batch=? AND seq=(SELECT min(seq) FROM queue)",
        params![b.first_seq, b.encode_to_vec()],
    )?;
    ensure!(deleted == 1, "acknowledged batch is not the queue head");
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
                | ("Microsoft-Windows-AppLocker", 8002..=8007)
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
const CHANNELS: [(&str, &str); 4] = [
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
        "EventID=8005 or EventID=8006 or EventID=8007",
    ),
    ("Security", "EventID=4688"),
];

/// Queue batches, oldest enqueue time (0 if unknown), last successful tick,
/// then signed channel poll times in CHANNELS order. Negative means failure.
pub fn health(db: &Connection) -> Result<String> {
    let (depth,stamp):(i64,i64)=db.query_row("SELECT (SELECT count(*) FROM queue),coalesce((SELECT stamp FROM queued_at WHERE seq=(SELECT min(seq) FROM queue)),0)",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let mut values = vec![depth, stamp];
    for name in std::iter::once("sync").chain(CHANNELS.map(|c| c.0)) {
        values.push(
            db.query_row(
                "SELECT stamp FROM collection WHERE channel=?",
                [name],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0),
        );
    }
    Ok(values
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(","))
}
pub fn synchronized(db: &Connection) -> Result<()> {
    db.execute(
        "INSERT OR REPLACE INTO collection VALUES('sync',unixepoch())",
        [],
    )?;
    Ok(())
}

// Query includes the last accepted record. A missing anchor can mean log
// rollover or a clear. Report uncertainty once and re-read from the oldest
// available record on the next poll instead of guessing how many are lost.
#[cfg(any(windows, test))]
fn store_page(
    db: &mut Connection,
    channel: &str,
    cursor: u64,
    mut items: Vec<(u64, Event)>,
) -> Result<()> {
    ensure!(
        items.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "invalid channel order"
    );
    if cursor != 0 {
        let expected: Option<(i64, u32)> = db
            .query_row(
                "SELECT stamp,event_id FROM anchor WHERE channel=? AND record=?",
                params![channel, cursor],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let matches = items.first().is_some_and(|(record, e)| {
            *record == cursor && expected.is_none_or(|a| a == (e.timestamp, e.event_id))
        });
        if !matches {
            let tx = db.transaction()?;
            let timestamp = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
            enqueue(
                &tx,
                vec![Event {
                    provider: "NAL.Telemetry".into(),
                    event_id: 1,
                    timestamp,
                    path: channel.into(),
                    ..Default::default()
                }],
            )?;
            ensure!(
                tx.execute(
                    "DELETE FROM cursor WHERE channel=? AND record=?",
                    params![channel, cursor]
                )? == 1,
                "stale cursor"
            );
            tx.execute("DELETE FROM anchor WHERE channel=?", [channel])?;
            tx.commit()?;
            anyhow::bail!("channel continuity unknown");
        }
        items.remove(0);
    }
    if let Some((last, stamp, id)) = items.last().map(|(n, e)| (*n, e.timestamp, e.event_id)) {
        let tx = db.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO anchor VALUES(?,?,?,?)",
            params![channel, last, stamp, id],
        )?;
        enqueue(&tx, items.into_iter().map(|(_, e)| e).collect())?;
        tx.execute(
            "INSERT OR REPLACE INTO cursor VALUES(?,?)",
            params![channel, last],
        )?;
        tx.commit()?;
    }
    Ok(())
}

#[cfg(any(test, windows))]
fn channel_page(channel: &str, output: &[u8]) -> Result<Vec<(u64, Event)>> {
    ensure!(output.len() % 2 == 0, "truncated event output");
    let units = output
        .chunks_exact(2)
        .map(|p| u16::from_le_bytes([p[0], p[1]]))
        .collect::<Vec<_>>();
    let xml = String::from_utf16(&units)?;
    let xml = xml.trim_start_matches('\u{feff}').trim();
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("Events")
            && root.children().all(|n| n.has_tag_name("Event")
                || (n.is_text() && n.text().is_none_or(|s| s.trim().is_empty()))),
        "invalid event envelope"
    );
    let items = parse(xml)?;
    ensure!(
        items.len() == root.children().filter(|n| n.is_element()).count() && items.len() <= 65,
        "unrecognized channel records"
    );
    for (_, e) in &items {
        let expected = match e.event_id {
            3076 | 3077 => CHANNELS[0].0,
            8002..=8004 => CHANNELS[1].0,
            8005..=8007 => CHANNELS[2].0,
            4688 => CHANNELS[3].0,
            _ => anyhow::bail!("unexpected channel event"),
        };
        ensure!(expected == channel, "event channel mismatch");
    }
    Ok(items)
}

#[cfg(windows)]
pub fn collect(db: &mut Connection) -> Result<()> {
    use std::{path::PathBuf, process::Command};
    let exe = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?)
        .join(r"System32\wevtutil.exe");
    let mut errors = vec![];
    for (channel, ids) in CHANNELS {
        let result = (|| -> Result<()> {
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
                    "/c:65",
                    &format!("/q:*[System[({ids}) and EventRecordID >= {cursor}]]"),
                ])
                .output()?;
            if !out.status.success() {
                anyhow::bail!("channel query failed");
            }
            let items = channel_page(channel, &out.stdout)?;
            store_page(db, channel, cursor, items)
        })();
        db.execute(
            "INSERT OR REPLACE INTO collection VALUES(?,unixepoch()*?)",
            params![channel, if result.is_ok() { 1 } else { -1 }],
        )?;
        if result.is_err() {
            errors.push(channel);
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

#[cfg(test)]
mod resilience {
    use super::*;
    #[test]
    fn both_applocker_channels() -> Result<()> {
        for id in 8002..=8007 {
            let index = if id < 8005 { 1 } else { 2 };
            assert!(CHANNELS[index].1.contains(&format!("EventID={id}")));
            assert!(!CHANNELS[3 - index].1.contains(&format!("EventID={id}")));
            let sample = format!(
                r#"<Event><System><Provider Name="Microsoft-Windows-AppLocker"/><EventID>{id}</EventID><EventRecordID>12</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System><UserData><RuleAndFileData><FilePath>demo</FilePath></RuleAndFileData></UserData></Event>"#
            );
            let events = parse(&sample)?;
            assert_eq!(events[0].1.event_id, id);
            assert_eq!(events[0].1.path, "demo");
        }
        Ok(())
    }
    #[test]
    fn storage_failure_backpressure_and_order() -> Result<()> {
        let mut c = Connection::open_in_memory()?;
        init(&c)?;
        let tx = c.transaction()?;
        for _ in 0..2 {
            enqueue(&tx, vec![Event::default()])?;
        }
        tx.commit()?;
        let b = next(&c)?.unwrap();
        let other = EventBatch::decode(
            c.query_row("SELECT batch FROM queue WHERE seq=2", [], |r| {
                r.get::<_, Vec<u8>>(0)
            })?
            .as_slice(),
        )?;
        let receipt = |b: &EventBatch| EventAck {
            last_seq: b.first_seq,
            ack_hash: b.batch_hash.clone(),
        };
        assert!(ack(&c, &other, &receipt(&other)).is_err());
        c.execute_batch("PRAGMA query_only=1")?;
        assert!(ack(&c, &b, &receipt(&b)).is_err());
        c.execute_batch("PRAGMA query_only=0")?;
        assert_eq!(next(&c)?, Some(b.clone()));
        c.execute_batch("WITH RECURSIVE n(i) AS (SELECT 3 UNION ALL SELECT i+1 FROM n WHERE i<4096) INSERT INTO queue SELECT i,x'00' FROM n")?;
        assert!(enqueue(&c.transaction()?, vec![Event::default()]).is_err());
        assert!(health(&c)?.starts_with("4096,"));
        ack(&c, &b, &receipt(&b))?;
        assert_eq!(next(&c)?, Some(other.clone()));
        ack(&c, &other, &receipt(&other))?;
        assert!(health(&c)?.starts_with("4094,"));
        assert_eq!(
            c.query_row("SELECT seq FROM chain", [], |r| r.get::<_, i64>(0))?,
            2
        );
        Ok(())
    }
}

#[test]
fn rollover_is_distinct_from_an_idle_channel() -> Result<()> {
    let mut c = Connection::open_in_memory()?;
    init(&c)?;
    let channel = CHANNELS[2].0;
    let event = Event {
        provider: "Microsoft-Windows-AppLocker".into(),
        event_id: 8006,
        ..Default::default()
    };
    let anchor = (18, event.clone());
    store_page(&mut c, channel, 0, vec![anchor.clone()])?;
    store_page(&mut c, channel, 18, vec![anchor])?;
    assert!(health(&c)?.starts_with("1,"));
    c.execute_batch("PRAGMA query_only=ON")?;
    assert!(store_page(&mut c, channel, 18, vec![]).is_err());
    c.execute_batch("PRAGMA query_only=OFF")?;
    assert_eq!(
        c.query_row("SELECT record FROM cursor", [], |r| r.get::<_, usize>(0))?,
        18
    );
    assert!(store_page(&mut c, channel, 18, vec![]).is_err());
    assert_eq!(
        c.query_row("SELECT count(*) FROM cursor", [], |r| r.get::<_, usize>(0))?,
        0
    );
    store_page(&mut c, channel, 0, vec![(1, event)])?;
    let b = next(&c)?.unwrap();
    ack(
        &c,
        &b,
        &EventAck {
            last_seq: 1,
            ack_hash: b.batch_hash.clone(),
        },
    )?;
    let gap = next(&c)?.unwrap();
    assert_eq!(gap.events[0].provider, "NAL.Telemetry");
    assert_eq!(gap.events[0].path, channel);
    assert_eq!(
        c.query_row("SELECT record FROM cursor", [], |r| r.get::<_, usize>(0))?,
        1
    );
    let reused = Event {
        timestamp: 12,
        event_id: 8007,
        ..Default::default()
    };
    assert!(store_page(&mut c, channel, 1, vec![(1, reused)]).is_err());
    assert_eq!(
        c.query_row("SELECT count(*) FROM cursor", [], |r| r.get::<_, usize>(0))?,
        0
    );
    Ok(())
}

#[test]
fn initial_channel_page_and_empty_envelopes() -> Result<()> {
    let channel = CHANNELS[2].0;
    let bytes = |xml: &str| {
        xml.encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    };
    for bad in ["", " ", "<Error/>", "<Events><Error/></Events>"] {
        assert!(channel_page(channel, &bytes(bad)).is_err());
    }
    assert!(channel_page(channel, &bytes("<Events/>"))?.is_empty());
    let records=(1..=65).map(|id|format!(r#"<Event><System><Provider Name="Microsoft-Windows-AppLocker"/><EventID>8006</EventID><EventRecordID>{id}</EventRecordID><TimeCreated SystemTime="2026-01-01T00:00:00Z"/></System></Event>"#)).collect::<String>();
    let page = bytes(&format!("<Events>{records}</Events>"));
    assert!(channel_page(CHANNELS[1].0, &page).is_err());
    let mut db = Connection::open_in_memory()?;
    init(&db)?;
    store_page(&mut db, channel, 0, channel_page(channel, &page)?)?;
    let batch = next(&db)?.unwrap();
    assert_eq!(batch.events.len(), 65);
    assert_eq!(batch.events[64].sequence, 65);
    Ok(())
}
