use anyhow::Result;
use common_proto::{Event, EventAck};
use rusqlite::Connection;
use win_telemetry::{ack, enqueue, init, next};

#[test]
fn interrupted_ack_replays_original_bytes() -> Result<()> {
    const KEY: &str = "NAL_TEST_CHILD_DIRECTORY";
    if let Some(dir) = std::env::var_os(KEY) {
        std::fs::File::create_new(std::path::Path::new(&dir).join("queue"))?;
        let mut db = Connection::open(std::path::Path::new(&dir).join("queue"))?;
        init(&db)?;
        let tx = db.transaction()?;
        enqueue(
            &tx,
            vec![Event {
                event_id: 8007,
                ..Default::default()
            }],
        )?;
        tx.commit()?;
        let batch = next(&db)?.unwrap();
        let tx = db.transaction()?;
        ack(
            &tx,
            &batch,
            &EventAck {
                last_seq: 1,
                ack_hash: batch.batch_hash.clone(),
            },
        )?;
        assert!(next(&tx)?.is_none());
        // Deliberately skip destructors before the ACK transaction commits.
        std::process::exit(71);
    }
    let dir = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", "interrupted_ack_replays_original_bytes"])
        .env(KEY, dir.path())
        .status()?;
    assert_eq!(status.code(), Some(71));
    let db = Connection::open(dir.path().join("queue"))?;
    let batch = next(&db)?.unwrap();
    assert_eq!(batch.events[0].event_id, 8007);
    assert_eq!(batch.batch_hash, common_crypto::batch_digest(&batch));
    ack(
        &db,
        &batch,
        &EventAck {
            last_seq: 1,
            ack_hash: batch.batch_hash.clone(),
        },
    )?;
    drop(db);
    assert!(next(&Connection::open(dir.path().join("queue"))?)?.is_none());
    Ok(())
}
