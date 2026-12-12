use anyhow::{ensure, Context, Result};
use common_proto::m2::GrantReceiptEvent;
use rusqlite::{Connection, OptionalExtension};

pub const LIMIT: u32 = 32;

pub fn cursor(db: &Connection) -> Result<u64> {
    Ok(db
        .query_row("SELECT seq FROM grant_ack WHERE id=1", [], |r| r.get(0))
        .optional()?
        .unwrap_or(0))
}

pub fn validate_batch(mut seq: u64, events: &[GrantReceiptEvent]) -> Result<u64> {
    ensure!(
        events.len() <= LIMIT as usize,
        "oversized grant receipt batch"
    );
    for event in events {
        seq = seq
            .checked_add(1)
            .context("grant receipt sequence overflow")?;
        ensure!(
            seq == event.seq && common_policy::validate_grant_receipt(event),
            "invalid grant receipt or sequence gap"
        );
    }
    Ok(seq)
}

pub fn acknowledge(db: &Connection, through: u64, ack: u64) -> Result<()> {
    ensure!(ack <= through, "grant ACK exceeds relayed batch");
    if ack != 0 {
        db.execute("INSERT INTO grant_ack VALUES(1,?) ON CONFLICT(id) DO UPDATE SET seq=max(seq,excluded.seq)", [ack])?;
    }
    Ok(())
}
