use anyhow::Result;
use common_crypto::*;
use common_proto::{m2::*, *};
use ed25519_dalek::SigningKey;
use prost::Message;
use rusqlite::Connection;
use sha2::{Digest, Sha256};
use win_agent::{grant_receipts, security_state};

const HOST: &str = "endpoint";
const GUID: &str = "12345678-1234-4321-8123-123456789abc";

fn root() -> SigningKey {
    SigningKey::from_bytes(&[42; 32])
}

fn revoke(db: &mut Connection, epoch: u64, id: &str) -> Result<SignedRevocationSet> {
    let signed = sign_revocation_set(
        &root(),
        &RevocationSet {
            epoch,
            revoked_key_ids: vec![id.into()],
            issued_at_unix: 1,
            expires_at_unix: 100,
        },
    )?;
    security_state::accept(db, &root().verifying_key(), 20, &signed)?;
    Ok(signed)
}

#[test]
fn revocation_epoch_and_wire_payload_survive_restart() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let mut db = Connection::open(file.path())?;
    security_state::init(&db)?;
    let signed = revoke(&mut db, 2, "BundleV2")?;
    drop(db);
    let mut db = Connection::open(file.path())?;
    security_state::accept(&mut db, &root().verifying_key(), 20, &signed)?;
    assert!(revoke(&mut db, 1, "older").is_err());
    assert!(revoke(&mut db, 2, "equivocation").is_err());
    assert!(security_state::accept(
        &mut db,
        &SigningKey::from_bytes(&[0; 32]).verifying_key(),
        20,
        &signed
    )
    .is_err());
    assert!(security_state::accept(&mut db, &root().verifying_key(), 100, &signed).is_err());
    assert_eq!(security_state::key_ids(&db)?, ["BundleV2"]);
    assert_eq!(security_state::latest(&db)?, Some(signed));
    revoke(&mut db, u64::MAX, "latest")?;
    assert!(revoke(&mut db, u64::MAX - 1, "older").is_err());
    Ok(())
}

#[test]
fn relay_replays_until_contiguous_server_ack_is_durable() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    let db = Connection::open(file.path())?;
    security_state::init(&db)?;
    let event = |seq| GrantReceiptEvent {
        seq,
        grant_id: GUID.into(),
        request_id: GUID.into(),
        phase: "GrantConsumed".into(),
        grant_envelope_sha256: vec![0; 32],
        occurred_at_unix: 10,
        ..Default::default()
    };
    let batch = [event(1), event(2)];
    let through = grant_receipts::validate_batch(grant_receipts::cursor(&db)?, &batch)?;
    assert!(grant_receipts::validate_batch(0, &batch[1..]).is_err());
    assert!(grant_receipts::validate_batch(0, &[event(1), event(1)]).is_err());
    let mut malformed = event(1);
    malformed.phase = "unknown".into();
    assert!(grant_receipts::validate_batch(0, &[malformed]).is_err());
    assert!(grant_receipts::acknowledge(&db, through, 3).is_err());
    assert_eq!(grant_receipts::cursor(&db)?, 0);
    grant_receipts::acknowledge(&db, through, 1)?;
    drop(db);
    let db = Connection::open(file.path())?;
    let cursor = grant_receipts::cursor(&db)?;
    assert_eq!(cursor, 1);
    let through = grant_receipts::validate_batch(cursor, &batch[1..])?;
    grant_receipts::acknowledge(&db, through, 2)?;
    grant_receipts::acknowledge(&db, through, 1)?;
    assert_eq!(grant_receipts::cursor(&db)?, 2);
    Ok(())
}

fn cert(usage: PayloadType) -> (SigningKey, SignedKeyCert) {
    let key = SigningKey::from_bytes(&[usage as u8; 32]);
    let cert = certify(
        &root(),
        &KeyCert {
            key_id: format!("{usage:?}"),
            public_key: key.verifying_key().to_bytes().to_vec(),
            usages: vec![usage as i32],
            not_before: 1,
            not_after: 100,
        },
    );
    (key, cert)
}

#[test]
fn independent_loader_checks_expiry_revocations_and_armed_images() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let hash = |b: &[u8]| Sha256::digest(b).to_vec();
    let write = |b: &[u8]| std::fs::write(dir.path().join(format!("{:x}", Sha256::digest(b))), b);
    let ci = |version, audit| {
        format!(r#"<SiPolicy xmlns="urn:schemas-microsoft-com:sipolicy"><PolicyID>{{{GUID}}}</PolicyID><BasePolicyID>{{{GUID}}}</BasePolicyID><VersionEx>0.0.0.{version}</VersionEx>{}</SiPolicy>"#,
        if audit {"<Rules><Rule><Option>Enabled:Audit Mode</Option></Rule></Rules>"} else {""}).into_bytes()
    };
    let normal = ci(7, false);
    let emergency = ci(8, true);
    let mut bundle = BundleV2 {
        schema_major: 2,
        group_id: "lab".into(),
        host_ids: vec![HOST.into()],
        version: 7,
        issued: 1,
        expires: 10,
        target_generation: 1,
        ..Default::default()
    };
    let mut audit_xml = String::from("<AppLockerPolicy>");
    for name in ["Exe", "Msi", "Dll", "Appx", "Script"] {
        let element = format!(r#"<RuleCollection Type="{name}" EnforcementMode="AuditOnly"/>"#);
        audit_xml.push_str(&element);
        let xml = format!("<AppLockerPolicy>{element}</AppLockerPolicy>").into_bytes();
        bundle.artifacts.push(Artifact {
            kind: format!("applocker-{name}"),
            build_profile: "lab".into(),
            version_ex: 7,
            sha256: hash(&xml),
            source: Some(artifact::Source::InlineXml(xml)),
            ..Default::default()
        });
        bundle.collection_modes.push(Mode {
            collection: name.into(),
            mode: "Audit".into(),
        });
    }
    audit_xml.push_str("</AppLockerPolicy>");
    bundle.collection_modes.push(Mode {
        collection: "WDAC".into(),
        mode: "Enforce".into(),
    });
    bundle.artifacts.push(Artifact {
        kind: "wdac-base".into(),
        build_profile: "lab".into(),
        policy_guid: GUID.into(),
        base_guid: GUID.into(),
        version_ex: 7,
        sha256: hash(&normal),
        source: Some(artifact::Source::InlineXml(normal.clone())),
    });
    let manifest = RecoveryManifest {
        normal_bundle_version: 7,
        recovery_bundle_version: 8,
        host_ids: vec![HOST.into()],
        issued: 5,
        expires: 50,
        allowed_recovery_sids: vec!["S-1-5-18".into()],
        arm_nonce: vec![9; 32],
        applocker_audit_xml_sha256: hash(audit_xml.as_bytes()),
        applocker_audit_xml: audit_xml.into_bytes(),
        cip_bindings: vec![CipBinding {
            policy_guid: GUID.into(),
            base_guid: GUID.into(),
            build_profile: "lab".into(),
            normal_version_ex: 7,
            recovery_version_ex: 8,
            normal_xml_sha256: hash(&normal),
            recovery_xml_sha256: hash(&emergency),
            normal_cip_sha256: hash(b"normal"),
            recovery_cip_sha256: hash(b"recovery"),
        }],
        ..Default::default()
    };
    let (key, c) = cert(PayloadType::RecoveryManifest);
    let raw_manifest = sign_recovery_manifest(&key, &c, &manifest).encode_to_vec();
    for blob in [&raw_manifest[..], &emergency, b"normal", b"recovery"] {
        write(blob)?;
    }
    bundle.recovery_manifest_digest = hash(&raw_manifest);
    let (key, c) = cert(PayloadType::BundleV2);
    let raw = sign_bundle_v2(&key, &c, &bundle).encode_to_vec();
    let floor = BundleFloor {
        highest_seen: 7,
        min_domain: 2,
        digest: Sha256::digest(&raw).into(),
        phase: Phase::Applied,
    };
    let mut db = Connection::open_in_memory()?;
    security_state::init(&db)?;
    security_state::arm(&db, &floor.digest, &manifest.arm_nonce)?;
    assert!(security_state::arm(&db, &[1; 32], &manifest.arm_nonce).is_err());
    let check = |now, ids: &[String], nonce, host: &str, sid: &str| {
        let t = Trust {
            roots: &[root().verifying_key()],
            revoked_key_ids: ids,
            trusted_unix_seconds: now,
        };
        let target = BundleTarget {
            host,
            group: "lab",
            generation: 1,
            features: &[],
        };
        wdac_engine::kit::load_for_break_glass(
            dir.path(),
            None,
            &raw,
            &t,
            &target,
            &floor,
            &nonce,
            &[sid],
            "lab",
        )
    };
    let nonce: [u8; 32] = db.query_row(
        "SELECT nonce FROM recovery_arm WHERE bundle_digest=?",
        [floor.digest],
        |r| r.get(0),
    )?;
    check(20, &[], nonce, HOST, "S-1-5-18")?;
    assert!(check(50, &[], nonce, HOST, "S-1-5-18").is_err());
    assert!(check(20, &[], [0; 32], HOST, "S-1-5-18").is_err());
    assert!(check(20, &[], nonce, "other", "S-1-5-18").is_err());
    assert!(check(20, &[], nonce, HOST, "S-1-5-19").is_err());
    for (epoch, id) in [(1, "BundleV2"), (2, "RecoveryManifest")] {
        revoke(&mut db, epoch, id)?;
        assert!(check(20, &security_state::key_ids(&db)?, nonce, HOST, "S-1-5-18").is_err());
    }
    std::fs::write(
        dir.path()
            .join(format!("{:x}", Sha256::digest(b"recovery"))),
        b"changed",
    )?;
    assert!(check(20, &[], nonce, HOST, "S-1-5-18").is_err());
    Ok(())
}
