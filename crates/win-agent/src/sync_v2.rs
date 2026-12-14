use super::*;
use common_crypto::{BundleTarget, Disposition, Trust};
use common_proto::internal::v2::Receipt;
use prost::Message;
use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};
use win_ipc::{
    internal_v2::{self as ipc, Operation as Op},
    Frame, PipeClient,
};

async fn call(pipe: &PipeClient, op: Op) -> Result<Op> {
    let correlation_id = rand::random::<[u8; 16]>().to_vec();
    let req = ipc::InternalFrame {
        correlation_id: correlation_id.clone(),
        op: Some(op),
    };
    let res = pipe
        .exchange(&Frame::internal_v2(&req)?, Duration::from_secs(6))
        .await?
        .decode_internal_v2()?;
    ensure!(
        res.correlation_id == correlation_id,
        "broker correlation mismatch"
    );
    let op = res.op.context("missing broker operation")?;
    if let Op::Receipt(r) = &op {
        ensure!(r.error.is_empty(), "broker: {}", r.error);
    }
    Ok(op)
}
fn receipt(op: Op) -> Result<ipc::Receipt> {
    match op {
        Op::Receipt(r) => Ok(r),
        _ => anyhow::bail!("missing broker receipt"),
    }
}

async fn relay(
    db: &mut Connection,
    pipe: &PipeClient,
    c: &mut AgentGatewayClient<Channel>,
) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS pending_approval(id TEXT PRIMARY KEY,revision INTEGER NOT NULL);")?;
    let mut cursor = b"approvals:".to_vec();
    for _ in 0..32 {
        match call(pipe, Op::Poll(ipc::Poll { cursor, limit: 32 })).await? {
            Op::SubmitApproval(s) => {
                let req = ApprovalRequest::decode(s.raw_approval_request.as_slice())?;
                let id = req.request_id.clone();
                let ticket = c.request_approval(req).await?.into_inner();
                ensure!(ticket.ticket_id == id, "approval ticket mismatch");
                db.execute("INSERT OR IGNORE INTO pending_approval VALUES(?,0)", [&id])?;
                cursor = [b"approvals:", id.as_bytes()].concat();
            }
            Op::Batch(batch) => {
                if !batch.records.is_empty() {
                    ensure!(!batch.batch_id.is_empty(), "missing batch ID");
                    let events = batch
                        .records
                        .iter()
                        .map(|e| Event::decode(e.as_slice()))
                        .collect::<Result<Vec<_>, _>>()?;
                    let id = std::str::from_utf8(&batch.batch_id)?;
                    let tx = db.transaction()?;
                    if tx.execute("INSERT OR IGNORE INTO receipts VALUES(?)", [id])? == 1 {
                        win_telemetry::enqueue(&tx, events)?
                    }
                    tx.commit()?;
                    receipt(call(pipe, Op::AckBatchId(batch.batch_id)).await?)?;
                }
                break;
            }
            _ => anyhow::bail!("invalid poll reply"),
        }
    }
    let pending = db
        .prepare("SELECT id,revision FROM pending_approval ORDER BY rowid")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, revision) in pending {
        let d = c
            .get_decision(GetDecisionRequest {
                request_id: id.clone(),
                known_revision: revision,
            })
            .await?
            .into_inner();
        ensure!(
            d.revision >= revision && (d.state == "approved_grant") == !d.raw_result.is_empty(),
            "invalid decision"
        );
        let terminal = matches!(
            d.state.to_ascii_lowercase().as_str(),
            "published" | "approved_grant" | "rejected" | "expired" | "failed" | "applied"
        );
        if d.revision == revision && revision != 0 {
            continue;
        }
        let ack = receipt(
            call(
                pipe,
                Op::DecisionSync(ipc::DecisionSync {
                    request_id: id.clone(),
                    revision: d.revision,
                    state: d.state,
                    decision_note: d.decision_note,
                    error_code: d.error_code,
                    raw_grant_envelope: (!d.raw_result.is_empty()).then_some(d.raw_result),
                }),
            )
            .await?,
        )?;
        ensure!(ack.phase == "accepted", "decision not accepted");
        if terminal {
            db.execute("DELETE FROM pending_approval WHERE id=?", [id])?;
        } else {
            db.execute(
                "UPDATE pending_approval SET revision=? WHERE id=?",
                params![d.revision, id],
            )?;
        }
    }
    Ok(())
}

async fn propagate_set(
    local: &mut Local,
    cred: &CredentialsLocal,
    pipe: &PipeClient,
    hello: &impl Fn(Option<m2::SignedRevocationSet>) -> Op,
    delivered: &mut Option<m2::SignedRevocationSet>,
    set: m2::SignedRevocationSet,
) -> Result<bool> {
    let wall = store::clock(&local.db, now()?)?;
    security_state::accept(&mut local.db, &cred.root, wall, &set)?;
    if delivered.as_ref() == Some(&set) {
        return Ok(false);
    }
    local.trusted = None;
    ensure!(
        matches!(call(pipe, hello(Some(set.clone()))).await?, Op::Hello(h) if h.host_id == cred.host),
        "broker rejected revocation update"
    );
    *delivered = Some(set);
    Ok(true)
}

pub async fn sync(
    local: &mut Local,
    cred: &CredentialsLocal,
    c: &mut AgentGatewayClient<Channel>,
) -> Result<Option<bool>> {
    let (domain, generation, highest, active, phase, digest): (
        u32,
        u64,
        u64,
        u64,
        String,
        Vec<u8>,
    ) = local.db.query_row(
        "SELECT min_domain,generation,highest,active,phase,digest FROM domain_state WHERE id=1",
        [],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        },
    )?;
    if domain == 1 && !local.dir.join("build-profile").try_exists()? {
        return Ok(None);
    }
    let features = vec![1, 2, 3, 4, 5, 6, 7];
    let pipe = PipeClient::internal_v2(std::env::current_exe()?.with_file_name("nal-broker.exe"))?;
    let hello_request = |revocations| {
        Op::Hello(ipc::Hello {
            host_id: cred.host.clone(),
            features: features.clone(),
            generation,
            revocations,
        })
    };
    let latest = security_state::latest(&local.db)?;
    let wall: u64 = now()?.try_into()?;
    let had_revocations = latest.is_some();
    let mut delivered = match latest {
        Some(set)
            if m2::RevocationSet::decode(set.raw_payload.as_slice())?.expires_at_unix > wall =>
        {
            Some(set)
        }
        _ => None,
    };
    let hello = call(&pipe, hello_request(delivered.clone())).await;
    let hello = match hello {
        Ok(Op::Hello(h)) => h,
        Err(err)
            if domain == 1
                && err.chain().any(|cause| {
                    cause.downcast_ref::<std::io::Error>().is_some_and(|e| {
                        matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut | std::io::ErrorKind::NotFound
                        )
                    })
                }) =>
        {
            return Ok(None)
        }
        Err(e) => return Err(e),
        _ => anyhow::bail!("invalid v2 hello"),
    };
    ensure!(
        hello.host_id == cred.host
            && hello.generation == generation
            && [1, 2].iter().all(|f| hello.features.contains(f)),
        "broker target or capabilities mismatch"
    );
    let mut receipts = Vec::new();
    let mut active_cip_hashes = Vec::new();
    if let Some(raw) = local
        .db
        .query_row(
            "SELECT observed FROM apply_observed WHERE version=?",
            [active],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?
    {
        let v: serde_json::Value = serde_json::from_slice(&raw)?;
        if let Some(ci) = v["ci"].as_array() {
            for policy in ci {
                active_cip_hashes.push(hex::decode(
                    policy["cip_sha256"]
                        .as_str()
                        .context("invalid stored CI receipt")?,
                )?);
            }
        }
    }
    if phase == "Recovered" {
        receipts.push(Receipt {
            version: highest,
            raw_sha256: digest.clone(),
            phase: "recovery".into(),
            ..Default::default()
        });
    }
    let mut acl_cursor = None;
    if domain == 2 {
        // Leave room for the grant batch and the policy or recovery receipt in
        // the gateway's 64-receipt limit. Rotate through all ACL observations.
        let after: String = local
            .db
            .query_row(
                "SELECT grant_id FROM acl_report_cursor WHERE id=1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        for row in local
            .acl_db
            .prepare(
                "SELECT grant_id,observed FROM acl_report ORDER BY grant_id<=?, grant_id LIMIT ?",
            )?
            .query_map(params![after, 63 - grant_receipts::LIMIT], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
            })?
        {
            let (id, observed) = row?;
            acl_cursor = Some(id);
            receipts.push(Receipt {
                version: if phase == "Recovered" {
                    highest
                        .checked_sub(1)
                        .context("invalid recovered version")?
                } else {
                    highest
                },
                phase: "acl-status".into(),
                observed,
                ..Default::default()
            });
        }
    }
    if domain == 2 && phase != "Recovered" {
        let error: String = local
            .db
            .query_row(
                "SELECT error FROM apply_error WHERE version=?",
                [highest],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        let observed = local
            .db
            .query_row(
                "SELECT observed FROM apply_observed WHERE version=?",
                [highest],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_default();
        if phase != "Prepared" || !error.is_empty() {
            receipts.push(Receipt {
                version: highest,
                raw_sha256: digest.clone(),
                phase: if error.is_empty() {
                    phase.clone()
                } else {
                    "Failed".into()
                },
                error,
                observed,
                ..Default::default()
            });
        }
    }
    let cursor = grant_receipts::cursor(&local.db)?;
    let Op::GrantReceipts(batch) = call(
        &pipe,
        Op::DrainGrantReceipts(ipc::DrainGrantReceiptsRequest {
            limit: grant_receipts::LIMIT,
            ack_through_seq: cursor,
        }),
    )
    .await?
    else {
        anyhow::bail!("missing grant receipt batch")
    };
    let through = grant_receipts::validate_batch(cursor, &batch.events)?;
    let mut request = HeartbeatRequest {
        nonce: Vec::new(),
        current_version: if domain == 2 {
            active
        } else {
            store::version(&local.db)?
        },
        capabilities: Some(capabilities()?),
        capabilities_v2: 127,
        active_cip_hashes,
        grant_receipts: batch.events,
        receipts,
        clock_state: local
            .db
            .query_row("SELECT coalesce(max(stamp),0) FROM clock", [], |r| r.get(0))?,
        ..Default::default()
    };
    let mut refreshed = false;
    let (token, nonce, res) = loop {
        let challenge = receipt(
            call(
                &pipe,
                Op::Poll(ipc::Poll {
                    cursor: b"time".to_vec(),
                    limit: 1,
                }),
            )
            .await?,
        )?;
        ensure!(
            challenge.phase == "challenge" && challenge.observed.len() == 32,
            "invalid broker time challenge"
        );
        let nonce = challenge.observed;
        request.nonce.clone_from(&nonce);
        let response = c
            .heartbeat(super::heartbeat_status(&local.db, request.clone())?)
            .await?
            .into_inner();
        let mut updated = false;
        if let Some(set) = response.revocations {
            updated |=
                propagate_set(local, cred, &pipe, &hello_request, &mut delivered, set).await?;
        }
        if let Some(id) = acl_cursor.take() {
            local
                .db
                .execute("INSERT OR REPLACE INTO acl_report_cursor VALUES(1,?)", [id])?;
        }
        grant_receipts::acknowledge(&local.db, through, response.acked_grant_receipt_seq)?;
        let res = match c
            .get_bundle_v2(GetBundleV2Request {
                current_version: highest,
                generation,
            })
            .await
        {
            Ok(response) => response.into_inner(),
            Err(err) if err.code() == tonic::Code::Unimplemented && domain == 1 => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        if let Some(set) = res.revocations.clone() {
            updated |=
                propagate_set(local, cred, &pipe, &hello_request, &mut delivered, set).await?;
        }
        ensure!(
            !had_revocations || delivered.is_some(),
            "a fresh revocation set is required for broker synchronization"
        );
        if !updated {
            break (
                response.time_token.context("missing signed time")?,
                nonce,
                res,
            );
        }
        // A changed revocation list invalidates the broker's outstanding challenge.
        ensure!(
            !refreshed,
            "revocations changed again during time synchronization"
        );
        refreshed = true;
        request.grant_receipts.clear();
        request.receipts.clear();
    };
    let revoked = security_state::key_ids(&local.db)?;
    let trust_at = |t| Trust {
        roots: std::slice::from_ref(&cred.root),
        revoked_key_ids: &revoked,
        trusted_unix_seconds: t,
    };
    let signed =
        match common_crypto::verify_time_token(&token, &trust_at(now()?), &cred.host, &nonce) {
            Err(common_crypto::Error::Time) => {
                tokio::time::sleep(Duration::from_secs(5)).await;
                common_crypto::verify_time_token(&token, &trust_at(now()?), &cred.host, &nonce)?
            }
            other => other?,
        };
    local.trusted = Some((
        signed.server_time,
        signed.expires_at,
        std::time::Instant::now(),
    ));
    let time = store::clock(&local.db, signed.server_time.max(now()?))?;
    let raw =
        match res.result {
            Some(get_bundle_v2_response::Result::RawEnvelope(raw)) => Some(raw),
            Some(get_bundle_v2_response::Result::NotModified(true))
                if domain == 2 && phase != "Recovered" =>
            {
                Some(local.db.query_row(
                    "SELECT envelope FROM domain_state WHERE id=1",
                    [],
                    |r| r.get(0),
                )?)
            }
            Some(get_bundle_v2_response::Result::NotModified(true)) => None,
            _ => anyhow::bail!("invalid v2 policy response"),
        };
    let Some(raw) = raw else {
        if phase == "Recovered" {
            crate::acl_windows::revoke_due(local, None)?;
            receipt(call(&pipe, Op::DisableReason("recovery policy active".into())).await?)?;
        }
        return Ok(Some(domain == 2));
    };
    ensure!(
        !local.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM recovery_receipt WHERE phase='Applying')",
            [],
            |r| r.get::<_, bool>(0)
        )?,
        "independent recovery must resume before policy sync"
    );
    let trust = trust_at(time);
    let target = BundleTarget {
        host: &cred.host,
        group: &cred.group,
        generation,
        features: &features,
    };
    let (bundle, disposition) = domain::prepare(&mut local.db, &trust, &target, &raw)?;
    let digest = Sha256::digest(&raw).to_vec();
    let clock_ack = receipt(
        call(
            &pipe,
            Op::Receipt(ipc::Receipt {
                phase: "time".into(),
                observed: token.encode_to_vec(),
                ..Default::default()
            }),
        )
        .await?,
    )?;
    ensure!(clock_ack.phase == "time", "clock sync failed");
    let prepared = receipt(call(&pipe, Op::Install(ipc::Install { raw_envelope: raw })).await?)?;
    ensure!(
        prepared.version == bundle.version
            && prepared.raw_sha256 == digest
            && matches!(prepared.phase.as_str(), "prepared" | "applied"),
        "broker preparation mismatch"
    );
    if disposition != Disposition::Acknowledge || prepared.phase != "applied" {
        let profile = fs::read_to_string(local.dir.join("build-profile"))
            .context("missing protected build-profile")?;
        local
            .db
            .execute("UPDATE domain_state SET phase='Applying' WHERE id=1", [])?;
        crate::acl_windows::withdraw_superseded(local, &bundle, &cred.host, time)?;
        let audit = bundle.recovery_manifest_digest == [0; 32];
        let admin = if audit {
            wdac_engine::apply_audit_bundle(&local.dir, &mut local.db, &bundle, profile.trim())?;
            admins::reconcile(&local.db, &bundle, &[])?
        } else {
            let kit = wdac_engine::kit::load(
                &local.dir.join("artifacts"),
                None,
                &bundle,
                &trust,
                &cred.host,
                profile.trim(),
            )?;
            security_state::arm(&local.db, &digest, &kit.manifest.arm_nonce)?;
            for xml in kit.apps {
                wdac_engine::apply_app_xml(&mut local.db, &xml, false)?;
            }
            wdac_engine::install_cips(&local.dir, &kit.policies, false)?;
            admins::reconcile(&local.db, &bundle, &kit.manifest.allowed_recovery_sids)?
        };
        let fresh = local
            .trusted
            .and_then(|(start, exp, t)| {
                start
                    .checked_add(t.elapsed().as_secs().try_into().ok()?)
                    .filter(|now| *now <= exp)
            })
            .context("time token expired during OS deployment")?;
        ensure!(fresh < bundle.expires, "bundle expired during deployment");
        let acl = crate::acl_windows::reconcile(local, &bundle, &cred.host, fresh)?;
        let mut ci = Vec::new();
        for a in bundle
            .artifacts
            .iter()
            .filter(|a| a.build_profile == profile.trim() && a.kind.starts_with("wdac-"))
        {
            let id = uuid::Uuid::parse_str(&a.policy_guid)?;
            let path = wdac_engine::system32()?
                .join(r"CodeIntegrity\CiPolicies\Active")
                .join(format!("{{{id}}}.cip"));
            ci.push(serde_json::json!({"policy_id":id.to_string(),"version_ex":a.version_ex,"cip_sha256":hex::encode(win_common::sha256_reader(fs::File::open(path)?)?)}));
        }
        let observed = serde_json::to_vec(
            &serde_json::json!({"profile":profile.trim(),"admins":admin,"acl_status":acl,"modes":bundle.collection_modes,"ci":ci}),
        )?;
        local.db.execute(
            "INSERT OR REPLACE INTO apply_observed VALUES(?,?)",
            params![bundle.version, observed],
        )?;
        let ack = receipt(
            call(
                &pipe,
                Op::Receipt(ipc::Receipt {
                    version: bundle.version,
                    raw_sha256: digest.clone(),
                    phase: "applied".into(),
                    observed,
                    ..Default::default()
                }),
            )
            .await?,
        )?;
        ensure!(
            ack.version == bundle.version && ack.raw_sha256 == digest && ack.phase == "applied",
            "activation receipt mismatch"
        );
        local.db.execute(
            "UPDATE domain_state SET phase='Applied',active=highest WHERE id=1 AND digest=?",
            [digest],
        )?;
    } else {
        // On upgrade an already applied bundle may predate the protected arm journal.
        if bundle.recovery_manifest_digest != [0; 32]
            && !local.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM recovery_arm WHERE bundle_digest=?)",
                [&digest],
                |r| r.get::<_, bool>(0),
            )?
        {
            let profile = fs::read_to_string(local.dir.join("build-profile"))?;
            let kit = wdac_engine::kit::load(
                &local.dir.join("artifacts"),
                None,
                &bundle,
                &trust,
                &cred.host,
                profile.trim(),
            )?;
            security_state::arm(&local.db, &digest, &kit.manifest.arm_nonce)?;
        }
        crate::acl_windows::reconcile(local, &bundle, &cred.host, time)?;
    }
    local
        .db
        .execute("DELETE FROM apply_error WHERE version=?", [bundle.version])?;
    relay(&mut local.db, &pipe, c).await?;
    Ok(Some(true))
}
