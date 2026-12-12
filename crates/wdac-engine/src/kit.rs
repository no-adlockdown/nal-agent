use anyhow::{ensure, Context, Result};
use common_crypto::{verify_cip_bytes, verify_recovery_manifest, Trust};
use common_proto::m2::{artifact, Artifact, BundleV2, CipBinding, RecoveryManifest};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};
use uuid::Uuid;

fn read_verified(path: &Path, digest: &[u8], limit: u64) -> Result<Vec<u8>> {
    ensure!(digest.len() == 32, "invalid content address");
    let mut bytes = Vec::new();
    File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit && Sha256::digest(&bytes).as_slice() == digest,
        "artifact size or SHA-256 mismatch at {}",
        path.display()
    );
    Ok(bytes)
}
fn blob(dir: &Path, digest: &[u8]) -> Result<Vec<u8>> {
    read_verified(&dir.join(hex::encode(digest)), digest, 32 * 1024 * 1024)
}
pub fn xml(dir: &Path, a: &Artifact) -> Result<Vec<u8>> {
    match &a.source {
        Some(artifact::Source::InlineXml(bytes))
            if Sha256::digest(bytes).as_slice() == a.sha256 =>
        {
            Ok(bytes.clone())
        }
        Some(artifact::Source::BlobRef(d)) if d == &a.sha256 => blob(dir, d),
        _ => anyhow::bail!("artifact source does not match XML digest"),
    }
}

pub struct PolicyPair {
    pub id: Uuid,
    pub normal: Vec<u8>,
    pub recovery: Vec<u8>,
    pub normal_version: u64,
    pub recovery_version: u64,
}
pub struct Kit {
    pub policies: Vec<PolicyPair>,
    pub apps: Vec<Vec<u8>>,
    pub manifest: RecoveryManifest,
    raw_manifest: Vec<u8>,
    sources: Vec<(String, Vec<u8>, Vec<u8>)>,
}
fn verify_image(
    binding: &CipBinding,
    recovery: bool,
    xml: &[u8],
    cip: &[u8],
    audit: bool,
) -> Result<()> {
    let doc = roxmltree::Document::parse(std::str::from_utf8(xml)?)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name(("urn:schemas-microsoft-com:sipolicy", "SiPolicy")),
        "unexpected CI XML"
    );
    let field = |name: &str| -> Result<&str> {
        let mut nodes = root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == name);
        let text = nodes
            .next()
            .and_then(|n| n.text())
            .context("missing CI metadata")?;
        ensure!(nodes.next().is_none(), "duplicate CI metadata");
        Ok(text)
    };
    let policy = Uuid::parse_str(field("PolicyID")?)?;
    let base = Uuid::parse_str(field("BasePolicyID")?)?;
    if policy == base {
        let observed = root
            .children()
            .filter(|n| n.has_tag_name("Rules"))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name("Rule"))
            .flat_map(|n| n.children())
            .any(|n| n.has_tag_name("Option") && n.text() == Some("Enabled:Audit Mode"));
        ensure!(observed == audit, "CI audit option mismatch");
    }
    let parts = field("VersionEx")?
        .split('.')
        .map(str::parse::<u16>)
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(parts.len() == 4, "invalid CI version");
    let version = parts.iter().fold(0u64, |n, v| (n << 16) | u64::from(*v));
    verify_cip_bytes(
        binding,
        recovery,
        &policy.to_string(),
        &base.to_string(),
        version,
        xml,
        cip,
    )?;
    Ok(())
}

pub fn load(
    dir: &Path,
    manifest_path: Option<&Path>,
    b: &BundleV2,
    t: &Trust<'_>,
    host: &str,
    profile: &str,
) -> Result<Kit> {
    let address = dir.join(hex::encode(&b.recovery_manifest_digest));
    let raw = read_verified(
        manifest_path.unwrap_or(&address),
        &b.recovery_manifest_digest,
        common_proto::MAX_ENVELOPE_BYTES as u64,
    )?;
    let manifest = verify_recovery_manifest(&raw, t, b, host)?.payload;
    let mut collections = std::collections::BTreeSet::new();
    let mut apps = Vec::new();
    let mut policies = Vec::new();
    let mut sources = Vec::new();
    for artifact in b.artifacts.iter().filter(|a| a.build_profile == profile) {
        let normal_xml = xml(dir, artifact)?;
        if let Some(collection) = artifact.kind.strip_prefix("applocker-") {
            ensure!(
                collections.insert(collection),
                "duplicate AppLocker collection"
            );
            let mode = b
                .collection_modes
                .iter()
                .find(|m| m.collection == collection)
                .context("missing collection mode")?;
            let doc = roxmltree::Document::parse(std::str::from_utf8(&normal_xml)?)?;
            ensure!(
                doc.root_element().has_tag_name("AppLockerPolicy"),
                "invalid AppLocker policy"
            );
            let mut nodes = doc.root_element().children().filter(|n| n.is_element());
            let node = nodes.next().context("missing collection")?;
            ensure!(
                nodes.next().is_none()
                    && node.has_tag_name("RuleCollection")
                    && node.attribute("Type") == Some(collection)
                    && matches!(
                        (node.attribute("EnforcementMode"), mode.mode.as_str()),
                        (Some("Enabled"), "Enforce") | (Some("AuditOnly"), "Audit")
                    ),
                "inconsistent AppLocker collection"
            );
            apps.push(normal_xml);
        } else {
            let c = manifest
                .cip_bindings
                .iter()
                .find(|c| c.policy_guid == artifact.policy_guid && c.build_profile == profile)
                .context("no CIP pair")?;
            let mode = b
                .collection_modes
                .iter()
                .find(|m| m.collection == "WDAC")
                .context("missing WDAC mode")?;
            let normal = blob(dir, &c.normal_cip_sha256)?;
            let recovery = blob(dir, &c.recovery_cip_sha256)?;
            verify_image(c, false, &normal_xml, &normal, mode.mode == "Audit")?;
            let recovery_xml = blob(dir, &c.recovery_xml_sha256)?;
            verify_image(c, true, &recovery_xml, &recovery, true)?;
            sources.push((c.policy_guid.clone(), normal_xml, recovery_xml));
            policies.push(PolicyPair {
                id: Uuid::parse_str(&c.policy_guid)?,
                normal,
                recovery,
                normal_version: c.normal_version_ex,
                recovery_version: c.recovery_version_ex,
            });
        }
    }
    ensure!(
        !policies.is_empty(),
        "no WDAC policies for this build profile"
    );
    let audit = roxmltree::Document::parse(std::str::from_utf8(&manifest.applocker_audit_xml)?)?;
    ensure!(
        audit.root_element().has_tag_name("AppLockerPolicy"),
        "invalid signed Audit XML"
    );
    let mut restored = std::collections::BTreeSet::new();
    for node in audit.root_element().children().filter(|n| n.is_element()) {
        ensure!(
            node.has_tag_name("RuleCollection")
                && node.attribute("EnforcementMode") == Some("AuditOnly")
                && restored.insert(node.attribute("Type").context("missing Audit collection")?),
            "invalid recovery collection"
        );
    }
    ensure!(
        restored == collections
            && collections.len() == 5
            && policies
                .iter()
                .any(|p| b.artifacts.iter().any(|a| a.build_profile == profile
                    && a.kind == "wdac-base"
                    && a.policy_guid == p.id.to_string())),
        "incomplete recovery coverage"
    );
    Ok(Kit {
        policies,
        raw_manifest: raw,
        sources,
        apps,
        manifest,
    })
}
/// Read artifacts using the bundle pinned at online preparation, then authorize the
/// exact in-memory images before returning any material for OS deployment.
pub fn load_for_break_glass(
    dir: &Path,
    manifest_path: Option<&Path>,
    raw_bundle: &[u8],
    trust: &Trust,
    target: &common_crypto::BundleTarget,
    floor: &common_crypto::BundleFloor,
    arm_nonce: &[u8; 32],
    caller_sids: &[&str],
    profile: &str,
) -> Result<Kit> {
    use prost::Message;
    ensure!(
        Sha256::digest(raw_bundle).as_slice() == floor.digest,
        "cached bundle digest mismatch"
    );
    let envelope = common_proto::SignedEnvelope::decode(raw_bundle)?;
    let bundle = BundleV2::decode(envelope.payload.as_slice())?;
    let kit = load(dir, manifest_path, &bundle, trust, target.host, profile)?;
    let images: Vec<_> = kit
        .sources
        .iter()
        .zip(&kit.policies)
        .map(
            |((guid, normal_xml, recovery_xml), pair)| common_crypto::RecoveryImage {
                policy_guid: guid,
                normal_xml,
                normal_cip: &pair.normal,
                recovery_xml,
                recovery_cip: &pair.recovery,
            },
        )
        .collect();
    common_crypto::verify_recovery_kit_for_break_glass(
        raw_bundle,
        &kit.raw_manifest,
        trust,
        target,
        floor,
        &common_crypto::RecoveryInputs {
            arm_nonce,
            caller_sids,
            build_profile: profile,
            images: &images,
        },
    )?;
    Ok(kit)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t24_xml_and_converted_bytes_have_separate_bindings() {
        let id = "12345678-1234-4321-8123-123456789abc";
        let xml=format!("<SiPolicy xmlns=\"urn:schemas-microsoft-com:sipolicy\"><VersionEx>0.0.0.7</VersionEx><PolicyID>{{{id}}}</PolicyID><BasePolicyID>{{{id}}}</BasePolicyID></SiPolicy>");
        let cip = b"converted";
        let b = CipBinding {
            policy_guid: id.into(),
            base_guid: id.into(),
            normal_version_ex: 7,
            normal_xml_sha256: Sha256::digest(xml.as_bytes()).to_vec(),
            normal_cip_sha256: Sha256::digest(cip).to_vec(),
            ..Default::default()
        };
        assert!(verify_image(&b, false, xml.as_bytes(), cip, false).is_ok());
        assert!(verify_image(&b, false, xml.as_bytes(), xml.as_bytes(), false).is_err());
        assert!(verify_image(&b, true, xml.as_bytes(), cip, true).is_err());
    }
}
