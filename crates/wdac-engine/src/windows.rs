use super::*;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
pub fn system32() -> Result<PathBuf> {
    Ok(PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot")?).join("System32"))
}
fn ps(script: &str, vars: &[(&str, &Path)]) -> Result<String> {
    let out = Command::new(system32()?.join(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!("$ErrorActionPreference='Stop'; {script}"),
        ])
        .current_dir(system32()?)
        .env(
            "PSModulePath",
            system32()?.join(r"WindowsPowerShell\v1.0\Modules"),
        )
        .envs(vars.iter().map(|(k, v)| (*k, *v)))
        .output()?;
    ensure!(
        out.status.success(),
        "PowerShell failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}
pub fn elevation_marker() -> Result<String> {
    match win_common::ensure_elevation_marker_group() {
        Ok(sid) => Ok(sid.to_string()),
        // NetLocalGroupAdd can return ERROR_ALIAS_EXISTS on domain clients.
        Err(e) if e.raw_os_error() == Some(1379) => ps(
            r#"$group = Get-LocalGroup -Name 'NAL Elevated Context'
            if (@(Get-LocalGroupMember -SID $group.SID).Count) {throw 'Elevation marker group contains members'}
            $group.SID.Value"#,
            &[],
        ),
        Err(e) => Err(e.into()),
    }
}
pub fn capabilities() -> Result<OsCapabilities> {
    let ver = win_common::current_os_version()?;
    use windows_sys::Win32::System::Registry::*;
    let key: Vec<_> = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        .encode_utf16()
        .chain([0])
        .collect();
    let read = |name: &str, flags: u32, buf: &mut [u8]| -> Result<usize> {
        let name: Vec<_> = name.encode_utf16().chain([0]).collect();
        let mut size = buf.len() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        ensure!(status == 0, "reading Windows build registry: {status}");
        Ok(size as usize)
    };
    let mut ubr = [0u8; 4];
    read("UBR", RRF_RT_REG_DWORD, &mut ubr)?;
    let mut edition = [0u8; 512];
    let n = read("EditionID", RRF_RT_REG_SZ, &mut edition)?;
    let edition = String::from_utf16(
        &edition[..n]
            .chunks_exact(2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .collect::<Vec<_>>(),
    )?;
    Ok(OsCapabilities {
        build: ver.build,
        citool: system32()?.join("CiTool.exe").is_file(),
        mdm_bridge: crate::bridge::Bridge::connect().is_ok_and(|b| b.available()),
        configci: system32()?
            .join(r"WindowsPowerShell\v1.0\Modules\ConfigCI\ConfigCI.psd1")
            .is_file(),
        appidsvc_running: win_common::service_status("AppIDSvc")?.is_running(),
        edition_id: edition.trim_end_matches('\0').into(),
        ubr: u32::from_le_bytes(ubr),
        ..Default::default()
    })
}
pub struct WindowsAdapter<'a>(pub &'a Path);
impl Adapter for WindowsAdapter<'_> {
    fn deploy_ci(&mut self, id: Uuid, xml: &[u8], method: Method) -> Result<()> {
        let source = self.0.join(format!("{id}.xml"));
        let binary = self.0.join(format!("{{{id}}}.cip"));
        fs::write(&source, xml)?;
        ps(
            "ConvertFrom-CIPolicy -XmlFilePath $env:NAL_XML -BinaryFilePath $env:NAL_CIP",
            &[("NAL_XML", &source), ("NAL_CIP", &binary)],
        )?;
        match method {
            Method::CiTool => {
                ensure!(
                    Command::new(system32()?.join("CiTool.exe"))
                        .arg("--update-policy")
                        .arg(&binary)
                        .arg("--json")
                        .status()?
                        .success(),
                    "CiTool failed"
                );
            }
            Method::Bridge => {
                ps(
                    r#"$ns='root\cimv2\mdm\dmmap'; $class='MDM_ApplicationControl_Policies01_01'
                $id=[IO.Path]::GetFileNameWithoutExtension($env:NAL_CIP).Trim('{}')
                $data=[Convert]::ToBase64String([IO.File]::ReadAllBytes($env:NAL_CIP))
                $old=Get-CimInstance -Namespace $ns -ClassName $class | Where-Object InstanceID -eq $id
                if($old){Set-CimInstance -InputObject $old -Property @{Policy=$data}}
                else{New-CimInstance -Namespace $ns -ClassName $class -Property @{ParentID='./Vendor/MSFT/ApplicationControl/Policies';InstanceID=$id;Policy=$data}}"#,
                    &[("NAL_CIP", &binary)],
                )?;
            }
            Method::File => {
                let active = system32()?.join(r"CodeIntegrity\CiPolicies\Active");
                fs::create_dir_all(&active)?;
                let target = active.join(binary.file_name().unwrap());
                let tmp = target.with_extension("new");
                fs::copy(&binary, &tmp)?;
                fs::rename(tmp, target)?;
            }
        }
        Ok(())
    }
    fn activate_files(&mut self) -> Result<()> {
        let refresh = self.0.join("RefreshPolicy.exe");
        ensure!(refresh.is_file(),"base and supplemental policies staged; provision Microsoft RefreshPolicy.exe in the protected state directory to activate");
        ensure!(
            Command::new(refresh).status()?.success(),
            "RefreshPolicy failed"
        );
        Ok(())
    }
    fn deploy_apps(&mut self, xml: &str) -> Result<()> {
        let path = self.0.join("applocker.xml");
        fs::write(&path, xml)?;
        ps(include_str!("applocker.ps1"), &[("NAL_XML", &path)])?;
        Ok(())
    }
}

pub fn verify_state_dir(path: &Path) -> Result<()> {
    use std::os::windows::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawHandle,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{Authorization::*, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION},
        Storage::FileSystem::*,
    };
    let handle = fs::OpenOptions::new()
        .access_mode(0x20000 | FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let meta = handle.metadata()?;
    ensure!(
        meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "invalid state directory"
    );
    let mut sd = std::ptr::null_mut();
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // GetSecurityInfo returns a LocalAlloc descriptor. Conversion makes an independent string.
    let err = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    ensure!(err == 0, "reading state directory security: {err}");
    let mut ptr = std::ptr::null_mut();
    let mut len = 0;
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, info, &mut ptr, &mut len)
    };
    unsafe { LocalFree(sd) };
    ensure!(ok != 0, "reading state security descriptor");
    let text = unsafe { String::from_utf16(std::slice::from_raw_parts(ptr, len as usize)) };
    unsafe { LocalFree(ptr.cast()) };
    let text = text?;
    ensure!(
        matches!(
            text.trim_end_matches('\0'),
            "O:SYD:P(A;OICI;FA;;;SY)" | "O:SYD:PAI(A;OICI;FA;;;SY)"
        ),
        "state must be SYSTEM-owned with a protected inheritable SYSTEM-only DACL"
    );
    Ok(())
}

fn collection(name: &str) -> Result<win_common::local_gpo::Collection> {
    use win_common::local_gpo::Collection::*;
    Ok(match name {
        "Exe" => Exe,
        "Dll" => Dll,
        "Msi" => Msi,
        "Script" => Script,
        "Appx" => Appx,
        _ => anyhow::bail!("unsupported collection {name}"),
    })
}

pub fn apply_app_xml(db: &mut rusqlite::Connection, xml: &[u8], audit_only: bool) -> Result<()> {
    use std::collections::{BTreeMap, BTreeSet};
    use win_common::local_gpo::{self, Delta, Mode};
    win_common::start_peer_if_stopped("AppIDSvc")?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while !win_common::service_status("AppIDSvc")?.is_running() {
        ensure!(
            std::time::Instant::now() < deadline,
            "AppIDSvc did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    let text = std::str::from_utf8(xml)?;
    let doc = roxmltree::Document::parse(text)?;
    let root = doc.root_element();
    ensure!(
        root.has_tag_name("AppLockerPolicy"),
        "invalid AppLocker policy"
    );
    db.execute_batch("CREATE TABLE IF NOT EXISTS managed_app_mode(collection TEXT PRIMARY KEY,observed INTEGER); CREATE TABLE IF NOT EXISTS managed_app_rules(collection TEXT,id TEXT,xml TEXT NOT NULL,PRIMARY KEY(collection,id));")?;
    let mut collections = BTreeSet::new();
    for node in root.children().filter(|n| n.is_element()) {
        ensure!(
            node.has_tag_name("RuleCollection"),
            "unexpected AppLocker element"
        );
        let name = node.attribute("Type").context("missing collection")?;
        ensure!(collections.insert(name), "duplicate collection");
        let collection = collection(name)?;
        let mode = match node.attribute("EnforcementMode") {
            Some("Enabled") if !audit_only => Mode::Enforce,
            Some("AuditOnly") => Mode::Audit,
            _ => anyhow::bail!("unexpected AppLocker mode"),
        };
        let mut desired = BTreeMap::new();
        for rule in node.children().filter(|n| n.is_element()) {
            ensure!(
                matches!(
                    rule.tag_name().name(),
                    "FilePathRule" | "FileHashRule" | "FilePublisherRule"
                ),
                "unsupported rule"
            );
            let id = Uuid::parse_str(rule.attribute("Id").context("missing rule ID")?)?.to_string();
            ensure!(
                desired.insert(id, text[rule.range()].to_string()).is_none(),
                "duplicate rule ID"
            );
        }
        let tx = db.transaction()?;
        let mut stmt = tx.prepare("SELECT id,xml FROM managed_app_rules WHERE collection=?")?;
        let previous = stmt
            .query_map([name], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<BTreeMap<_, _>>>()?;
        drop(stmt);
        let before = local_gpo::read_local(collection)?;
        ensure!(
            local_gpo::read_effective(collection)? == before,
            "local and effective GPO differ"
        );
        use rusqlite::OptionalExtension;
        let old_mode: Option<Option<u32>> = tx
            .query_row(
                "SELECT observed FROM managed_app_mode WHERE collection=?",
                [name],
                |r| r.get(0),
            )
            .optional()?;
        let desired_mode = Some(if mode == Mode::Audit { 0 } else { 1 });
        ensure!(
            before.enforcement_mode == old_mode.flatten()
                || before.enforcement_mode == desired_mode,
            "collection mode changed outside managed GPO"
        );
        // If Save succeeded before a crash, adopt only an exact desired readback.
        for (id, value) in &before.rules {
            ensure!(
                previous.get(id) == Some(value) || desired.get(id) == Some(value),
                "unowned or modified rule {id}"
            );
        }
        let ids: BTreeSet<_> = previous.keys().chain(desired.keys()).cloned().collect();
        let changes = ids
            .iter()
            .filter(|id| desired.get(*id) != before.rules.get(*id))
            .map(|id| (id.clone(), desired.get(id).cloned()))
            .collect();
        local_gpo::apply(
            &Delta {
                collection,
                expected: &before,
                managed_rule_ids: &ids,
                owns_mode: true,
                mode: Some(mode),
                rules: &changes,
            },
            std::time::Duration::from_secs(30),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO managed_app_mode VALUES(?,?)",
            rusqlite::params![name, desired_mode],
        )?;
        tx.execute("DELETE FROM managed_app_rules WHERE collection=?", [name])?;
        for (id, rule) in desired {
            tx.execute(
                "INSERT INTO managed_app_rules VALUES(?,?,?)",
                rusqlite::params![name, id, rule],
            )?;
        }
        tx.commit()?;
    }
    ensure!(!collections.is_empty(), "empty AppLocker policy");
    Ok(())
}

fn run_citool(args: &[&std::ffi::OsStr]) -> Result<serde_json::Value> {
    let out = Command::new(system32()?.join("CiTool.exe"))
        .args(args)
        .output()?;
    ensure!(out.status.success(), "CiTool exit {}", out.status);
    let output = out.stdout;
    let json = if output.starts_with(&[0xff, 0xfe]) || output.get(1) == Some(&0) {
        let bytes = output.strip_prefix(&[0xff, 0xfe]).unwrap_or(&output);
        ensure!(bytes.len() % 2 == 0, "truncated UTF-16 CiTool output");
        String::from_utf16(
            &bytes
                .chunks_exact(2)
                .map(|b| u16::from_le_bytes([b[0], b[1]]))
                .collect::<Vec<_>>(),
        )?
    } else {
        std::str::from_utf8(&output)?
            .trim_start_matches('\u{feff}')
            .to_string()
    };
    let v: serde_json::Value = serde_json::from_str(&json)?;
    ensure!(
        v.get("OperationResult")
            .is_none_or(|r| r.as_i64() == Some(0)),
        "CiTool operation failed"
    );
    Ok(v)
}

pub fn install_cips(
    state: &Path,
    policies: &[crate::kit::PolicyPair],
    recovery: bool,
) -> Result<()> {
    let sys = system32()?;
    let citool = sys.join("CiTool.exe").is_file();
    let bridge = if citool {
        None
    } else {
        match crate::bridge::Bridge::connect().and_then(|b| {
            b.probe()?;
            Ok(b)
        }) {
            Ok(b) => Some(b),
            Err(e) if state.join("RefreshPolicy.exe").is_file() => {
                eprintln!("MDM bridge unavailable: {e:#}");
                None
            }
            Err(e) => {
                return Err(
                    e.context("MDM bridge unavailable and RefreshPolicy.exe not provisioned")
                )
            }
        }
    };
    for p in policies {
        let data = if recovery { &p.recovery } else { &p.normal };
        if let Some(b) = &bridge {
            b.write(p.id, data)?;
            continue;
        }
        let dest = if citool {
            state.to_owned()
        } else {
            sys.join(r"CodeIntegrity\CiPolicies\Active")
        }
        .join(format!("{{{}}}.cip", p.id));
        let tmp = dest.with_extension("new");
        {
            use std::io::Write;
            let mut file = fs::File::create(&tmp)?;
            file.write_all(data)?;
            file.sync_all()?;
        }
        fs::rename(tmp, &dest)?;
        if citool {
            run_citool(&[
                "--update-policy".as_ref(),
                dest.as_os_str(),
                "--json".as_ref(),
            ])?;
        }
    }
    if !citool && bridge.is_none() {
        ensure!(
            Command::new(state.join("RefreshPolicy.exe"))
                .status()?
                .success(),
            "CI refresh failed"
        );
    }
    verify_cips(policies, recovery)
}
pub fn verify_cips(policies: &[crate::kit::PolicyPair], recovery: bool) -> Result<()> {
    let sys = system32()?;
    let citool = sys.join("CiTool.exe").is_file();
    if citool {
        let readback = run_citool(&["--list-policies".as_ref(), "--json".as_ref()])?;
        let active = readback["Policies"]
            .as_array()
            .context("missing CiTool policies")?;
        for p in policies {
            let v = if recovery {
                p.recovery_version
            } else {
                p.normal_version
            };
            let formatted = format!(
                "{}.{}.{}.{}",
                v >> 48,
                (v >> 32) & 65535,
                (v >> 16) & 65535,
                v & 65535
            );
            ensure!(
                active.iter().any(
                    |a| a["PolicyID"].as_str().and_then(|s| Uuid::parse_str(s).ok()) == Some(p.id)
                        && a["IsEnforced"] == true
                        && a["IsAuthorized"] == true
                        && a["IsOnDisk"] == true
                        && (a["Version"].as_u64() == Some(v)
                            || a["Version"].as_str().and_then(|s| s.parse::<u64>().ok())
                                == Some(v)
                            || a["VersionString"].as_str() == Some(&formatted)
                            || a["Version"].as_str() == Some(&formatted))
                ),
                "active CI identity/version mismatch"
            );
        }
    }
    if !citool {
        crate::bridge::Bridge::connect()?.verify(policies, recovery)?;
    }
    for p in policies {
        let observed = fs::read(
            sys.join(r"CodeIntegrity\CiPolicies\Active")
                .join(format!("{{{}}}.cip", p.id)),
        )?;
        ensure!(
            &observed == if recovery { &p.recovery } else { &p.normal },
            "installed CIP readback differs"
        );
    }
    Ok(())
}

pub fn apply_audit_bundle(
    state: &Path,
    db: &mut rusqlite::Connection,
    b: &common_proto::m2::BundleV2,
    profile: &str,
) -> Result<()> {
    use crate::kit::xml;
    ensure!(
        b.recovery_manifest_digest == [0; 32]
            && !b.enforce_local_admins
            && b.collection_modes.len() == 6
            && b.collection_modes.iter().all(|m| m.mode == "Audit"),
        "unsigned recovery exception requires all-Audit modes"
    );
    let mut pairs = Vec::new();
    let mut apps = Vec::new();
    let mut kinds = std::collections::BTreeSet::new();
    for art in b.artifacts.iter().filter(|a| a.build_profile == profile) {
        ensure!(kinds.insert(&art.kind), "duplicate artifact kind");
        let bytes = xml(&state.join("artifacts"), art)?;
        let doc = roxmltree::Document::parse(std::str::from_utf8(&bytes)?)?;
        if let Some(col) = art.kind.strip_prefix("applocker-") {
            let nodes: Vec<_> = doc
                .root_element()
                .children()
                .filter(|n| n.is_element())
                .collect();
            ensure!(
                nodes.len() == 1
                    && nodes[0].attribute("Type") == Some(col)
                    && nodes[0].attribute("EnforcementMode") == Some("AuditOnly"),
                "invalid Audit collection"
            );
            apps.push(bytes);
        } else {
            let id = Uuid::parse_str(&art.policy_guid)?;
            let root = doc.root_element();
            let field = |name: &str| {
                root.children()
                    .find(|n| n.has_tag_name(name))
                    .and_then(|n| n.text())
                    .context("missing XML field")
            };
            let v = art.version_ex;
            ensure!(
                Uuid::parse_str(field("PolicyID")?)? == id
                    && Uuid::parse_str(field("BasePolicyID")?)? == Uuid::parse_str(&art.base_guid)?
                    && field("VersionEx")?
                        == format!(
                            "{}.{}.{}.{}",
                            v >> 48,
                            (v >> 32) & 65535,
                            (v >> 16) & 65535,
                            v & 65535
                        ),
                "audit CI metadata mismatch"
            );
            if art.kind == "wdac-base" {
                ensure!(root.descendants().any(|n|n.has_tag_name("Option") && n.text()==Some("Enabled:Audit Mode")),"missing WDAC Audit option")
            }
            let source = state.join(format!("{id}.xml"));
            let binary = state.join(format!("{id}.compiled"));
            fs::write(&source, bytes)?;
            ps("ConfigCI\\ConvertFrom-CIPolicy -XmlFilePath $env:NAL_XML -BinaryFilePath $env:NAL_CIP",&[("NAL_XML",&source),("NAL_CIP",&binary)])?;
            pairs.push(crate::kit::PolicyPair {
                id,
                normal: fs::read(binary)?,
                recovery: Vec::new(),
                normal_version: v,
                recovery_version: 0,
            });
        }
    }
    ensure!(
        kinds.len() == 7 && apps.len() == 5 && pairs.len() == 2,
        "incomplete audit artifact set"
    );
    for x in apps {
        apply_app_xml(db, &x, true)?;
    }
    install_cips(state, &pairs, false)
}

pub fn remove_cips(ids: &[String], keep: &[crate::kit::PolicyPair]) -> Result<()> {
    for id in ids {
        let id = Uuid::parse_str(id)?;
        ensure!(
            !keep.iter().any(|p| p.id == id),
            "removal intersects recovery policy set"
        );
        if system32()?.join("CiTool.exe").is_file() {
            let active = || -> Result<bool> {
                let list = run_citool(&["--list-policies".as_ref(), "--json".as_ref()])?;
                let rows = list["Policies"].as_array().context("missing policies")?;
                if let Some(r) = rows.iter().find(|r| {
                    r["PolicyID"].as_str().and_then(|s| Uuid::parse_str(s).ok()) == Some(id)
                }) {
                    ensure!(
                        r["IsSystemPolicy"].as_bool() == Some(false),
                        "refusing removal of a Windows-managed policy"
                    );
                    Ok(true)
                } else {
                    Ok(false)
                }
            };
            if active()? {
                run_citool(&[
                    "--remove-policy".as_ref(),
                    id.to_string().as_ref(),
                    "--json".as_ref(),
                ])?;
            }
            ensure!(!active()?, "old policy remains active");
        } else {
            crate::bridge::Bridge::connect()?.remove(id)?;
        }
    }
    Ok(())
}

/// Inventory a dedicated local NAL policy only when the installer/operator
/// has explicitly attested ownership of every rule in the five collections.
pub fn adopt_apps(db: &mut rusqlite::Connection) -> Result<()> {
    use win_common::local_gpo;
    let tx = db.transaction()?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS managed_app_rules(collection TEXT,id TEXT,xml TEXT NOT NULL,PRIMARY KEY(collection,id));
    CREATE TABLE IF NOT EXISTS managed_app_mode(collection TEXT PRIMARY KEY,observed INTEGER);")?;
    ensure!(
        tx.query_row("SELECT count(*) FROM managed_app_mode", [], |r| r
            .get::<_, u32>(0))?
            == 0,
        "GPO already registered"
    );
    for name in ["Exe", "Dll", "Script", "Msi", "Appx"] {
        let c = collection(name)?;
        let snapshot = local_gpo::read_local(c)?;
        ensure!(
            snapshot == local_gpo::read_effective(c)?,
            "domain GPO conflict for {name}"
        );
        for (id, xml) in snapshot.rules {
            ensure!(
                Uuid::parse_str(&id)?.to_string() == id,
                "invalid managed rule ID"
            );
            tx.execute(
                "INSERT INTO managed_app_rules VALUES(?,?,?)",
                rusqlite::params![name, id, xml],
            )?;
        }
        tx.execute(
            "INSERT INTO managed_app_mode VALUES(?,?)",
            rusqlite::params![name, snapshot.enforcement_mode],
        )?;
    }
    tx.commit()?;
    Ok(())
}

pub fn verify_audit_apps(xml: &[u8]) -> Result<()> {
    use std::collections::BTreeMap;
    let xml = std::str::from_utf8(xml)?;
    let doc = roxmltree::Document::parse(xml)?;
    for node in doc.root_element().children().filter(|n| n.is_element()) {
        let c = collection(node.attribute("Type").context("missing Audit collection")?)?;
        let mut rules = BTreeMap::new();
        for n in node.children().filter(|n| n.is_element()) {
            let id = Uuid::parse_str(n.attribute("Id").context("missing rule ID")?)?.to_string();
            ensure!(
                rules.insert(id, xml[n.range()].to_owned()).is_none(),
                "duplicate Audit rule"
            );
        }
        let local = win_common::local_gpo::read_local(c)?;
        ensure!(
            local.enforcement_mode == Some(0)
                && local.rules == rules
                && local == win_common::local_gpo::read_effective(c)?,
            "Audit readback mismatch"
        );
    }
    Ok(())
}
