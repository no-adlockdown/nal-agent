use super::*;
use std::{collections::BTreeSet, ptr};
use windows_sys::Win32::{
    NetworkManagement::NetManagement::*,
    Security::{GetLengthSid, LookupAccountSidW, PSID},
};
struct Buffer(*mut u8);
impl Drop for Buffer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { NetApiBufferFree(self.0.cast()) };
        }
    }
}

fn sid_text(sid: PSID) -> Result<String> {
    ensure!(!sid.is_null(), "missing SID");
    // NetAPI provides valid SIDs for the lifetime of its returned buffer.
    let bytes = unsafe { std::slice::from_raw_parts(sid.cast::<u8>(), GetLengthSid(sid) as usize) };
    let parsed = win_acl::Sid::from_bytes(bytes)?;
    let b = parsed.as_bytes();
    let authority = b[2..8].iter().fold(0u64, |n, &v| (n << 8) | u64::from(v));
    let mut text = format!("S-1-{authority}");
    for sub in b[8..].chunks_exact(4) {
        text.push_str(&format!("-{}", u32::from_le_bytes(sub.try_into()?)));
    }
    Ok(text)
}
fn group_name() -> Result<Vec<u16>> {
    let sid: win_acl::Sid = "S-1-5-32-544".parse()?;
    let mut name = vec![0u16; 256];
    let mut domain = vec![0u16; 256];
    let (mut n, mut d, mut kind) = (name.len() as u32, domain.len() as u32, 0);
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            sid.as_bytes().as_ptr().cast_mut().cast(),
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        )
    };
    ensure!(ok != 0, "administrator alias lookup failed");
    Ok(name)
}
fn inventory(name: &[u16]) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    let mut resume = 0;
    loop {
        let (mut buf, mut read, mut total) = (Buffer(ptr::null_mut()), 0, 0);
        let status = unsafe {
            NetLocalGroupGetMembers(
                ptr::null(),
                name.as_ptr(),
                0,
                &mut buf.0,
                65536,
                &mut read,
                &mut total,
                &mut resume,
            )
        };
        ensure!(
            matches!(status, 0 | 234),
            "NetLocalGroupGetMembers {status}"
        );
        for index in 0..read as usize {
            let entry = unsafe { &*buf.0.cast::<LOCALGROUP_MEMBERS_INFO_0>().add(index) };
            result.insert(sid_text(entry.lgrmi0_sid)?);
        }
        if status == 0 {
            return Ok(result);
        }
        ensure!(read > 0, "incomplete administrator enumeration");
    }
}

pub fn reconcile(
    db: &Connection,
    b: &m2::BundleV2,
    recovery_sids: &[String],
) -> Result<serde_json::Value> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS admin_audit(id INTEGER PRIMARY KEY CHECK(id=1),members TEXT NOT NULL);")?;
    let name = group_name()?;
    let current = inventory(&name)?;
    if !b.enforce_local_admins {
        db.execute(
            "INSERT OR REPLACE INTO admin_audit VALUES(1,?)",
            [serde_json::to_string(&current)?],
        )?;
        return Ok(serde_json::json!({"members":current,"mode":"Audit"}));
    }
    let baseline: String = db
        .query_row("SELECT members FROM admin_audit WHERE id=1", [], |r| {
            r.get(0)
        })
        .context("administrator audit inventory required")?;
    let baseline: BTreeSet<String> = serde_json::from_str(&baseline)?;
    ensure!(
        current.is_subset(&baseline),
        "administrator inventory changed since audit"
    );
    let mut buf = Buffer(ptr::null_mut());
    ensure!(
        unsafe { NetUserModalsGet(ptr::null(), 2, &mut buf.0) } == 0,
        "machine SID lookup failed"
    );
    let rid500 = format!(
        "{}-500",
        sid_text(unsafe { (*buf.0.cast::<USER_MODALS_INFO_2>()).usrmod2_domain_id })?
    );
    let keep: BTreeSet<_> = b
        .retained_admin_sids
        .iter()
        .cloned()
        .chain([rid500])
        .collect();
    ensure!(
        recovery_sids
            .iter()
            .any(|s| current.contains(s) && keep.contains(s)),
        "verified retained recovery member required"
    );
    let removed = current.difference(&keep).cloned().collect::<Vec<_>>();
    for id in &removed {
        let sid: win_acl::Sid = id.parse()?;
        let entry = LOCALGROUP_MEMBERS_INFO_0 {
            lgrmi0_sid: sid.as_bytes().as_ptr().cast_mut().cast(),
        };
        let status = unsafe {
            NetLocalGroupDelMembers(ptr::null(), name.as_ptr(), 0, (&raw const entry).cast(), 1)
        };
        ensure!(status == 0, "administrator removal failed {status}");
    }
    let after = inventory(&name)?;
    ensure!(
        after == current.intersection(&keep).cloned().collect(),
        "administrator readback mismatch"
    );
    Ok(
        serde_json::json!({"members":after,"removed":removed,"current_token":"unchanged","new_logon":"pending"}),
    )
}
