use super::*;
use ::windows::{
    core::{BSTR, PCWSTR},
    Win32::System::{Com::*, Variant::VARIANT, Wmi::*},
};

struct Com;
impl Drop for Com {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}
pub struct Bridge {
    services: IWbemServices,
    _com: Com,
}
impl Bridge {
    pub fn connect() -> Result<Self> {
        // All instances remain on the creating thread, with no await across COM calls.
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        let com = Com;
        let locator: IWbemLocator =
            unsafe { CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER) }?;
        let empty = BSTR::default();
        let services = unsafe {
            locator.ConnectServer(
                &BSTR::from(r"ROOT\cimv2\mdm\dmmap"),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None,
            )
        }?;
        // The LocalSystem MDM provider requires the caller's impersonation identity.
        unsafe {
            CoSetProxyBlanket(
                &services,
                10,
                0,
                PCWSTR::null(),
                RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                None,
                EOAC_NONE,
            )?;
        }
        Ok(Self {
            services,
            _com: com,
        })
    }
    fn rows(&self, query: &str) -> Result<Vec<IWbemClassObject>> {
        let en = unsafe {
            self.services.ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(query),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
        }?;
        let mut result = Vec::new();
        loop {
            let mut row = [None];
            let mut count = 0;
            let h = unsafe { en.Next(5000, &mut row, &mut count) };
            h.ok()?;
            ensure!(h.0 != WBEM_S_TIMEDOUT.0, "WMI query timeout");
            if count == 0 {
                break;
            }
            ensure!(result.len() < 4096, "unexpected WMI result size");
            result.push(row[0].take().context("empty WMI record")?);
        }
        Ok(result)
    }
    pub fn available(&self) -> bool {
        self.probe().is_ok()
    }
    pub fn probe(&self) -> Result<()> {
        self.rows("SELECT InstanceID FROM MDM_ApplicationControl_Policies01_01")
            .map(|_| ())
    }
    fn instance(&self, id: Uuid) -> Result<Option<IWbemClassObject>> {
        for row in self.rows("SELECT * FROM MDM_ApplicationControl_Policies01_01")? {
            if Uuid::parse_str(&text(&row, "InstanceID")?).ok() == Some(id) {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }
    pub fn write(&self, id: Uuid, data: &[u8]) -> Result<()> {
        use ::windows::core::w;
        use base64::Engine;
        let row = if let Some(row) = self.instance(id)? {
            row
        } else {
            let mut class = None;
            unsafe {
                self.services.GetObject(
                    &BSTR::from("MDM_ApplicationControl_Policies01_01"),
                    WBEM_FLAG_RETURN_WBEM_COMPLETE,
                    None,
                    Some(&mut class),
                    None,
                )?;
            }
            let row = unsafe {
                class
                    .context("missing ApplicationControl class")?
                    .SpawnInstance(0)?
            };
            unsafe {
                row.Put(
                    w!("InstanceID"),
                    0,
                    &VARIANT::from(id.to_string().as_str()),
                    0,
                )?;
                row.Put(
                    w!("ParentID"),
                    0,
                    &VARIANT::from("./Vendor/MSFT/ApplicationControl/Policies"),
                    0,
                )?;
            }
            row
        };
        let encoded = base64::engine::general_purpose::STANDARD.encode(data);
        unsafe {
            row.Put(w!("Policy"), 0, &VARIANT::from(encoded.as_str()), 0)?;
            self.services.PutInstance(
                &row,
                WBEM_GENERIC_FLAG_TYPE(WBEM_FLAG_CREATE_OR_UPDATE.0),
                None,
                None,
            )?;
        }
        Ok(())
    }
    pub fn remove(&self, id: Uuid) -> Result<()> {
        if let Some(row) = self.instance(id)? {
            unsafe {
                self.services.DeleteInstance(
                    &BSTR::from(text(&row, "__PATH")?),
                    WBEM_FLAG_RETURN_WBEM_COMPLETE,
                    None,
                    None,
                )?
            };
        }
        ensure!(
            self.instance(id)?.is_none(),
            "policy still deployed after removal"
        );
        Ok(())
    }
    pub fn verify(&self, policies: &[crate::kit::PolicyPair], recovery: bool) -> Result<()> {
        let classes = self.rows(
            "SELECT * FROM meta_class WHERE __CLASS LIKE 'MDM_ApplicationControl%PolicyInfo%'",
        )?;
        let mut observed = std::collections::BTreeSet::new();
        for class in classes {
            let class = text(&class, "__CLASS")?;
            ensure!(
                class
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_'),
                "invalid WMI class name"
            );
            for row in self.rows(&format!("SELECT * FROM {class}"))? {
                let parent = text(&row, "ParentID")?;
                let Some(id) = parent
                    .rsplit('/')
                    .next()
                    .and_then(|v| Uuid::parse_str(v).ok())
                else {
                    continue;
                };
                let Some(p) = policies.iter().find(|p| p.id == id) else {
                    continue;
                };
                let expected = if recovery {
                    p.recovery_version
                } else {
                    p.normal_version
                };
                ensure!(
                    ["IsEffective", "IsAuthorized", "IsDeployed"]
                        .iter()
                        .all(|n| value(&row, n)
                            .and_then(|v| Ok(bool::try_from(&v)?))
                            .unwrap_or(false)),
                    "CI policy {id} is not active"
                );
                ensure!(
                    text(&row, "Version")?.parse::<u64>()? == expected,
                    "CI version mismatch"
                );
                observed.insert(id);
            }
        }
        ensure!(
            policies.iter().all(|p| observed.contains(&p.id)),
            "missing effective CI readback"
        );
        Ok(())
    }
}
fn value(row: &IWbemClassObject, name: &str) -> Result<VARIANT> {
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    let mut v = VARIANT::default();
    unsafe { row.Get(PCWSTR(name.as_ptr()), 0, &mut v, None, None) }?;
    Ok(v)
}
fn text(row: &IWbemClassObject, name: &str) -> Result<String> {
    Ok(BSTR::try_from(&value(row, name)?)?.to_string())
}
