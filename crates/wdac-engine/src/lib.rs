#[cfg(windows)]
mod bridge;
pub mod kit;
use anyhow::{ensure, Context, Result};
use common_proto::{Bundle, OsCapabilities};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    CiTool,
    Bridge,
    File,
}
pub trait Adapter {
    fn deploy_ci(&mut self, id: Uuid, xml: &[u8], method: Method) -> Result<()>;
    fn activate_files(&mut self) -> Result<()> {
        Ok(())
    }
    fn deploy_apps(&mut self, xml: &str) -> Result<()>;
}

pub fn method(c: &OsCapabilities) -> Method {
    if c.build >= 22621 && c.citool {
        Method::CiTool
    } else if c.mdm_bridge {
        Method::Bridge
    } else {
        Method::File
    }
}

pub fn apply(
    a: &mut impl Adapter,
    c: &OsCapabilities,
    policy: &Bundle,
    sid: &str,
    enforce_apps: bool,
) -> Result<()> {
    ensure!(
        sid.starts_with("S-1-") && sid[4..].split('-').all(|v| v.parse::<u32>().is_ok()),
        "invalid elevation marker SID"
    );
    let apps = std::str::from_utf8(&policy.applocker_xml)?.replace("{{NAL_ELEVATED_SID}}", sid);
    let apps = if enforce_apps {
        apps.replace(
            "EnforcementMode=\"AuditOnly\"",
            "EnforcementMode=\"Enabled\"",
        )
    } else {
        apps
    };
    let doc = roxmltree::Document::parse(&apps)?;
    ensure!(
        doc.root_element().has_tag_name("AppLockerPolicy"),
        "invalid AppLocker XML"
    );
    let mut policies = Vec::new();
    for xml in std::iter::once(&policy.wdac_base_xml).chain(&policy.wdac_supplemental_xml) {
        let doc = roxmltree::Document::parse(std::str::from_utf8(xml)?)?;
        let id = doc
            .root_element()
            .children()
            .find(|n| n.tag_name().name() == "PolicyID")
            .and_then(|n| n.text())
            .context("missing PolicyID")?;
        policies.push((Uuid::parse_str(id)?, xml));
    }
    for (id, xml) in policies {
        a.deploy_ci(id, xml, method(c))?;
    }
    if method(c) == Method::File {
        a.activate_files()?;
    }
    a.deploy_apps(&apps)
}

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::*;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_and_substitutes() {
        let mut c = OsCapabilities::default();
        assert_eq!(method(&c), Method::File);
        c.mdm_bridge = true;
        c.citool = true;
        c.build = 19045;
        assert_eq!(method(&c), Method::Bridge);
        c.build = 22621;
        assert_eq!(method(&c), Method::CiTool);
        struct Mock(Vec<String>);
        impl Adapter for Mock {
            fn deploy_ci(&mut self, id: Uuid, _: &[u8], _: Method) -> Result<()> {
                self.0.push(id.to_string());
                Ok(())
            }
            fn deploy_apps(&mut self, xml: &str) -> Result<()> {
                self.0.push(xml.into());
                Ok(())
            }
        }
        let mut m = Mock(vec![]);
        let bundle=Bundle{wdac_base_xml:b"<SiPolicy><PolicyID>{6b8a219c-a504-5d7d-be50-4932338339d5}</PolicyID></SiPolicy>".to_vec(),applocker_xml:br#"<AppLockerPolicy><RuleCollection EnforcementMode="AuditOnly" UserOrGroupSid="{{NAL_ELEVATED_SID}}"/></AppLockerPolicy>"#.to_vec(),..Default::default()};
        apply(&mut m, &c, &bundle, "S-1-5-123", true).unwrap();
        assert_eq!(m.0.len(), 2);
        assert!(m.0[1].contains("Enabled"));
        assert!(m.0[1].contains("S-1-5-123"));
    }
}
