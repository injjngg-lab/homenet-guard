//! 小米路由器（MiWiFi）适配器。
//!
//! 协议来源（公开开源实现）：
//!   - 登录：scientifichackers/pymiwifi `pymiwifi/api.py`（PyPI v0.0.2）
//!     与 dmamontov/hass-miwifi `custom_components/miwifi/luci.py`（commit 8442d60）。
//!     登录：POST `/cgi-bin/luci/api/xqsystem/login`，字段 username=admin、logtype=2、
//!     password=sha1(nonce+sha1(pwd+key))、nonce；返回 JSON 含 `token`。
//!   - 读取：GET `/cgi-bin/luci/;stok=<token>/api/misystem/newstatus`（hardware/romversion）、
//!     `/api/xqnetwork/wan_info`（info.dns1/dns2）、`/api/xqnetwork/wifi_detail_all`
//!     （info[].ssid/encryption）。字段名取自 hass-miwifi 的解析代码。
//!
//! 未在真机上验证（verified_on_real_device = false）。只读，不改任何设置。
//!
//! 一键修复（写操作）：参考实现中的写接口只有 `xqnetwork/set_wifi`、
//! `xqnetwork/set_wifi_without_restart`、`xqsystem/reboot`、`misystem/led`、
//! `xqsystem/upgrade_rom`（hass-miwifi luci.py @8442d60；main 分支 2026-12 复核相同），
//! pymiwifi api.py v0.0.2 只有读取接口。UPnP、WPS、WAN DNS、端口转发、DMZ、远程管理、
//! 管理密码均**没有**写接口，因此本适配器不覆盖任何 `Adapter` 写方法（`supports_write`
//! 恒为 false），界面回退到手动教程。

use super::adapter::{Adapter, AdapterError, Fingerprint, Session};
use super::crypto::{miwifi_nonce, miwifi_password_hash};
use super::model::RouterConfig;
use super::web::{urlencode, Web};
use crate::gateway::Brand;
use crate::http::Tls;
use serde_json::Value;
use std::net::IpAddr;

pub struct XiaomiAdapter;

pub struct XiaomiSession {
    token: String,
}
impl Session for XiaomiSession {}

fn parse_dns_list(v: &Value) -> Option<Vec<IpAddr>> {
    let info = v.get("info")?;
    let mut out = vec![];
    for key in ["dns1", "dns2", "dns3"] {
        if let Some(s) = info.get(key).and_then(|x| x.as_str()) {
            if let Ok(ip) = s.trim().parse::<IpAddr>() {
                out.push(ip);
            }
        }
    }
    // 某些固件把 DNS 放在数组里。
    if let Some(arr) = info.get("dnsList").and_then(|x| x.as_array()) {
        for item in arr {
            if let Some(ip) = item.as_str().and_then(|s| s.trim().parse::<IpAddr>().ok()) {
                out.push(ip);
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

impl Adapter for XiaomiAdapter {
    type Session = XiaomiSession;

    fn name(&self) -> &'static str {
        "MiWiFi"
    }
    fn brand(&self) -> Brand {
        Brand::Xiaomi
    }
    fn matches(&self, fp: &Fingerprint) -> u8 {
        if fp.brand == Brand::Xiaomi {
            90
        } else if fp.text.contains("miwifi") || fp.text.contains("xiaomi") {
            70
        } else {
            0
        }
    }

    async fn login(
        &self,
        addr: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<XiaomiSession, AdapterError> {
        let mut web = Web::new(addr, 80, Tls::None);
        let user = if username.is_empty() {
            "admin"
        } else {
            username
        };
        let nonce = miwifi_nonce("00:00:00:00:00:00", unix_time(), rand_small());
        let pwhash = miwifi_password_hash(&nonce, password);
        let body = format!(
            "username={}&logtype=2&password={}&nonce={}",
            urlencode(user),
            urlencode(&pwhash),
            urlencode(&nonce),
        );
        let r = web
            .post_form("/cgi-bin/luci/api/xqsystem/login", body.into_bytes())
            .await
            .map_err(|e| AdapterError::Io(e.to_string()))?;
        let v: Value = serde_json::from_slice(&r.body)
            .map_err(|_| AdapterError::Protocol("登录响应不是 JSON".into()))?;
        match v.get("token").and_then(|t| t.as_str()) {
            Some(tok) if !tok.is_empty() => Ok(XiaomiSession {
                token: tok.to_string(),
            }),
            _ => Err(AdapterError::BadCredentials),
        }
    }

    async fn read_config(&self, addr: IpAddr, session: &XiaomiSession) -> RouterConfig {
        let mut web = Web::new(addr, 80, Tls::None);
        let mut cfg = RouterConfig::default();
        let base = format!("/cgi-bin/luci/;stok={}/api", session.token);

        if let Ok(r) = web.get(&format!("{base}/misystem/newstatus")).await {
            if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                // hardware 可能是字符串（型号）或对象（含 version）。
                match v.get("hardware") {
                    Some(Value::String(s)) => cfg.model = Some(s.clone()),
                    Some(Value::Object(o)) => {
                        if let Some(p) = o.get("platform").and_then(|x| x.as_str()) {
                            cfg.model = Some(p.to_string());
                        }
                        if let Some(ver) = o.get("version").and_then(|x| x.as_str()) {
                            cfg.firmware = Some(ver.to_string());
                        }
                    }
                    _ => {}
                }
                if cfg.firmware.is_none() {
                    if let Some(ver) = v.get("romversion").and_then(|x| x.as_str()) {
                        cfg.firmware = Some(ver.to_string());
                    }
                }
            }
        }

        if let Ok(r) = web.get(&format!("{base}/xqnetwork/wan_info")).await {
            if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                cfg.wan_dns = parse_dns_list(&v);
            }
        }

        if let Ok(r) = web.get(&format!("{base}/xqnetwork/wifi_detail_all")).await {
            if let Ok(v) = serde_json::from_slice::<Value>(&r.body) {
                if let Some(arr) = v.get("info").and_then(|x| x.as_array()) {
                    // 取第一个主 WiFi（非访客）的加密方式。
                    if let Some(enc) = arr
                        .iter()
                        .find_map(|w| w.get("encryption").and_then(|x| x.as_str()))
                    {
                        cfg.wifi_security = Some(enc.to_string());
                    }
                }
            }
        }
        cfg
    }

    async fn logout(&self, addr: IpAddr, session: &XiaomiSession) {
        let mut web = Web::new(addr, 80, Tls::None);
        let _ = web
            .get(&format!("/cgi-bin/luci/;stok={}/web/logout", session.token))
            .await;
    }
}

fn rand_small() -> u32 {
    use rand::Rng;
    rand::thread_rng().gen_range(0..1000)
}

fn unix_time() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_parsed_from_info() {
        let v: Value =
            serde_json::from_str(r#"{"info":{"dns1":"120.76.76.76","dns2":"8.8.8.8"}}"#).unwrap();
        let dns = parse_dns_list(&v).unwrap();
        assert_eq!(dns.len(), 2);
        assert_eq!(dns[0].to_string(), "120.76.76.76");
    }

    #[test]
    fn matches_brand() {
        let a = XiaomiAdapter;
        let mut fp = Fingerprint {
            brand: Brand::Xiaomi,
            title: None,
            server: None,
            upnp_model: None,
            text: "miwifi".into(),
        };
        assert_eq!(a.matches(&fp), 90);
        fp.brand = Brand::Other;
        assert_eq!(a.matches(&fp), 70);
        assert!(!a.verified_on_real_device());
    }
}
