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
use super::web::{device_str, session_token_ok, urlencode, Web};
use crate::gateway::Brand;
use crate::http::Tls;
use serde_json::Value;
use std::net::IpAddr;

pub struct XiaomiAdapter;

pub struct XiaomiSession {
    token: String,
}
impl Session for XiaomiSession {}

const MAX_DNS: usize = 8;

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
        // 列表来自设备：只取前几个，避免超长列表一路进入结论和报告。
        for item in arr.iter().take(MAX_DNS) {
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

/// 解析登录响应，取出会话 token。
pub(crate) fn parse_login(body: &[u8]) -> Result<String, AdapterError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AdapterError::Protocol("登录响应不是 JSON".into()))?;
    match v.get("token").and_then(|t| t.as_str()) {
        Some(tok) if !tok.is_empty() => {
            // token 会被拼进之后每个请求的路径。
            if !session_token_ok(tok) {
                return Err(AdapterError::Protocol("登录响应中的 token 格式异常".into()));
            }
            Ok(tok.to_string())
        }
        _ => Err(AdapterError::BadCredentials),
    }
}

/// `misystem/newstatus`：型号与固件版本。
pub(crate) fn apply_newstatus(cfg: &mut RouterConfig, body: &[u8]) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    // hardware 可能是字符串（型号）或对象（含 version）。
    match v.get("hardware") {
        Some(Value::String(s)) => cfg.model = device_str(s),
        Some(Value::Object(o)) => {
            if let Some(p) = o.get("platform").and_then(|x| x.as_str()) {
                cfg.model = device_str(p);
            }
            if let Some(ver) = o.get("version").and_then(|x| x.as_str()) {
                cfg.firmware = device_str(ver);
            }
        }
        _ => {}
    }
    if cfg.firmware.is_none() {
        if let Some(ver) = v.get("romversion").and_then(|x| x.as_str()) {
            cfg.firmware = device_str(ver);
        }
    }
}

/// `xqnetwork/wan_info`：WAN DNS。
pub(crate) fn apply_wan_info(cfg: &mut RouterConfig, body: &[u8]) {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        cfg.wan_dns = parse_dns_list(&v);
    }
}

/// `xqnetwork/wifi_detail_all`：取第一个主 WiFi（非访客）的加密方式。
pub(crate) fn apply_wifi_detail(cfg: &mut RouterConfig, body: &[u8]) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    if let Some(arr) = v.get("info").and_then(|x| x.as_array()) {
        if let Some(enc) = arr
            .iter()
            .find_map(|w| w.get("encryption").and_then(|x| x.as_str()))
        {
            cfg.wifi_security = device_str(enc);
        }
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
        Ok(XiaomiSession {
            token: parse_login(&r.body)?,
        })
    }

    async fn read_config(&self, addr: IpAddr, session: &XiaomiSession) -> RouterConfig {
        let mut web = Web::new(addr, 80, Tls::None);
        let mut cfg = RouterConfig::default();
        let base = format!("/cgi-bin/luci/;stok={}/api", session.token);

        if let Ok(r) = web.get(&format!("{base}/misystem/newstatus")).await {
            apply_newstatus(&mut cfg, &r.body);
        }
        if let Ok(r) = web.get(&format!("{base}/xqnetwork/wan_info")).await {
            apply_wan_info(&mut cfg, &r.body);
        }
        if let Ok(r) = web.get(&format!("{base}/xqnetwork/wifi_detail_all")).await {
            apply_wifi_detail(&mut cfg, &r.body);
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
    fn hostile_login_and_status_responses() {
        assert_eq!(
            parse_login(br#"{"code":0,"token":"0f3a9c"}"#).unwrap(),
            "0f3a9c"
        );
        // token 会拼进请求路径：带换行/空格/斜杠的一律拒绝（不能借此改写发往设备的请求）。
        for t in ["a\r\nX-Evil: 1", "a b", "../../x", "a?b", ""] {
            let body = serde_json::json!({ "token": t }).to_string();
            assert!(parse_login(body.as_bytes()).is_err(), "{t:?}");
        }
        assert!(parse_login(&[b'{'; 100_000]).is_err());
        let mut cfg = RouterConfig::default();
        let big = "R\u{1b}A".repeat(100_000);
        apply_newstatus(
            &mut cfg,
            serde_json::json!({ "hardware": big })
                .to_string()
                .as_bytes(),
        );
        let m = cfg.model.clone().unwrap();
        assert!(m.chars().count() <= 121 && !m.contains('\u{1b}'));
        let dns: Vec<String> = (0..1000)
            .map(|i| format!("10.0.{}.{}", i / 256, i % 256))
            .collect();
        apply_wan_info(
            &mut cfg,
            serde_json::json!({ "info": { "dnsList": dns } })
                .to_string()
                .as_bytes(),
        );
        assert_eq!(cfg.wan_dns.unwrap().len(), MAX_DNS);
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
