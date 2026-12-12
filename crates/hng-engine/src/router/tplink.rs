//! TP-Link 路由器适配器（经典 `tplogin.cn` JSON(stok) 接口）。
//!
//! 协议来源（公开开源实现）：tplinkrouterc6u `tplinkrouterc6u/client/xdr.py`
//! 与 `client/r.py`（PyPI v5.45.0）。
//!   - 登录：POST `/`，JSON `{"method":"do","login":{"password":<securityEncode(pwd)>}}`；
//!     返回 JSON 含 `stok`（部分固件还种一个 Cookie）。口令编码见 crypto::tplink_encode_password。
//!   - 读取：POST `/stok=<stok>/ds`，JSON `{"method":"get", ...}`：
//!     * `device_info.info` → device_model / sw_version（型号/固件，见 get_firmware）；
//!     * `network.wan_status.pri_dns`/`snd_dns` → WAN DNS（见 get_ipv4_status）。
//!
//! 说明：较新的 Archer 机型使用 RSA+AES+签名的加密登录（xdr 的子类 c6u.py）。该加密方案
//! 依赖 RSA/AES 大量密码学依赖，出于“最小攻击面”的产品原则，本批次**未**适配加密登录；
//! 指纹仍可识别，加密登录机型会返回 BadCredentials 并在结论中说明。
//!
//! 未在真机上验证（verified_on_real_device = false）。只读。
//!
//! 一键修复（写操作）：参考实现 xdr.py / r.py（v5.45.0）中经典 stok 协议的写操作只有
//! `set_wifi`（`wireless.wlan_host_2g/5g.enable`、`guest_network.guest_2g.enable`）、
//! `system.reboot`、`network.change_wan_status`（PPPoE 拨号）。UPnP、WPS、WAN DNS、
//! DMZ、远程管理、管理密码没有写接口；端口转发的增删只存在于 c6u.py
//! （`admin/nat?form=vs`，RSA+AES 加密协议，本适配器未实现该登录），不能套用到经典 stok
//! 协议上。因此本适配器不覆盖任何 `Adapter` 写方法，界面回退到手动教程。

use super::adapter::{Adapter, AdapterError, Fingerprint, Session};
use super::crypto::tplink_encode_password;
use super::model::RouterConfig;
use super::web::{device_str, session_token_ok, Web};
use crate::gateway::Brand;
use crate::http::Tls;
use serde_json::{json, Value};
use std::net::IpAddr;

pub struct TpLinkAdapter;

pub struct TpLinkSession {
    stok: String,
}
impl Session for TpLinkSession {}

impl Adapter for TpLinkAdapter {
    type Session = TpLinkSession;

    fn name(&self) -> &'static str {
        "TP-Link (经典 tplogin stok)"
    }
    fn brand(&self) -> Brand {
        Brand::TpLink
    }
    fn matches(&self, fp: &Fingerprint) -> u8 {
        if fp.brand == Brand::TpLink {
            85
        } else if fp.text.contains("tplogin") || fp.text.contains("tp-link") {
            70
        } else {
            0
        }
    }

    async fn login(
        &self,
        addr: IpAddr,
        _username: &str,
        password: &str,
    ) -> Result<TpLinkSession, AdapterError> {
        let mut web = Web::new(addr, 80, Tls::None);
        let body = json!({
            "method": "do",
            "login": { "password": tplink_encode_password(password) }
        });
        let r = web
            .post_json("/", serde_json::to_vec(&body).unwrap_or_default())
            .await
            .map_err(|e| AdapterError::Io(e.to_string()))?;
        Ok(TpLinkSession {
            stok: parse_login(&r.body)?,
        })
    }

    async fn read_config(&self, addr: IpAddr, session: &TpLinkSession) -> RouterConfig {
        let mut web = Web::new(addr, 80, Tls::None);
        let path = format!("/stok={}/ds", session.stok);
        let mut cfg = RouterConfig::default();

        // 型号/固件
        let fw_req = json!({"method":"get","device_info":{"name":"info"}});
        if let Ok(r) = web
            .post_json(&path, serde_json::to_vec(&fw_req).unwrap_or_default())
            .await
        {
            apply_device_info(&mut cfg, &r.body);
        }

        // WAN DNS
        let net_req = json!({"method":"get","network":{"name":["wan_status","lan"]}});
        if let Ok(r) = web
            .post_json(&path, serde_json::to_vec(&net_req).unwrap_or_default())
            .await
        {
            apply_wan_status(&mut cfg, &r.body);
        }
        cfg
    }
}

/// 解析登录响应，取出 stok。
pub(crate) fn parse_login(body: &[u8]) -> Result<String, AdapterError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AdapterError::Protocol("登录响应不是 JSON".into()))?;
    // error_code 非 0 一般表示口令错误；部分固件不回 error_code，只看有没有 stok。
    if let Some(code) = v.get("error_code").and_then(|c| c.as_i64()) {
        if code != 0 {
            return Err(AdapterError::BadCredentials);
        }
    }
    match v.get("stok").and_then(|t| t.as_str()) {
        Some(tok) if !tok.is_empty() => {
            // stok 会被拼进之后每个请求的路径。
            if !session_token_ok(tok) {
                return Err(AdapterError::Protocol("登录响应中的 stok 格式异常".into()));
            }
            Ok(tok.to_string())
        }
        _ => Err(AdapterError::BadCredentials),
    }
}

/// `device_info.info`：型号与固件版本。
pub(crate) fn apply_device_info(cfg: &mut RouterConfig, body: &[u8]) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    if let Some(info) = v.get("device_info").and_then(|d| d.get("info")) {
        cfg.model = info
            .get("device_model")
            .and_then(|x| x.as_str())
            .and_then(|s| device_str(&url_unquote(s)));
        cfg.firmware = info
            .get("sw_version")
            .and_then(|x| x.as_str())
            .and_then(|s| device_str(&url_unquote(s)));
    }
}

/// `network.wan_status`：WAN DNS。
pub(crate) fn apply_wan_status(cfg: &mut RouterConfig, body: &[u8]) {
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return;
    };
    if let Some(w) = v.get("network").and_then(|n| n.get("wan_status")) {
        let mut dns = vec![];
        for key in ["pri_dns", "snd_dns"] {
            if let Some(ip) = w
                .get(key)
                .and_then(|x| x.as_str())
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            {
                if !ip.is_unspecified() {
                    dns.push(ip);
                }
            }
        }
        if !dns.is_empty() {
            cfg.wan_dns = Some(dns);
        }
    }
}

/// TP-Link 的字符串字段常被 %XX 编码，做一次最简 URL 解码。
///
/// 只按字节处理：输入来自设备，`%` 后面可能紧跟多字节字符，按 `&str` 下标切片会因为
/// 不在字符边界上而崩溃。
pub(crate) fn url_unquote(s: &str) -> String {
    fn hex(b: u8) -> Option<u8> {
        (b as char).to_digit(16).map(|d| d as u8)
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquote_works() {
        assert_eq!(url_unquote("Archer%20C6"), "Archer C6");
        assert_eq!(url_unquote("TL-WDR5620"), "TL-WDR5620");
        // 末尾的转义序列也要解码（以前的边界条件差一位）。
        assert_eq!(url_unquote("Archer%20"), "Archer ");
    }

    #[test]
    fn unquote_multibyte_after_percent_does_not_panic() {
        // 模糊测试发现：'%' 后面紧跟多字节字符时按 &str 下标切片会崩溃。
        assert_eq!(url_unquote("%中"), "%中");
        assert_eq!(url_unquote("a%é1"), "a%é1");
        assert_eq!(url_unquote("%"), "%");
        assert_eq!(url_unquote("%4"), "%4");
    }

    #[test]
    fn hostile_login_responses() {
        assert_eq!(
            parse_login(br#"{"error_code":0,"stok":"teststok0001"}"#).unwrap(),
            "teststok0001"
        );
        assert!(matches!(
            parse_login(br#"{"error_code":-1}"#),
            Err(AdapterError::BadCredentials)
        ));
        assert!(matches!(
            parse_login(br#"{"error_code":0,"stok":"x/../ds HTTP/1.1\r\nHost: y"}"#),
            Err(AdapterError::Protocol(_))
        ));
        let mut cfg = RouterConfig::default();
        apply_device_info(
            &mut cfg,
            br#"{"device_info":{"info":{"device_model":"Archer%20C6%0a%1b","sw_version":"%E4%B8%AD"}}}"#,
        );
        assert_eq!(cfg.model.as_deref(), Some("Archer C6"));
        assert_eq!(cfg.firmware.as_deref(), Some("中"));
    }

    #[test]
    fn matches_brand() {
        let a = TpLinkAdapter;
        let fp = Fingerprint {
            brand: Brand::TpLink,
            title: None,
            server: None,
            upnp_model: None,
            text: "tplogin.cn tl-wdr5620".into(),
        };
        assert_eq!(a.matches(&fp), 85);
        assert!(!a.verified_on_real_device());
    }
}
