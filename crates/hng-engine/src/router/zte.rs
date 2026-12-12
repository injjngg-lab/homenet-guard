//! 中兴 ZTE ZXHN 光猫（F6xx 系列）适配器。
//!
//! 协议来源（公开开源实现）：vevsvevs/zte-f6600p-exporter `zte_f6600p_export.py`
//! （commit 450d624，`Router.login`）。登录流程：
//!   1. GET `/`（取初始 Cookie）；
//!   2. GET `/?_type=loginData&_tag=login_entry` → JSON，取 `sess_token`；
//!   3. GET `/?_type=loginData&_tag=login_token` → XML，拼接其文本为 nonce；
//!   4. hashed = sha256(password + nonce)；
//!   5. POST `/?_type=loginData&_tag=login_entry`，表单 action=login、Username、
//!      Password=hashed、_sessionTOKEN=sess_token；返回 JSON，`login_need_refresh` 为真即成功。
//!
//! 登录后读取具体配置（DNS、端口转发等）在该参考实现中依赖加密的整机备份导出，本批次
//! **未**适配配置解析；因此本适配器只做“识别 + 登录验证”，`read_config` 返回空配置，
//! 结论会如实说明“已登录，但该型号的内部配置读取尚未适配”。
//!
//! 未在真机上验证（verified_on_real_device = false）。只读。

use super::adapter::{Adapter, AdapterError, Fingerprint, Session};
use super::crypto::zte_password_hash;
use super::model::RouterConfig;
use super::web::{urlencode, Web};
use crate::gateway::Brand;
use crate::http::Tls;
use serde_json::Value;
use std::net::IpAddr;

pub struct ZteAdapter;

pub struct ZteSession;
impl Session for ZteSession {}

/// 去掉 XML 标签，拼接纯文本（等价于参考实现的 `''.join(root.itertext())`）。
pub(crate) fn xml_text(s: &str) -> String {
    let mut out = String::new();
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '<' => depth += 1,
            '>' => {
                if depth > 0 {
                    depth -= 1
                }
            }
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out.trim().to_string()
}

/// 登录挑战（nonce）的最大长度：真实固件只有几十个字符。
const MAX_NONCE: usize = 1024;

/// 第 2 步：`login_entry` 的 JSON 中取 `sess_token`。
pub(crate) fn parse_sess_token(body: &[u8]) -> Result<String, AdapterError> {
    let v: Value = serde_json::from_slice(body)
        .map_err(|_| AdapterError::Protocol("login_entry 不是 JSON".into()))?;
    Ok(v.get("sess_token")
        .and_then(|x| x.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(AdapterError::Protocol(
            "未取到 sess_token（可能已登录或固件不同）".into(),
        ))?
        .to_string())
}

/// 第 3 步：`login_token` 的 XML 文本即 nonce。
pub(crate) fn parse_nonce(body: &[u8]) -> Result<String, AdapterError> {
    let nonce = xml_text(&String::from_utf8_lossy(body));
    if nonce.is_empty() {
        return Err(AdapterError::Protocol("登录挑战为空".into()));
    }
    if nonce.len() > MAX_NONCE {
        return Err(AdapterError::Protocol("登录挑战过长".into()));
    }
    Ok(nonce)
}

/// 第 5 步：`login_need_refresh` 为真即成功。
pub(crate) fn login_succeeded(body: &[u8]) -> bool {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    v.get("login_need_refresh")
        .map(|x| x.as_bool() == Some(true) || x.as_i64().unwrap_or(0) != 0)
        .unwrap_or(false)
}

impl Adapter for ZteAdapter {
    type Session = ZteSession;

    fn name(&self) -> &'static str {
        "ZTE ZXHN"
    }
    fn brand(&self) -> Brand {
        Brand::Zte
    }
    fn matches(&self, fp: &Fingerprint) -> u8 {
        if fp.brand == Brand::Zte {
            85
        } else if fp.text.contains("zxhn") || fp.text.contains("zte") {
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
    ) -> Result<ZteSession, AdapterError> {
        let mut web = Web::new(addr, 80, Tls::None);
        let user = if username.is_empty() {
            "admin"
        } else {
            username
        };
        // 1. 初始 Cookie
        let _ = web.get("/").await;
        // 2. sess_token
        let r = web
            .get("/?_type=loginData&_tag=login_entry")
            .await
            .map_err(|e| AdapterError::Io(e.to_string()))?;
        let sess = parse_sess_token(&r.body)?;
        // 3. nonce
        let r = web
            .get("/?_type=loginData&_tag=login_token")
            .await
            .map_err(|e| AdapterError::Io(e.to_string()))?;
        let nonce = parse_nonce(&r.body)?;
        // 4 + 5. 提交
        let hashed = zte_password_hash(password, &nonce);
        let body = format!(
            "action=login&Username={}&Password={}&_sessionTOKEN={}",
            urlencode(user),
            urlencode(&hashed),
            urlencode(&sess),
        );
        let r = web
            .post_form("/?_type=loginData&_tag=login_entry", body.into_bytes())
            .await
            .map_err(|e| AdapterError::Io(e.to_string()))?;
        if login_succeeded(&r.body) {
            Ok(ZteSession)
        } else {
            Err(AdapterError::BadCredentials)
        }
    }

    async fn read_config(&self, _addr: IpAddr, _session: &ZteSession) -> RouterConfig {
        // 配置解析尚未适配（见文件头注释）。返回空配置，由 rules 如实说明。
        RouterConfig::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_text_concat() {
        assert_eq!(xml_text("<root><a>ab</a><b>cd</b></root>"), "abcd");
        assert_eq!(xml_text("  plain  "), "plain");
    }

    #[test]
    fn matches_brand() {
        let a = ZteAdapter;
        let fp = Fingerprint {
            brand: Brand::Zte,
            title: None,
            server: None,
            upnp_model: None,
            text: "zxhn f650".into(),
        };
        assert_eq!(a.matches(&fp), 85);
        assert!(!a.verified_on_real_device());
    }
}
