//! 适配器接口：每个品牌一个适配器，负责“识别 → 登录 → 读取配置”。
//!
//! 诚实原则：如果某个品牌/型号找不到可信的公开开源登录协议实现，就只做指纹识别
//! （`supports_login() == false`），登录返回“尚未适配”，绝不臆造协议。
//! `verified_on_real_device()` 为 `false` 时，结论会明确标注“依据公开开源实现编写，尚未在真机上验证”。

use super::model::RouterConfig;
use crate::gateway::Brand;
use crate::model::Device;
use std::net::IpAddr;

/// 登录/读取过程中的错误（对用户用词友好，绝不含密码）。
#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("登录失败：用户名或密码错误")]
    BadCredentials,
    #[error("该型号登录检测尚未适配")]
    NotAdapted,
    #[error("连接设备失败：{0}")]
    Io(String),
    #[error("设备返回了无法解析的数据：{0}")]
    Protocol(String),
}

/// 供适配器做品牌/型号匹配的指纹（来自不登录就能拿到的线索）。
#[derive(Debug, Clone)]
pub struct Fingerprint {
    pub brand: Brand,
    pub title: Option<String>,
    pub server: Option<String>,
    pub upnp_model: Option<String>,
    /// 所有线索拼起来的小写文本，便于关键字匹配。
    pub text: String,
}

impl Fingerprint {
    /// 由网关设备（及可选的 UPnP 型号）构造指纹。
    pub fn from_device(d: &Device, upnp_model: Option<&str>) -> Self {
        let mut text = String::new();
        let mut title = None;
        let mut server = None;
        for p in &d.open_ports {
            if let Some(detail) = &p.detail {
                let dl = detail.to_lowercase();
                if let Some(idx) = dl.find("标题:") {
                    title = Some(detail[idx..].trim_start_matches("标题:").trim().to_string());
                }
                if let Some(idx) = dl.find("server:") {
                    server = Some(detail[idx + "server:".len()..].trim().to_string());
                }
                text.push(' ');
                text.push_str(&dl);
            }
            if let Some(b) = &p.banner {
                text.push(' ');
                text.push_str(&b.to_lowercase());
            }
        }
        for c in &d.clues {
            text.push(' ');
            text.push_str(&c.to_lowercase());
        }
        if let Some(m) = &d.model {
            text.push(' ');
            text.push_str(&m.to_lowercase());
        }
        if let Some(v) = &d.vendor {
            text.push(' ');
            text.push_str(&v.to_lowercase());
        }
        if let Some(m) = upnp_model {
            text.push(' ');
            text.push_str(&m.to_lowercase());
        }
        Fingerprint {
            brand: crate::gateway::detect_brand(&text),
            title,
            server,
            upnp_model: upnp_model.map(|s| s.to_string()),
            text,
        }
    }
}

/// 登录后持有的会话（Cookie/token 等），由各适配器自定义。
pub trait Session {}

/// 适配器统一接口。`login` 与 `read_config` 分开，和产品方案一致。
#[allow(async_fn_in_trait)]
pub trait Adapter {
    type Session: Session;

    fn name(&self) -> &'static str;
    fn brand(&self) -> Brand;
    /// 指纹匹配置信度 0–100（0 表示不是本品牌）。
    fn matches(&self, fp: &Fingerprint) -> u8;
    /// 是否已在真机上验证过（首批适配器均为 `false`）。
    fn verified_on_real_device(&self) -> bool {
        false
    }
    /// 是否实现了登录（指纹-only 适配器为 `false`）。
    fn supports_login(&self) -> bool {
        true
    }

    /// 登录设备，成功返回会话。只读，不改任何设置。
    async fn login(
        &self,
        addr: IpAddr,
        username: &str,
        password: &str,
    ) -> Result<Self::Session, AdapterError>;

    /// 用已建立的会话读取配置（只读）。
    async fn read_config(&self, addr: IpAddr, session: &Self::Session) -> RouterConfig;

    /// 退出登录（best-effort，失败不影响结论）。
    async fn logout(&self, _addr: IpAddr, _session: &Self::Session) {}
}
