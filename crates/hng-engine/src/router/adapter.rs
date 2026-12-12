//! 适配器接口：每个品牌一个适配器，负责“识别 → 登录 → 读取配置”。
//!
//! 诚实原则：如果某个品牌/型号找不到可信的公开开源登录协议实现，就只做指纹识别
//! （`supports_login() == false`），登录返回“尚未适配”，绝不臆造协议。
//! `verified_on_real_device()` 为 `false` 时，结论会明确标注“依据公开开源实现编写，尚未在真机上验证”。

use super::model::{PortForward, RemoteMgmt, RouterConfig};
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
    #[error("该型号暂不支持自动修改这项设置（参考的开源实现中没有对应接口），请按教程手动修改")]
    WriteUnsupported,
    #[error("设备拒绝了修改：{0}")]
    WriteRejected(String),
}

/// 一键修复用到的路由器写操作。只有在参考的公开开源实现里能找到确切请求格式的操作，
/// 适配器才会声明支持（`Adapter::supports_write`）；其余一律“不支持”，界面回退到手动教程。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOp {
    SetUpnp,
    SetWps,
    SetWanDns,
    DeletePortForward,
    /// 回滚“删除端口转发”时需要把规则加回去。
    AddPortForward,
    SetDmz,
    SetRemoteMgmt,
    ChangeAdminPassword,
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
                // 下标必须在与 detail 等长的字符串上找：to_lowercase() 会改变部分字符的字节长度
                // （如 'İ'），在 dl 上找到的下标拿去切 detail 会错位，甚至落在多字节字符中间而崩溃。
                // 设备返回的 Server 头/页面标题都会进入 detail，属于不可信输入。
                let al = detail.to_ascii_lowercase();
                if let Some(idx) = al.find("标题:") {
                    title = Some(detail[idx..].trim_start_matches("标题:").trim().to_string());
                }
                if let Some(idx) = al.find("server:") {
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

    // ---- 一键修复：可选的写操作（默认全部“不支持”）----
    //
    // 只有当参考的开源实现给出了确切的请求格式时才可以覆盖这些方法，并在
    // `supports_write` 中声明；绝不臆造协议。

    /// 是否支持某个写操作。
    fn supports_write(&self, _op: WriteOp) -> bool {
        false
    }

    /// 修改前读取恢复所需的原始字段（除 `RouterConfig` 之外，按适配器自定义）。
    async fn snapshot_raw(&self, _addr: IpAddr, _session: &Self::Session) -> serde_json::Value {
        serde_json::Value::Null
    }

    async fn set_upnp(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _enabled: bool,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    async fn set_wps(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _enabled: bool,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    /// 设置 WAN DNS；`None` 表示改回“自动获取”。
    async fn set_wan_dns(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _servers: Option<&[IpAddr]>,
        _raw: &serde_json::Value,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    async fn delete_port_forward(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _rule: &PortForward,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    async fn add_port_forward(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _rule: &PortForward,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    /// 设置 DMZ；`None` 表示关闭。
    async fn set_dmz(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _host: Option<&str>,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    async fn set_remote_mgmt(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _rm: &RemoteMgmt,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }

    async fn change_admin_password(
        &self,
        _addr: IpAddr,
        _session: &Self::Session,
        _old: &str,
        _new: &str,
    ) -> Result<(), AdapterError> {
        Err(AdapterError::WriteUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OpenPort;

    fn dev_with_detail(detail: &str) -> Device {
        let mut d = Device::new("192.168.1.1".parse().unwrap());
        d.open_ports.push(OpenPort {
            port: 80,
            proto: "tcp".into(),
            service: "http".into(),
            banner: None,
            tags: vec![],
            detail: Some(detail.into()),
        });
        d
    }

    #[test]
    fn fingerprint_hostile_case_folding_does_not_panic() {
        // 模糊测试发现：'İ' 小写后变长，dl 上的下标拿去切 detail 会落在“标”字中间而崩溃。
        // detail 里的 Server 头和页面标题都由设备控制。
        let d = dev_with_detail("HTTP 200；Server: İİİİİİİİİİİİİİİİİİİİ；标题: 路由器");
        let fp = Fingerprint::from_device(&d, None);
        assert_eq!(fp.title.as_deref(), Some("路由器"));
        assert!(fp.server.unwrap().starts_with("İİ"));
        let d = dev_with_detail("İİİİ标题: 中文");
        assert_eq!(
            Fingerprint::from_device(&d, None).title.as_deref(),
            Some("中文")
        );
    }

    #[test]
    fn fingerprint_title_and_server() {
        let d = dev_with_detail("HTTP 200；Server: lighttpd；标题: MiWiFi");
        let fp = Fingerprint::from_device(&d, None);
        assert_eq!(fp.server.as_deref(), Some("lighttpd；标题: MiWiFi"));
        assert_eq!(fp.title.as_deref(), Some("MiWiFi"));
    }
}
