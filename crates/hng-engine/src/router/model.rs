//! 登录检测读取到的、经过归一化的路由器/光猫配置。
//!
//! 设计原则：所有字段都是 `Option`，**未读到就是 `None`**——这样“没检测到”和“确认关闭”
//! 永远不会被混淆（避免给用户虚假的安全感）。密码等敏感内容绝不会出现在这里。

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 一条端口转发规则（只记录足以判断风险的字段）。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PortForward {
    pub name: Option<String>,
    pub proto: Option<String>,
    /// 外网端口（可能是范围，保留原始字符串）。
    pub external_port: Option<String>,
    /// 转发到的内网主机。
    pub internal_client: Option<String>,
    pub internal_port: Option<String>,
    pub enabled: Option<bool>,
}

/// 从 WAN（外网）侧访问设备管理界面的开关。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RemoteMgmt {
    pub web: Option<bool>,
    pub ssh: Option<bool>,
    pub telnet: Option<bool>,
}

impl RemoteMgmt {
    /// 是否有任何一种 WAN 侧远程管理被打开（只在已读到至少一项时才返回 `Some`）。
    pub fn any_enabled(&self) -> Option<bool> {
        let vals = [self.web, self.ssh, self.telnet];
        if vals.iter().all(|v| v.is_none()) {
            return None;
        }
        Some(vals.into_iter().any(|v| v == Some(true)))
    }
}

/// 归一化的路由器/光猫配置。字段语义见各自注释；全部 `Option`。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RouterConfig {
    pub model: Option<String>,
    pub firmware: Option<String>,
    /// WAN 口使用的 DNS 服务器（上游 DNS）。
    pub wan_dns: Option<Vec<IpAddr>>,
    /// 通过 DHCP 下发给局域网设备的 DNS 服务器。
    pub lan_dhcp_dns: Option<Vec<IpAddr>>,
    pub port_forwards: Option<Vec<PortForward>>,
    /// DMZ 主机地址；`Some(None)` 表示确认未开启，`Some(Some(ip))` 表示开到了某台设备。
    pub dmz_host: Option<Option<String>>,
    pub upnp_enabled: Option<bool>,
    pub remote_mgmt: Option<RemoteMgmt>,
    /// 管理员账号名（**只有名字**，绝不含密码）。
    pub admin_accounts: Option<Vec<String>>,
    pub tr069_enabled: Option<bool>,
    pub tr069_acs_url: Option<String>,
    pub tr069_conn_req_port: Option<u16>,
    /// 路由器自己报告的 WiFi 加密方式（如 WPA2-PSK）。
    pub wifi_security: Option<String>,
    pub wps_enabled: Option<bool>,
    /// IPv6 防火墙/入站过滤是否开启。
    pub ipv6_firewall: Option<bool>,
}

impl RouterConfig {
    /// 是否至少读到了一个有意义的配置字段（用于判断登录后是否真的读到了东西）。
    pub fn has_any(&self) -> bool {
        *self != RouterConfig::default()
    }
}
