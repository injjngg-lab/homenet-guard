//! 本机网络环境：默认网卡、网段、网关、DNS、邻居表（ARP 缓存）。

use crate::model::NetworkSummary;
use crate::util::{normalize_mac, run_cmd};
use ipnet::{Ipv4Net, Ipv6Net};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone)]
pub struct LocalNet {
    pub iface_name: String,
    pub iface_desc: String,
    pub v4: Option<Ipv4Net>,
    pub v6: Vec<Ipv6Net>,
    pub mac: Option<String>,
    pub gateway_v4: Option<Ipv4Addr>,
    pub gateway_mac: Option<String>,
    pub dns_servers: Vec<IpAddr>,
    pub has_global_ipv6: bool,
    pub wan_ip: Option<IpAddr>,
    pub cgnat: Option<bool>,
    pub is_wireless_hint: bool,
    /// 默认网卡像是 VPN/隧道（全局 VPN 时默认路由走隧道，“本网段”是 VPN 服务商或公司的网络）。
    pub is_tunnel_hint: bool,
}

impl LocalNet {
    /// 读取系统默认网卡。
    pub fn detect() -> anyhow::Result<LocalNet> {
        let iface = netdev::get_default_interface()
            .map_err(|e| anyhow::anyhow!("无法确定默认网卡：{e}"))?;
        let v4 = iface.ipv4.iter().find(|n| !n.addr().is_loopback()).cloned();
        let gw = iface.gateway.clone();
        let gateway_v4 = gw.as_ref().and_then(|g| usable_gateway(&g.ipv4));
        let gateway_mac = gw
            .as_ref()
            .filter(|_| gateway_v4.is_some())
            .map(|g| g.mac_addr.to_string())
            .and_then(|m| normalize_mac(&m));
        let name_l = format!(
            "{} {} {}",
            iface.name,
            iface.friendly_name.clone().unwrap_or_default(),
            iface.description.clone().unwrap_or_default()
        )
        .to_lowercase();
        let is_wireless_hint = matches!(
            iface.if_type,
            netdev::interface::types::InterfaceType::Wireless80211
        ) || name_l.contains("wlan")
            || name_l.contains("wi-fi")
            || name_l.contains("wifi")
            || name_l.contains("wireless")
            || name_l.contains("无线")
            || name_l.starts_with("wl");
        let is_tunnel_hint = looks_like_tunnel(
            matches!(
                iface.if_type,
                netdev::interface::types::InterfaceType::Tunnel
                    | netdev::interface::types::InterfaceType::Ppp
            ),
            &name_l,
        );
        Ok(LocalNet {
            iface_name: iface
                .friendly_name
                .clone()
                .unwrap_or_else(|| iface.name.clone()),
            iface_desc: iface.description.clone().unwrap_or_default(),
            v4,
            v6: iface.ipv6.clone(),
            mac: iface
                .mac_addr
                .map(|m| m.to_string())
                .and_then(|m| normalize_mac(&m)),
            gateway_v4,
            gateway_mac: gateway_mac.filter(|m| m != "00:00:00:00:00:00"),
            dns_servers: iface.dns_servers.clone(),
            has_global_ipv6: iface.has_global_ipv6(),
            wan_ip: None,
            cgnat: None,
            is_wireless_hint,
            is_tunnel_hint,
        })
    }

    pub fn local_ip(&self) -> Option<Ipv4Addr> {
        self.v4.map(|n| n.addr())
    }

    pub fn summary(&self) -> NetworkSummary {
        NetworkSummary {
            interface: if self.iface_desc.is_empty() {
                self.iface_name.clone()
            } else {
                format!("{}（{}）", self.iface_name, self.iface_desc)
            },
            local_ip: self.local_ip().map(IpAddr::V4),
            local_mac: self.mac.clone(),
            subnet: self.v4.map(|n| n.trunc().to_string()),
            gateway_ip: self.gateway_v4.map(IpAddr::V4),
            gateway_mac: self.gateway_mac.clone(),
            dns_servers: self.dns_servers.clone(),
            has_global_ipv6: self.has_global_ipv6,
            wan_ip: self.wan_ip,
            cgnat: self.cgnat,
        }
    }
}

/// 判断默认网卡是否像 VPN/隧道。`name_l` 为小写的“名称 友好名称 描述”。
///
/// 只检测用户自己的网络：开着全局 VPN 时，系统默认网卡是 VPN 隧道，它的“本网段”
/// （如 10.8.0.0/24）属于 VPN 服务商或公司，而不是用户的家。这种情况拒绝扫描。
/// PPPoE 拨号（电脑直接拨号）时拿到的是公网地址，安全边界本来就会拒绝；这里一并识别。
pub fn looks_like_tunnel(type_is_tunnel: bool, name_l: &str) -> bool {
    if type_is_tunnel {
        return true;
    }
    let first = name_l.split_whitespace().next().unwrap_or("");
    const PREFIXES: &[&str] = &[
        "tun",
        "tap",
        "wg",
        "utun",
        "ppp",
        "ipsec",
        "gpd",
        "zt",
        "tailscale",
        "nordlynx",
        "proton",
        "cscotun",
    ];
    let prefix_hit = PREFIXES.iter().any(|p| {
        first.starts_with(p)
            && first[p.len()..]
                .chars()
                .all(|c| c.is_ascii_digit() || c == '-' || c == '_' || c == '.')
    });
    const WORDS: &[&str] = &[
        "vpn",
        "wireguard",
        "openvpn",
        "tap-windows",
        "wintun",
        "anyconnect",
        "globalprotect",
        "pangp",
        "fortinet",
        "fortissl",
        "zerotier",
        "tailscale",
        "juniper",
        "pulse secure",
        "sonicwall",
        "l2tp",
        "pptp",
        "ikev2",
    ];
    prefix_hit || WORDS.iter().any(|w| name_l.contains(w))
}

/// 从系统报告的网关地址里挑出真正可用的一个。
///
/// Windows 上默认路由是“在链路上”（下一跳 0.0.0.0，例如部分 PPPoE/VPN 拨号或下一跳就是本机地址）时，
/// 系统会把 0.0.0.0 报告为网关；它不是一台设备，不能当作路由器去探测或做修复前自检。
pub fn usable_gateway(candidates: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    candidates
        .iter()
        .copied()
        .find(|g| !g.is_unspecified() && !g.is_broadcast() && !g.is_multicast() && !g.is_loopback())
}

/// 读取系统邻居表（ARP 缓存）：IP → MAC。只返回已解析的单播条目。
pub async fn read_neighbors() -> BTreeMap<Ipv4Addr, String> {
    let text = if cfg!(target_os = "linux") {
        tokio::fs::read_to_string("/proc/net/arp")
            .await
            .unwrap_or_default()
    } else if cfg!(target_os = "windows") {
        run_cmd("arp", &["-a"]).await.unwrap_or_default()
    } else {
        run_cmd("arp", &["-an"]).await.unwrap_or_default()
    };
    parse_neighbors(&text)
}

/// 解析 Linux /proc/net/arp、Windows `arp -a`、macOS `arp -an` 的输出。
/// 只依赖 IP 与 MAC 的格式，不依赖系统语言（中文 Windows 的列名不同）。
pub fn parse_neighbors(text: &str) -> BTreeMap<Ipv4Addr, String> {
    static IP_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b").unwrap());
    static MAC_RE: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"\b([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})\b").unwrap());
    let (ip_re, mac_re) = (&*IP_RE, &*MAC_RE);
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let l = line.to_lowercase();
        if l.contains("incomplete") || l.contains("(incomplete)") {
            continue;
        }
        // Linux: flags 0x0 表示未完成。
        if line.split_whitespace().nth(2) == Some("0x0") {
            continue;
        }
        let (Some(ipm), Some(macm)) = (ip_re.captures(line), mac_re.captures(line)) else {
            continue;
        };
        let Ok(ip) = ipm[1].parse::<Ipv4Addr>() else {
            continue;
        };
        let Some(mac) = normalize_mac(&macm[1]) else {
            continue;
        };
        if ip.is_multicast() || ip.is_broadcast() || ip.octets()[3] == 255 {
            continue;
        }
        if mac == "00:00:00:00:00:00"
            || mac == "ff:ff:ff:ff:ff:ff"
            || mac.starts_with("01:00:5e")
            || mac.starts_with("33:33")
        {
            continue;
        }
        out.insert(ip, mac);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_linux_proc() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.168.3.1      0x1         0x2         a4:5e:60:00:11:22     *        eth0\n\
                 192.168.3.9      0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let m = parse_neighbors(t);
        assert_eq!(m.len(), 1);
        assert_eq!(m[&"192.168.3.1".parse().unwrap()], "a4:5e:60:00:11:22");
    }

    #[test]
    fn parse_windows_chinese() {
        let t = "\n接口: 192.168.1.5 --- 0x7\n  Internet 地址         物理地址              类型\n  192.168.1.1           48-7d-2e-aa-bb-cc     动态\n  192.168.1.255         ff-ff-ff-ff-ff-ff     静态\n  224.0.0.22            01-00-5e-00-00-16     静态\n";
        let m = parse_neighbors(t);
        assert_eq!(m.len(), 1);
        assert_eq!(m[&"192.168.1.1".parse().unwrap()], "48:7d:2e:aa:bb:cc");
    }

    #[test]
    fn unspecified_gateway_is_ignored() {
        let z = Ipv4Addr::UNSPECIFIED;
        let gw: Ipv4Addr = "192.168.1.1".parse().unwrap();
        assert_eq!(usable_gateway(&[z]), None);
        assert_eq!(usable_gateway(&[z, gw]), Some(gw));
        assert_eq!(usable_gateway(&[Ipv4Addr::BROADCAST]), None);
        assert_eq!(usable_gateway(&[]), None);
        assert_eq!(usable_gateway(&[gw]), Some(gw));
    }

    #[test]
    fn parse_macos() {
        let t = "? (192.168.0.1) at 0:1e:2a:b:c:d on en0 ifscope [ethernet]\n? (192.168.0.7) at (incomplete) on en0 ifscope [ethernet]\n";
        let m = parse_neighbors(t);
        assert_eq!(m[&"192.168.0.1".parse().unwrap()], "00:1e:2a:0b:0c:0d");
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn tunnel_detection() {
        for n in [
            "tun0  ",
            "wg0 wg0 ",
            "utun3  ",
            "ppp0  ",
            "以太网 2 tap-windows adapter v9",
            "{guid} 本地连接 wireguard tunnel",
            "{guid} vpn cisco anyconnect secure mobility client virtual miniport adapter",
            "gpd0  ",
        ] {
            assert!(looks_like_tunnel(false, n), "{n}");
        }
        for n in [
            "eth0  ",
            "enp3s0  ",
            "wlan0  ",
            "wlp2s0  ",
            "en0  ",
            "veth-pc  ",
            "{guid} wlan intel(r) wi-fi 6 ax201 160mhz",
            "{guid} 以太网 realtek pcie gbe family controller",
            "tunnelbroker-like-name-but-not  ",
        ] {
            assert!(!looks_like_tunnel(false, n), "{n}");
        }
        assert!(looks_like_tunnel(true, "eth0"));
    }
}
