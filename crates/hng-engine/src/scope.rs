//! 安全边界：引擎只允许对“用户自己所在的局域网”发起主动探测。
//!
//! 这是产品原则“只检测用户自己的网络”在代码层面的实现。所有主动扫描（端口扫描、
//! 服务探测、UPnP 查询等）在发包前都必须经过 `Scope::check`，任何不在本机所在私有网段
//! 内的地址都会被拒绝，即使调用方（界面或命令行）传入了别的地址也一样。

use ipnet::{Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// 允许的最大扫描网段：/22（1024 个地址）。更大的网段通常不是家庭网络。
pub const MIN_PREFIX_V4: u8 = 22;

#[derive(Debug, Clone)]
pub struct Scope {
    v4: Vec<Ipv4Net>,
    v6: Vec<Ipv6Net>,
    /// 额外允许的单个私有地址（例如路由器上游的光猫管理地址），同样必须是私有地址。
    extra: Vec<IpAddr>,
}

#[derive(Debug, thiserror::Error)]
pub enum ScopeError {
    #[error("目标 {0} 不在本机所在的家庭局域网内，已拒绝探测（产品只检测你自己的网络）")]
    OutOfScope(IpAddr),
    #[error("网段 {0} 不是私有地址段，已拒绝扫描")]
    NotPrivate(String),
    #[error("网段 {0} 过大（超过 /{MIN_PREFIX_V4}），不像家庭网络，已拒绝扫描")]
    TooLarge(String),
}

pub fn is_private_v4(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

/// CGNAT 共享地址段 100.64.0.0/10（RFC 6598）。
pub fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

pub fn is_private_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xfe00) == 0xfc00 /* ULA */ || (s[0] & 0xffc0) == 0xfe80 /* link-local */
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => is_private_v4(v),
        IpAddr::V6(v) => is_private_v6(v),
    }
}

/// 不可能出现在公网 DNS 应答中的地址（劫持/投毒的强信号）。
pub fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || is_cgnat_v4(v)
                || o[0] == 0
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240
        }
        IpAddr::V6(v) => {
            v.is_loopback() || v.is_unspecified() || v.is_multicast() || is_private_v6(v)
        }
    }
}

impl Scope {
    /// 由本机网卡的地址建立边界。
    pub fn new(v4: Vec<Ipv4Net>, v6: Vec<Ipv6Net>) -> Result<Self, ScopeError> {
        let mut ok4 = vec![];
        for n in v4 {
            if !is_private_v4(n.addr()) {
                return Err(ScopeError::NotPrivate(n.to_string()));
            }
            if n.prefix_len() < MIN_PREFIX_V4 {
                return Err(ScopeError::TooLarge(n.to_string()));
            }
            ok4.push(n.trunc());
        }
        // IPv6 只保留链路本地与 ULA；公网 IPv6 前缀不做主动扫描（/64 也无法遍历）。
        let ok6 = v6
            .into_iter()
            .filter(|n| is_private_v6(n.addr()))
            .map(|n| n.trunc())
            .collect();
        Ok(Scope {
            v4: ok4,
            v6: ok6,
            extra: vec![],
        })
    }

    /// 允许一个额外的私有地址（只接受私有地址）。
    pub fn allow_extra(&mut self, ip: IpAddr) -> Result<(), ScopeError> {
        if !is_private(ip) {
            return Err(ScopeError::NotPrivate(ip.to_string()));
        }
        if !self.extra.contains(&ip) {
            self.extra.push(ip);
        }
        Ok(())
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.extra.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v) => is_private_v4(v) && self.v4.iter().any(|n| n.contains(&v)),
            IpAddr::V6(v) => is_private_v6(v) && self.v6.iter().any(|n| n.contains(&v)),
        }
    }

    pub fn check(&self, ip: IpAddr) -> Result<(), ScopeError> {
        if self.contains(ip) {
            Ok(())
        } else {
            Err(ScopeError::OutOfScope(ip))
        }
    }

    /// 本网段内所有可扫描的主机地址（去掉网络地址和广播地址）。
    pub fn v4_hosts(&self) -> Vec<Ipv4Addr> {
        let mut out = vec![];
        for n in &self.v4 {
            out.extend(n.hosts());
        }
        out
    }

    pub fn v4_nets(&self) -> &[Ipv4Net] {
        &self.v4
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scope() -> Scope {
        Scope::new(vec!["192.168.3.17/24".parse().unwrap()], vec![]).unwrap()
    }

    #[test]
    fn allows_only_local_subnet() {
        let s = scope();
        assert!(s.check("192.168.3.1".parse().unwrap()).is_ok());
        assert!(s.check("192.168.3.254".parse().unwrap()).is_ok());
        assert!(s.check("192.168.4.1".parse().unwrap()).is_err());
        assert!(s.check("8.8.8.8".parse().unwrap()).is_err());
        assert!(s.check("10.0.0.1".parse().unwrap()).is_err());
    }

    #[test]
    fn rejects_public_and_large_nets() {
        assert!(Scope::new(vec!["1.2.3.4/24".parse().unwrap()], vec![]).is_err());
        assert!(Scope::new(vec!["10.0.0.5/8".parse().unwrap()], vec![]).is_err());
        assert!(Scope::new(vec!["10.0.0.5/22".parse().unwrap()], vec![]).is_ok());
    }

    #[test]
    fn extra_must_be_private() {
        let mut s = scope();
        assert!(s.allow_extra("192.168.1.1".parse().unwrap()).is_ok());
        assert!(s.check("192.168.1.1".parse().unwrap()).is_ok());
        assert!(s.allow_extra("114.114.114.114".parse().unwrap()).is_err());
    }

    #[test]
    fn hosts_excludes_network_and_broadcast() {
        let h = scope().v4_hosts();
        assert_eq!(h.len(), 254);
        assert_eq!(h[0], Ipv4Addr::new(192, 168, 3, 1));
    }

    #[test]
    fn bogons() {
        assert!(is_bogon("192.168.1.1".parse().unwrap()));
        assert!(is_bogon("100.64.1.1".parse().unwrap()));
        assert!(is_bogon("127.0.0.1".parse().unwrap()));
        assert!(!is_bogon("223.5.5.5".parse().unwrap()));
        assert!(is_cgnat_v4("100.127.255.1".parse().unwrap()));
        assert!(!is_cgnat_v4("100.128.0.1".parse().unwrap()));
    }
}
