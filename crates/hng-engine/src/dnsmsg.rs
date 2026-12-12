//! DNS 报文构造与 UDP 查询的公共函数（DNS 劫持检测、mDNS 发现共用）。

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub fn build_query(
    name: &str,
    rtype: RecordType,
    recursion: bool,
) -> anyhow::Result<(u16, Vec<u8>)> {
    let id: u16 = rand::random();
    let mut m = Message::new(id, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = recursion;
    m.add_query(Query::query(Name::from_ascii(name)?, rtype));
    Ok((id, m.to_vec()?))
}

#[derive(Debug, Clone)]
pub struct DnsAnswer {
    pub rcode: ResponseCode,
    pub ips: Vec<IpAddr>,
    pub cnames: Vec<String>,
    /// 实际回应的服务器地址（可能与发往的地址不同，这本身就是被拦截的证据）。
    pub from: SocketAddr,
    pub rtt_ms: u128,
}

pub fn parse_answer(
    buf: &[u8],
    from: SocketAddr,
    rtt_ms: u128,
) -> anyhow::Result<(u16, DnsAnswer)> {
    let m = Message::from_vec(buf)?;
    let mut ips = vec![];
    let mut cnames = vec![];
    for r in &m.answers {
        match &r.data {
            RData::A(a) => ips.push(IpAddr::V4(a.0)),
            RData::AAAA(a) => ips.push(IpAddr::V6(a.0)),
            RData::CNAME(c) => cnames.push(c.0.to_ascii()),
            _ => {}
        }
    }
    Ok((
        m.metadata.id,
        DnsAnswer {
            rcode: m.metadata.response_code,
            ips,
            cnames,
            from,
            rtt_ms,
        },
    ))
}

/// 向指定服务器发一次 UDP DNS 查询。返回 None 表示超时（没有任何应答）。
pub async fn udp_query(
    server: SocketAddr,
    name: &str,
    rtype: RecordType,
    timeout: Duration,
) -> anyhow::Result<Option<DnsAnswer>> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse()?
    } else {
        "[::]:0".parse()?
    };
    let sock = UdpSocket::bind(bind).await?;
    let (id, q) = build_query(name, rtype, true)?;
    let start = std::time::Instant::now();
    sock.send_to(&q, server).await?;
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let r = tokio::time::timeout_at(deadline, sock.recv_from(&mut buf)).await;
        match r {
            Err(_) => return Ok(None),
            Ok(Err(e)) => {
                // Windows 上收到 ICMP 端口不可达会表现为 ConnectionReset，等同于“没有 DNS 服务”。
                if e.kind() == std::io::ErrorKind::ConnectionReset
                    || e.kind() == std::io::ErrorKind::ConnectionRefused
                {
                    return Ok(None);
                }
                return Err(e.into());
            }
            Ok(Ok((n, from))) => {
                if let Ok((rid, ans)) = parse_answer(&buf[..n], from, start.elapsed().as_millis()) {
                    if rid == id {
                        return Ok(Some(ans));
                    }
                }
            }
        }
    }
}
