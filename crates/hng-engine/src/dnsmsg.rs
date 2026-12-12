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

#[cfg(test)]
mod tests {
    use super::*;

    fn from() -> SocketAddr {
        "192.168.1.1:53".parse().unwrap()
    }

    #[test]
    fn parses_real_answer() {
        let (id, q) = build_query("www.baidu.com", RecordType::A, true).unwrap();
        let mut m = Message::from_vec(&q).unwrap();
        m.metadata.message_type = MessageType::Response;
        let name = Name::from_ascii("www.baidu.com.").unwrap();
        m.add_answer(hickory_proto::rr::Record::from_rdata(
            name,
            60,
            RData::A(hickory_proto::rr::rdata::A::new(180, 101, 49, 12)),
        ));
        let (rid, a) = parse_answer(&m.to_vec().unwrap(), from(), 1).unwrap();
        assert_eq!(rid, id);
        assert_eq!(a.ips, vec![IpAddr::from([180, 101, 49, 12])]);
    }

    #[test]
    fn compression_pointer_loops_terminate() {
        // 压缩指针指向自己 / 两个指针互指 / 指向报文之外：解析必须报错返回，不能死循环或崩溃。
        let hdr = |qd: u16, an: u16| {
            let mut h = vec![0x12, 0x34, 0x81, 0x80];
            h.extend_from_slice(&qd.to_be_bytes());
            h.extend_from_slice(&an.to_be_bytes());
            h.extend_from_slice(&[0, 0, 0, 0]);
            h
        };
        let mut self_loop = hdr(1, 0);
        self_loop.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
        let mut mutual = hdr(1, 0);
        mutual.extend_from_slice(&[0xC0, 0x0E, 0xC0, 0x0C, 0, 1, 0, 1]);
        let mut outside = hdr(1, 0);
        outside.extend_from_slice(&[0xFF, 0xFF, 0, 1, 0, 1]);
        let mut answer_loop = hdr(0, 1);
        answer_loop.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
        // 很长的指针链（每个标签都指向前一个），总长度不能超过 255 字节的限制。
        let mut chain = hdr(1, 0);
        chain.extend_from_slice(&[1, b'a', 0]);
        for i in 0..400u16 {
            let prev = 12 + if i == 0 { 0 } else { 3 + (i - 1) * 4 };
            chain.extend_from_slice(&[1, b'a']);
            chain.extend_from_slice(&(0xC000 | prev).to_be_bytes());
        }
        chain.extend_from_slice(&[0, 1, 0, 1]);
        for b in [self_loop, mutual, outside, answer_loop, chain] {
            let _ = parse_answer(&b, from(), 1);
        }
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_bytes_never_panic(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..600)) {
            let _ = parse_answer(&b, from(), 0);
        }
    }
}
