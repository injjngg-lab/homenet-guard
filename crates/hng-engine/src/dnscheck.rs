//! 模块 2/5（部分）：DNS 设置与 DNS 劫持检测。四种探针交叉对比：
//! 1. 分类本机使用的 DNS 服务器（网关、知名公共 DNS、其他公网地址、局域网内其他设备）；
//! 2. 不存在域名探针：随机域名应返回“不存在”，被解析到 IP 说明被劫持（常见为广告导航页）；
//! 3. 拦截探针：向一个不提供 DNS 服务的保留地址发查询，收到应答说明有设备在透明拦截 53 端口；
//! 4. 真实域名比对：系统 DNS 与加密 DNS（DoH）结果不一致时，用 TLS 证书验证系统给出的 IP
//!    是否真的属于该网站——证书有效说明只是 CDN 差异，无效说明被指向了冒充的服务器。

use crate::context::Context;
use crate::dnsmsg::{self, parse_answer, DnsAnswer};
use crate::http::{self, Tls};
use crate::model::{Finding, Module, Severity, Strength};
use crate::scope::{is_bogon, is_private};
use crate::tlscheck::{verifier_webpki, verify_chain, Verdict};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// 知名公共 DNS（只收录确认无误的地址）。
pub fn known_public_dns(ip: IpAddr) -> Option<&'static str> {
    let s = ip.to_string();
    Some(match s.as_str() {
        "114.114.114.114" | "114.114.115.115" => "114DNS",
        "223.5.5.5" | "223.6.6.6" | "2400:3200::1" | "2400:3200:baba::1" => "阿里公共DNS",
        "119.29.29.29" | "182.254.116.116" | "2402:4e00::" => "腾讯 DNSPod",
        "180.76.76.76" | "2400:da00::6666" => "百度公共DNS",
        "1.1.1.1" | "1.0.0.1" | "2606:4700:4700::1111" | "2606:4700:4700::1001" => "Cloudflare",
        "8.8.8.8" | "8.8.4.4" | "2001:4860:4860::8888" | "2001:4860:4860::8844" => "Google",
        "9.9.9.9" | "149.112.112.112" => "Quad9",
        "208.67.222.222" | "208.67.220.220" => "OpenDNS",
        _ => return None,
    })
}

/// 用于比对的真实域名（含银行、支付、常用网站）。
pub const COMPARE_DOMAINS: &[&str] = &[
    "www.baidu.com",
    "www.qq.com",
    "www.taobao.com",
    "www.jd.com",
    "www.alipay.com",
    "www.icbc.com.cn",
    "www.ccb.com",
    "www.apple.com",
    "www.microsoft.com",
    "github.com",
];

struct DohServer {
    ip: &'static str,
    host: &'static str,
}

const DOH_SERVERS: &[DohServer] = &[
    DohServer {
        ip: "223.5.5.5",
        host: "dns.alidns.com",
    },
    DohServer {
        ip: "1.12.12.12",
        host: "doh.pub",
    },
    DohServer {
        ip: "1.1.1.1",
        host: "cloudflare-dns.com",
    },
];

/// 通过 DoH（RFC 8484，证书严格校验）查询。返回 (使用的服务器, 应答)。
pub async fn doh_query(
    ctx: &Context,
    name: &str,
    rtype: RecordType,
) -> Option<(String, DnsAnswer)> {
    for s in DOH_SERVERS {
        let Ok((id, q)) = dnsmsg::build_query(name, rtype, true) else {
            return None;
        };
        let addr = SocketAddr::new(s.ip.parse().ok()?, 443);
        let len = q.len() as u64;
        let req = http::Request {
            addr,
            host: s.host,
            method: "POST",
            path: "/dns-query",
            headers: vec![
                ("Content-Type", "application/dns-message".into()),
                ("Accept", "application/dns-message".into()),
            ],
            body: Some(q),
            tls: Tls::VerifyWebpki,
            timeout: Duration::from_secs(5),
            max_bytes: 16 * 1024,
        };
        let start = std::time::Instant::now();
        let res = http::send(req).await;
        // 无论成功与否都已向外发起了连接，都要记入联网记录。
        let (sent, recv) = res
            .as_ref()
            .map(|r| (r.bytes_sent, r.bytes_received))
            .unwrap_or((0, 0));
        ctx.log_net(
            format!("{} ({})", s.host, s.ip),
            format!(
                "加密 DNS 查询 {name}（用于比对是否被劫持）{}",
                if res.is_ok() { "" } else { "（未成功）" }
            ),
            if res.is_ok() { len.max(sent) } else { 0 },
            recv,
        );
        if let Ok(r) = res {
            if r.status == 200 {
                if let Ok((rid, a)) = parse_answer(&r.body, addr, start.elapsed().as_millis()) {
                    if rid == id {
                        return Some((s.host.to_string(), a));
                    }
                }
            }
        }
    }
    None
}

pub async fn run(ctx: &Context) -> Vec<Finding> {
    let mut out = vec![];
    let servers: Vec<IpAddr> = ctx
        .net
        .dns_servers
        .iter()
        .cloned()
        .filter(|ip| ip.is_ipv4() || !ip.to_string().starts_with("fe80"))
        .collect();
    out.extend(classify_servers(ctx, &servers));
    if servers.is_empty() {
        return out;
    }
    let timeout = Duration::from_secs(3);

    // 2. 不存在域名探针（对每个系统 DNS 服务器分别测试）
    let mut nx_hijack = vec![];
    let mut nx_ok = vec![];
    // 真正给出了回答的服务器数：一个都没回答时不能说“被正确处理”。
    let mut nx_answered = 0usize;
    for s in &servers {
        let name = format!("hng-{}.com", crate::util::random_label(20));
        let addr = SocketAddr::new(*s, 53);
        match dnsmsg::udp_query(addr, &name, RecordType::A, timeout).await {
            Ok(Some(a)) => {
                nx_answered += 1;
                if !a.ips.is_empty() {
                    nx_hijack.push(format!(
                        "向 {s} 查询不存在的域名 {name}，却得到了地址 {:?}",
                        a.ips
                    ));
                } else if a.rcode == ResponseCode::NXDomain {
                    nx_ok.push(format!("{s}：正确返回“域名不存在”"));
                } else {
                    nx_ok.push(format!("{s}：返回 {:?}，无地址", a.rcode));
                }
            }
            Ok(None) => nx_ok.push(format!("{s}：无应答")),
            Err(e) => nx_ok.push(format!("{s}：查询失败 {e}")),
        }
        if !is_private(*s) {
            ctx.log_net(
                format!("{s}:53"),
                "DNS 劫持检测：查询一个随机生成、不存在的域名",
                60,
                0,
            );
        }
    }
    if !nx_hijack.is_empty() {
        out.push(
            Finding::new("DNS-002", Module::Mitm, Severity::Yellow, "DNS 把“不存在的网址”解析到了别的地方")
                .strength(Strength::Strong)
                .what("查询一个随机生成、根本不存在的网址时，DNS 没有回答“不存在”，而是给出了一个服务器地址。")
                .risk("这是典型的 DNS 劫持：输错网址时会被带到广告或导航页。能这样做的人（运营商、被篡改的路由器）也有能力把正常网址指向假网站。")
                .fix("把路由器和电脑的 DNS 改为可信的公共 DNS（如 223.5.5.5 或 119.29.29.29），或在浏览器里开启“安全 DNS（DoH）”。若是运营商所为，可拨打客服要求关闭“DNS 纠错/导航”服务。")
                .evidences(nx_hijack),
        );
    } else if nx_answered == 0 {
        out.push(
            Finding::new(
                "DNS-002",
                Module::Mitm,
                Severity::Gray,
                "未能检测 DNS 是否会把不存在的网址解析到别处",
            )
            .what("向本机的 DNS 服务器查询随机网址时没有收到任何回答，无法判断。")
            .risk("可能是 DNS 服务器暂时不可用或网络受限；未检测不代表没有劫持。")
            .evidences(nx_ok),
        );
    } else {
        out.push(
            Finding::new(
                "DNS-002",
                Module::Mitm,
                Severity::Green,
                "不存在的网址被正确处理，未发现 DNS 纠错劫持",
            )
            .what("随机生成的不存在网址被正确回答为“不存在”。")
            .evidences(nx_ok),
        );
    }

    // 3. 拦截探针：TEST-NET-2 保留地址，不可能有真实 DNS 服务
    let trap: SocketAddr = "198.51.100.53:53".parse().unwrap();
    match dnsmsg::udp_query(trap, "www.baidu.com", RecordType::A, Duration::from_secs(3)).await {
        Ok(Some(a)) => out.push(
            Finding::new("DNS-003", Module::Mitm, Severity::Yellow, "有设备在偷偷拦截并代答你的 DNS 查询")
                .strength(Strength::Strong)
                .what("向一个保留的、根本不存在 DNS 服务的地址发出查询，却收到了回答。")
                .risk("说明路由器、光猫或运营商在透明拦截所有 DNS 请求：即使你手动设置了可信 DNS，查询仍会被它们处理，可能被篡改。部分路由器的“家长控制/广告过滤”也会这样做。")
                .fix("如果你没有开启路由器的家长控制或广告过滤，建议在浏览器和系统中启用加密 DNS（DoH/DoT），它们无法被这种方式拦截。")
                .evidence(format!("发往 {trap} 的查询收到来自 {} 的应答，结果 {:?}，耗时 {} 毫秒", a.from, a.ips, a.rtt_ms)),
        ),
        Ok(None) => out.push(
            Finding::new("DNS-003", Module::Mitm, Severity::Green, "未发现 DNS 透明拦截")
                .what("发往保留地址的 DNS 查询没有被任何设备代答。"),
        ),
        // 查询根本没发出去（例如没有路由）：检测没有运行，不能显示为绿色。
        Err(e) => out.push(
            Finding::new("DNS-003", Module::Mitm, Severity::Gray, "未检测 DNS 透明拦截")
                .what("探测查询没能发出（网络不可达），无法判断是否有设备在拦截 DNS。")
                .evidence(format!("发往 {trap} 的查询失败：{e}")),
        ),
    }
    ctx.log_net(
        "198.51.100.53:53（保留地址，不存在的服务器）",
        "DNS 拦截检测",
        40,
        0,
    );

    // 4. 真实域名比对
    if !ctx.opts.allow_internet {
        out.push(
            Finding::new(
                "DNS-004",
                Module::Mitm,
                Severity::Gray,
                "未检测常用网站的 DNS 结果是否被篡改",
            )
            .what("你选择了不访问外部网络。"),
        );
        return out;
    }
    out.extend(compare_domains(ctx, &servers).await);
    out
}

fn classify_servers(ctx: &Context, servers: &[IpAddr]) -> Vec<Finding> {
    let mut out = vec![];
    if servers.is_empty() {
        out.push(
            Finding::new(
                "DNS-001",
                Module::Gateway,
                Severity::Gray,
                "未能读取本机的 DNS 设置",
            )
            .what("系统没有报告任何 DNS 服务器。"),
        );
        return out;
    }
    let gw = ctx.net.gateway_v4.map(IpAddr::V4);
    let mut lines = vec![];
    let mut lan_other = vec![];
    for s in servers {
        let kind = if Some(*s) == gw {
            "网关（路由器/光猫）".to_string()
        } else if let Some(n) = known_public_dns(*s) {
            format!("知名公共 DNS（{n}）")
        } else if is_private(*s) {
            lan_other.push(*s);
            "局域网内的其他设备".to_string()
        } else {
            "公网地址（可能是运营商 DNS，需结合下面的劫持检测判断）".to_string()
        };
        lines.push(format!("{s}：{kind}"));
    }
    if !lan_other.is_empty() {
        out.push(
            Finding::new("DNS-001", Module::Gateway, Severity::Yellow, "DNS 指向了局域网内的另一台设备")
                .what(format!("本机的 DNS 服务器是 {:?}，它既不是路由器也不是公共 DNS，而是你家网络里的另一台设备。", lan_other))
                .risk("如果是你自己搭的广告过滤（如 Pi-hole、AdGuard Home）则正常；否则可能是被入侵的设备在冒充 DNS，把你引向假网站。")
                .fix("确认这台设备是你自己设置的。如果不是，在路由器 DHCP 设置里把 DNS 改回自动获取，并检查是否有陌生设备。")
                .evidences(lines),
        );
    } else {
        out.push(
            Finding::new("DNS-001", Module::Gateway, Severity::Green, "本机 DNS 设置")
                .what("本机使用的 DNS 服务器如下。路由器自身向上游使用哪个 DNS，需要登录路由器才能查看（品牌适配开发中）。")
                .evidences(lines),
        );
    }
    out
}

async fn compare_domains(ctx: &Context, servers: &[IpAddr]) -> Vec<Finding> {
    let wp = verifier_webpki();
    let primary = servers[0];
    let mut bad = vec![];
    let mut ok_lines = vec![];
    let mut doh_ok = false;
    for d in COMPARE_DOMAINS {
        let sys = dnsmsg::udp_query(
            SocketAddr::new(primary, 53),
            d,
            RecordType::A,
            Duration::from_secs(3),
        )
        .await
        .ok()
        .flatten();
        let doh = doh_query(ctx, d, RecordType::A).await;
        if !is_private(primary) {
            ctx.log_net(
                format!("{primary}:53"),
                format!("DNS 查询 {d}（比对是否被篡改）"),
                50,
                0,
            );
        }
        let Some(sys) = sys else {
            ok_lines.push(format!("{d}：系统 DNS 无应答"));
            continue;
        };
        if doh.is_some() {
            doh_ok = true;
        }
        let sys_set: BTreeSet<IpAddr> = sys.ips.iter().cloned().collect();
        let doh_set: BTreeSet<IpAddr> = doh
            .as_ref()
            .map(|(_, a)| a.ips.iter().cloned().collect())
            .unwrap_or_default();
        // 强信号：真实域名被解析到保留/内网地址
        if let Some(b) = sys.ips.iter().find(|ip| is_bogon(**ip)) {
            bad.push(format!(
                "{d} 被系统 DNS 解析到保留/内网地址 {b}（正常网站不可能是这个地址）"
            ));
            continue;
        }
        if sys_set.is_empty() {
            ok_lines.push(format!("{d}：系统 DNS 无 A 记录（{:?}）", sys.rcode));
            continue;
        }
        if !doh_set.is_empty() && !sys_set.is_disjoint(&doh_set) {
            ok_lines.push(format!("{d}：系统 DNS 与加密 DNS 结果一致"));
            continue;
        }
        // 不一致（或 DoH 不可用）：用 TLS 证书验证系统给出的地址
        let ip = *sys_set.iter().next().unwrap();
        let addr = SocketAddr::new(ip, 443);
        let hs = http::tls_handshake_chain(addr, d, Duration::from_secs(5)).await;
        ctx.log_net(format!("{d} ({ip})"), "TLS 握手验证 DNS 结果的真实性", 0, 0);
        match hs {
            Ok(chain) => {
                match verify_chain(&wp, &chain, d) {
                    Verdict::Ok => ok_lines.push(format!("{d}：系统 DNS 给出 {ip}，与加密 DNS 不同，但该地址持有 {d} 的有效证书（CDN 节点差异，正常）")),
                    Verdict::Fail(e) => bad.push(format!("{d}：系统 DNS 给出 {ip}，该服务器无法证明自己是 {d}（{e}）；加密 DNS 结果 {:?}", doh_set)),
                }
            }
            Err(e) => ok_lines.push(format!("{d}：系统 DNS 给出 {ip}，与加密 DNS {:?} 不同，且无法建立 TLS 连接验证（{e}），不作结论", doh_set)),
        }
    }
    let mut out = vec![];
    if !bad.is_empty() {
        let sev = if bad.len() >= 2 {
            Severity::Red
        } else {
            Severity::Yellow
        };
        out.push(
            Finding::new("DNS-004", Module::Mitm, sev, "常用网站的 DNS 结果被篡改")
                .strength(if bad.len() >= 2 { Strength::Strong } else { Strength::Medium })
                .what(format!("有 {} 个常用网站被你的 DNS 指向了无法证明身份的服务器。", bad.len()))
                .risk("这意味着访问这些网站时可能被带到仿冒网站，账号密码有被窃取的风险。")
                .fix("立即把路由器和电脑的 DNS 改为可信公共 DNS（223.5.5.5 或 119.29.29.29），登录路由器检查 DNS 设置是否被改，修改路由器管理密码。改完后重新体检确认。")
                .evidences(bad.into_iter().chain(ok_lines)),
        );
    } else {
        out.push(
            Finding::new(
                "DNS-004",
                Module::Mitm,
                Severity::Green,
                "常用网站的 DNS 结果正常",
            )
            .what(if doh_ok {
                format!(
                    "{} 个常用网站（含银行、支付）的 DNS 结果与加密 DNS 一致，或经证书验证属实。",
                    COMPARE_DOMAINS.len()
                )
            } else {
                "加密 DNS 无法连接，改用证书验证系统 DNS 给出的地址，均属实。".into()
            })
            .risk("只能说明检测时这些网站未被篡改；只针对个别网站或特定时段的劫持可能检测不到。")
            .evidences(ok_lines),
        );
    }
    out
}
