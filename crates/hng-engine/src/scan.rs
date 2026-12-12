//! 一键体检的总流程。界面（桌面 App）和命令行都只调用 `run`。

use crate::context::{Context, Options, ProgressFn};
use crate::model::{Device, Finding, Module, Report, Severity};
use crate::netinfo::LocalNet;
use crate::scope::Scope;
use crate::store::{KnownDevice, Store};
use crate::{
    discovery, dnscheck, exposure, gateway, httpinject, identify, lanmitm, portscan, score,
    tlscheck, upnp, util, wifi,
};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const OUT_OF_SCOPE: &[&str] = &[
    "芯片、基带级后门，以及运营商上游骨干网的监听：软件层面无法检测。",
    "已加密内容本身（HTTPS、加密聊天）：本产品不解密任何内容，只能看到连接的元数据。",
    "手机、电脑操作系统内部的恶意软件：请配合使用终端安全软件。",
    "只在特定时间出现、或只针对特定网站的劫持：一次体检可能错过，需要持续监控（第二阶段的旁路盒子）。",
    "全屋设备的数据去向（发给了谁、发了多少）：需要旁路盒子，桌面版看不到其他设备的流量。",
    "固件内部的后门：需要固件分析（第三阶段）；本次只能通过开放端口和行为间接发现。",
];

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("请先确认这是你自己的网络。本软件只检测你自己的家庭网络。")]
    NotConfirmed,
    #[error("无法读取本机网络：{0}")]
    Net(String),
    #[error(transparent)]
    Scope(#[from] crate::scope::ScopeError),
    #[error("本机没有 IPv4 地址，可能没有连接网络")]
    NoIpv4,
    #[error("当前默认网络是 VPN/隧道（{0}），它的“本网段”属于 VPN 服务商或公司，不是你家的网络，已拒绝扫描。请先断开 VPN 再体检。")]
    Tunnel(String),
}

pub async fn run(
    opts: Options,
    progress: Option<ProgressFn>,
    store_dir: Option<std::path::PathBuf>,
) -> Result<Report, ScanError> {
    if !opts.confirmed_own_network {
        return Err(ScanError::NotConfirmed);
    }
    let started = std::time::Instant::now();
    let started_at = util::now_rfc3339();
    let net = LocalNet::detect().map_err(|e| ScanError::Net(e.to_string()))?;
    if net.is_tunnel_hint {
        return Err(ScanError::Tunnel(net.iface_name.clone()));
    }
    let v4 = net.v4.ok_or(ScanError::NoIpv4)?;
    let scope = Scope::new(vec![v4], net.v6.clone())?;
    let mut ctx = Context::new(net, scope, opts, progress);

    // 1. 发现
    let (mut devices, ssdp) = discovery::discover(&ctx).await;
    backfill_gateway_mac(&mut ctx.net, &devices);

    // 2. 端口扫描
    ctx.progress("扫描端口与服务", 20);
    let ports = portscan::port_list(ctx.opts.deep);
    let global = Arc::new(Semaphore::new(ctx.opts.global_concurrency));
    let total = devices.len().max(1);
    let done = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let futs = devices.iter().map(|d| {
        let ctx = ctx.clone();
        let ports = ports.clone();
        let global = global.clone();
        let done = done.clone();
        let ip = d.ip;
        async move {
            let r = portscan::scan_host(&ctx, ip, &ports, global).await;
            let n = done.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            ctx.progress(
                &format!("扫描端口与服务（{n}/{total}）"),
                (20 + n * 40 / total) as u8,
            );
            r
        }
    });
    let results = futures::future::join_all(futs).await;
    for (d, r) in devices.iter_mut().zip(results) {
        d.open_ports = r;
        identify::identify(d);
    }

    // 3. 上游光猫
    ctx.progress("识别路由器与光猫", 62);
    let gateway_is_ont = devices
        .iter()
        .any(|d| d.is_gateway && d.kind == crate::model::DeviceKind::Ont);
    let upstream = if gateway_is_ont {
        None
    } else {
        gateway::probe_upstream_ont(&mut ctx).await
    };

    // 4. 网络级检测（并行）
    ctx.progress("检测 DNS、HTTPS、WiFi、UPnP", 70);
    let (igd, dns_f, tls_f, http_f, (wifi_status, wifi_f), dhcp_f) = tokio::join!(
        upnp::check_igd(&ctx, &ssdp),
        dnscheck::run(&ctx),
        tlscheck::run(&ctx),
        httpinject::run(&ctx),
        wifi::run(&ctx),
        lanmitm::check_dhcp(&ctx),
    );
    ctx.progress("汇总结果", 92);

    let mut findings: Vec<Finding> = vec![];
    findings.extend(dns_f);
    findings.extend(tls_f);
    findings.extend(http_f);
    findings.extend(wifi_f);
    findings.extend(dhcp_f);
    if let Some(pw) = &ctx.opts.wifi_password {
        let mut f = wifi::password_strength(pw);
        if let Some(s) = &wifi_status {
            f = f.evidence(format!("对应 WiFi：{}", s.ssid));
        }
        findings.push(f);
    } else {
        findings.push(
            Finding::new(
                "WIFI-PW",
                Module::Wifi,
                Severity::Gray,
                "WiFi 密码强度未检测",
            )
            .what("没有输入 WiFi 密码。输入后可在本机评估强度（不保存、不上传）。"),
        );
    }

    let (gw_f, wan, cgnat) = gateway::evaluate(&ctx, &devices, upstream.as_ref(), &igd);
    ctx.net.wan_ip = wan;
    ctx.net.cgnat = cgnat;
    findings.extend(gw_f);

    // 2b. 登录检测（仅在用户提供凭据或勾选默认口令尝试时运行）。
    if ctx.opts.router_credentials.is_some() || ctx.opts.try_default_router_password {
        ctx.progress("登录检测路由器/光猫", 90);
        let gw_dev = devices.iter().find(|d| d.is_gateway);
        let wan_public = cgnat.map(|c| !c);
        let router_f = crate::router::audit(
            &ctx,
            gw_dev,
            upstream.as_ref(),
            igd.model.as_deref(),
            wan_public,
        )
        .await;
        if !router_f.is_empty() {
            // 用登录检测的结果替换占位的 GW-LOGIN。
            findings.retain(|f| f.rule_id != "GW-LOGIN");
            findings.extend(router_f);
        }
    }

    // 5. 历史对比（陌生设备、网关 MAC 变化）
    let store = Store::open(store_dir.unwrap_or_else(Store::default_dir)).ok();
    let mut state = store.as_ref().map(|s| s.load()).unwrap_or_default();
    let net_key = ctx
        .net
        .gateway_mac
        .clone()
        .or_else(|| {
            devices
                .iter()
                .find(|d| d.is_gateway)
                .and_then(|d| d.mac.clone())
        })
        .unwrap_or_else(|| "unknown".into());
    let seen: Vec<String> = devices
        .iter()
        .filter(|d| !d.is_self)
        .filter_map(|d| d.mac.clone())
        .collect();
    let subnet = ctx.net.v4.map(|n| n.trunc().to_string());
    let ns = state.network_for(&net_key, subnet.as_deref(), &seen);
    let first_scan = ns.scans == 0;
    findings.extend(lanmitm::check_arp(
        &ctx,
        &devices,
        ns.gateway_mac.as_deref(),
    ));
    let now = util::now_rfc3339();
    let mut new_devices = vec![];
    for d in devices.iter_mut() {
        let Some(mac) = d.mac.clone() else { continue };
        match ns.devices.get_mut(&mac) {
            Some(k) => {
                k.last_seen = now.clone();
                k.last_ip = d.ip.to_string();
            }
            None => {
                if !first_scan && !d.is_self {
                    d.is_new = true;
                    new_devices.push(format!(
                        "{}：{}，MAC {}，{}",
                        d.ip,
                        d.display_name(),
                        mac,
                        d.kind.label()
                    ));
                }
                ns.devices.insert(
                    mac,
                    KnownDevice {
                        first_seen: now.clone(),
                        last_seen: now.clone(),
                        last_ip: d.ip.to_string(),
                        label: None,
                        vendor: d.vendor.clone(),
                    },
                );
            }
        }
    }
    if let Some(g) = devices
        .iter()
        .find(|d| d.is_gateway)
        .and_then(|d| d.mac.clone())
    {
        ns.gateway_mac = Some(g);
    }
    ns.scans += 1;
    if let Some(s) = &store {
        let _ = s.save(&state);
    }

    findings.push(device_summary(&devices, first_scan));
    if !new_devices.is_empty() {
        findings.push(
            Finding::new(
                "DEV-NEW",
                Module::Discovery,
                Severity::Yellow,
                format!("发现 {} 台上次体检时没有的设备", new_devices.len()),
            )
            .what("这些设备是第一次出现在你家网络里。")
            .risk("可能是新买的设备、来访客人的手机，也可能是蹭网者。")
            .fix("逐一确认是否认识这些设备。不认识的话，修改 WiFi 密码，并在路由器中把它拉黑。")
            .evidences(new_devices),
        );
    }

    // 6. 危险服务
    for d in &devices {
        findings.extend(exposure::evaluate_device(d));
    }
    if let Some(u) = &upstream {
        findings.extend(exposure::evaluate_device(u));
    }
    findings.push(self_check(&ctx));

    score::sort(&mut findings);
    let score = score::score(&findings);
    let mut all_devices = devices;
    if let Some(u) = upstream {
        all_devices.push(u);
    }
    all_devices.sort_by_key(|d| {
        (
            !d.is_gateway,
            !matches!(d.kind, crate::model::DeviceKind::Ont),
            ip_key(d.ip),
        )
    });
    // 分步修复教程：按规则 + 网关品牌 + 设备类型 + 本机系统挑选（保留原有的简短 fix）。
    crate::remedy::guides::attach(
        &mut findings,
        &all_devices,
        crate::remedy::guides::HostOs::current(),
    );
    ctx.progress("完成", 100);
    let mut report = Report {
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        started_at,
        finished_at: util::now_rfc3339(),
        duration_secs: started.elapsed().as_secs_f64(),
        deep_scan: ctx.opts.deep,
        score,
        network: ctx.summary(),
        devices: all_devices,
        findings,
        netlog: ctx.take_netlog(),
        out_of_scope: OUT_OF_SCOPE.iter().map(|s| s.to_string()).collect(),
    };
    // 给可以一键修复的结论挂上修复项（只挂支持的；不支持的由界面回退到手动教程）。
    crate::remedy::annotate(&mut report);
    Ok(report)
}

/// 体检开始时系统邻居表里可能还没有网关的条目（刚开机、ARP 缓存已过期），此时读不到网关 MAC。
/// 发现阶段的主动探测会触发 ARP 解析，这里用解析到的结果回填，否则报告中的“网关 MAC”为空。
fn backfill_gateway_mac(net: &mut LocalNet, devices: &[Device]) {
    if net.gateway_mac.is_none() {
        net.gateway_mac = devices
            .iter()
            .find(|d| d.is_gateway)
            .and_then(|d| d.mac.clone());
    }
}

fn ip_key(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    }
}

fn device_summary(devices: &[Device], first: bool) -> Finding {
    let mut ev = vec![];
    for d in devices {
        ev.push(format!(
            "{} {} — {}{}，厂商 {}，开放端口 {:?}",
            d.ip,
            d.mac.clone().unwrap_or_default(),
            d.kind.label(),
            if d.confidence < 60 && d.kind != crate::model::DeviceKind::ThisComputer {
                "（不确定）"
            } else {
                ""
            },
            d.vendor.clone().unwrap_or("未知".into()),
            d.open_ports.iter().map(|p| p.port).collect::<Vec<_>>()
        ));
    }
    Finding::new(
        "DEV-LIST",
        Module::Discovery,
        Severity::Green,
        format!("发现 {} 台设备", devices.len()),
    )
    .what(if first {
        "这是本软件第一次在这个网络体检，已记住这些设备，下次体检时会提醒新出现的设备。"
    } else {
        "已与上次体检的设备清单对比。"
    })
    .risk("开启了“AP 隔离”的访客网络中的设备、深度休眠的设备可能发现不了。")
    .evidences(ev)
}

fn self_check(ctx: &Context) -> Finding {
    let log = ctx.take_netlog();
    Finding::new("SELF-001", Module::SelfCheck, Severity::Green, "本软件自检")
        .what(format!("本次体检中本软件对外联网 {} 次，全部用于检测（明细见“本软件联网记录”），没有上传你的任何数据；本软件不监听任何网络端口。", log.len()))
        .evidence("所有分析在本机完成；设备清单加密保存在本机用户目录".to_string())
        .evidence(format!("扫描范围限定为本机所在网段 {}", ctx.net.v4.map(|n| n.trunc().to_string()).unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(gw_mac: Option<&str>) -> LocalNet {
        LocalNet {
            iface_name: "eth0".into(),
            iface_desc: String::new(),
            v4: Some("192.168.50.10/24".parse().unwrap()),
            v6: vec![],
            mac: None,
            gateway_v4: Some("192.168.50.1".parse().unwrap()),
            gateway_mac: gw_mac.map(|s| s.to_string()),
            dns_servers: vec![],
            has_global_ipv6: false,
            wan_ip: None,
            cgnat: None,
            is_wireless_hint: false,
            is_tunnel_hint: false,
        }
    }

    fn gateway(mac: &str) -> Device {
        let mut d = Device::new("192.168.50.1".parse().unwrap());
        d.is_gateway = true;
        d.mac = Some(mac.into());
        d
    }

    #[test]
    fn gateway_mac_backfilled_from_discovery() {
        let mut n = net(None);
        backfill_gateway_mac(&mut n, &[gateway("00:14:78:5a:00:01")]);
        assert_eq!(n.gateway_mac.as_deref(), Some("00:14:78:5a:00:01"));
        assert_eq!(
            n.summary().gateway_mac.as_deref(),
            Some("00:14:78:5a:00:01")
        );
    }

    #[test]
    fn system_gateway_mac_is_kept() {
        let mut n = net(Some("00:14:78:5a:00:01"));
        backfill_gateway_mac(&mut n, &[gateway("aa:bb:cc:dd:ee:ff")]);
        assert_eq!(n.gateway_mac.as_deref(), Some("00:14:78:5a:00:01"));
    }
}
