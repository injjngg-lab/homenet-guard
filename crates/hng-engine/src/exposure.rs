//! 模块 3：根据端口扫描结果判定危险服务与后门特征。

use crate::model::{Device, DeviceKind, Finding, Module, OpenPort, Severity, Strength};

/// 与已知被僵尸网络大规模利用的漏洞相关的端口。开放不等于已被入侵，但说明设备运行着曾被攻击的服务。
pub fn exploit_port_note(port: u16) -> Option<&'static str> {
    Some(match port {
        37215 => {
            "华为 HG532 等设备的 UPnP 服务端口，CVE-2017-17215 曾被 Satori/Mirai 变种大规模利用"
        }
        52869 => "Realtek SDK miniigd 的 UPnP 服务端口，CVE-2014-8361 曾被多个僵尸网络利用",
        9530 => {
            "雄迈(XiongMai)摄像头/录像机的调试端口，可被用来开启 telnet 后门（2020 年公开披露）"
        }
        9527 => "部分雄迈等 IoT 设备的调试控制台端口",
        34567 | 34599 => "雄迈 DVRIP 协议端口，历史上有多个未授权访问漏洞",
        5555 => "安卓调试接口(ADB)，开放在网络上可被直接远程控制，曾被 ADB.Miner 等蠕虫利用",
        2323 | 23231 => "备用 telnet 端口，常被 Mirai 类恶意软件扫描或开启",
        8291 => "MikroTik Winbox 管理端口，CVE-2018-14847 曾被大规模利用",
        _ => return None,
    })
}

/// 常见的反弹 shell / 后门监听端口。
const SUSPICIOUS_PORTS: &[u16] = &[1337, 4444, 5554, 6666, 6667, 9999, 12345, 31337, 65535];

pub fn evaluate_device(d: &Device) -> Vec<Finding> {
    let mut out = vec![];
    let name = format!("{}（{}）", d.display_name(), d.ip);
    let iot_like = !matches!(
        d.kind,
        DeviceKind::Computer | DeviceKind::ThisComputer | DeviceKind::Nas
    );
    for p in &d.open_ports {
        let ev = port_evidence(d, p);
        // 1. 直接给出命令行（无需登录）
        if p.has("shell") && p.service != "adb" {
            out.push(
                Finding::new("EXP-SHELL", Module::Exposure, Severity::Red, format!("{name} 的 {} 端口无需登录就给出了命令行", p.port))
                    .strength(Strength::Strong)
                    .target(d.ip)
                    .what(format!("连接 {name} 的 {} 端口后，直接出现了系统命令提示符，没有要求输入用户名或密码。", p.port))
                    .risk("这通常是设备已被入侵后留下的后门，或者是厂商的调试后门。任何连上你家网络的人都能完全控制这台设备。")
                    .fix("立即断开这台设备的网络。若是路由器或光猫：恢复出厂设置、升级到官方最新固件、修改所有密码；若是摄像头等设备：恢复出厂并升级固件，仍存在则建议更换。")
                    .evidences(ev.clone()),
            );
            continue;
        }
        match p.service.as_str() {
            "adb" if p.has("unauth") => out.push(
                Finding::new("EXP-ADB", Module::Exposure, Severity::Red, format!("{name} 开放了无需认证的安卓调试接口"))
                    .strength(Strength::Strong)
                    .target(d.ip)
                    .what(format!("{name} 的 5555 端口开放了安卓调试接口(ADB)，并且无需授权即可连接。"))
                    .risk("任何连上你家网络的人都能在这台设备上安装软件、偷看屏幕和文件，ADB.Miner 等蠕虫会自动感染这类设备。常见于电视盒子、投影仪。")
                    .fix("在设备的“开发者选项”中关闭“USB 调试/网络调试”；如果找不到该选项，恢复出厂设置。来路不明的电视盒子建议停用。")
                    .evidences(ev.clone()),
            ),
            "adb" => out.push(
                Finding::new("EXP-ADB", Module::Exposure, Severity::Yellow, format!("{name} 开放了安卓调试接口"))
                    .target(d.ip)
                    .what(format!("{name} 的 5555 端口开放了安卓调试接口(ADB)，需要授权才能连接。"))
                    .risk("调试接口不应在日常使用时开启，一旦误点授权，设备就会被完全控制。")
                    .fix("在设备的“开发者选项”中关闭“网络调试”。")
                    .evidences(ev.clone()),
            ),
            "telnet" => out.push(
                Finding::new("EXP-TELNET", Module::Exposure, Severity::Yellow, format!("{name} 开启了 telnet 远程登录"))
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口开启了 telnet 服务。", p.port))
                    .risk("telnet 不加密，密码以明文传输；它也是 Mirai 等僵尸网络入侵路由器、摄像头的主要途径（尝试默认密码）。")
                    .fix(if d.is_gateway || d.kind == DeviceKind::Ont {
                        "登录路由器/光猫管理页面关闭 telnet；运营商光猫的 telnet 若无法自行关闭，可联系运营商客服处理，并确认已修改默认密码。"
                    } else {
                        "在设备设置中关闭 telnet；如果无法关闭，升级固件或联系厂商。"
                    })
                    .evidences(ev.clone()),
            ),
            "rtsp" if p.has("unauth") => out.push(
                Finding::new("EXP-RTSP", Module::Exposure, Severity::Yellow, format!("{name} 的视频流无需密码即可观看"))
                    .strength(Strength::Strong)
                    .target(d.ip)
                    .what(format!("{name} 的 RTSP 视频流服务没有要求密码，局域网内任何人都能直接观看画面。"))
                    .risk("连上你家 WiFi 的访客、被感染的设备都能偷看摄像头画面；如果路由器把这个端口映射到公网，全世界都能看。")
                    .fix("在摄像头 App 或管理页面中开启 RTSP 认证或关闭 RTSP，并修改默认密码。")
                    .evidences(ev.clone()),
            ),
            "redis" | "mqtt" | "memcached" | "elasticsearch" if p.has("unauth") => out.push(
                Finding::new("EXP-UNAUTH", Module::Exposure, Severity::Yellow, format!("{name} 的 {} 服务无需密码即可访问", p.service))
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口运行着 {}，无需任何认证即可读写。", p.port, p.service))
                    .risk("局域网内的任何设备都能读取或篡改其中的数据；MQTT 常用于智能家居控制，未认证意味着别人可以控制你的设备。")
                    .fix("为该服务设置密码，或限制只监听本机地址。")
                    .evidences(ev.clone()),
            ),
            "docker" if p.has("unauth") => out.push(
                Finding::new("EXP-DOCKER", Module::Exposure, Severity::Red, format!("{name} 开放了无需认证的 Docker 管理接口"))
                    .strength(Strength::Strong)
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口开放了 Docker 管理接口，无需任何认证。", p.port))
                    .risk("任何连上你家网络的人都能借此获得这台机器的最高权限，挖矿木马会专门寻找这类接口。")
                    .fix("关闭 Docker 的 TCP 监听（删除 -H tcp://0.0.0.0），或启用 TLS 客户端证书认证。")
                    .evidences(ev.clone()),
            ),
            "ftp" => out.push(
                Finding::new("EXP-FTP", Module::Exposure, Severity::Yellow, format!("{name} 开启了不加密的 FTP"))
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口运行着 FTP 文件服务。", p.port))
                    .risk("FTP 不加密，用户名、密码和文件内容都以明文传输。")
                    .fix("不使用时关闭 FTP；需要远程传文件请改用 SFTP 或 SMB。")
                    .evidences(ev.clone()),
            ),
            "vnc" if iot_like || d.kind == DeviceKind::Unknown => out.push(
                Finding::new("EXP-VNC", Module::Exposure, Severity::Yellow, format!("{name} 开放了 VNC 远程桌面"))
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口开放了 VNC 远程桌面服务。", p.port))
                    .risk("VNC 常使用弱密码甚至无密码，可被用来远程操控设备。")
                    .fix("不需要时关闭 VNC；需要时设置强密码，并且不要映射到公网。")
                    .evidences(ev.clone()),
            ),
            _ => {}
        }
        if let Some(note) = exploit_port_note(p.port) {
            if p.service != "adb" {
                out.push(
                    Finding::new("EXP-KNOWN", Module::Exposure, Severity::Yellow, format!("{name} 开放了曾被僵尸网络大规模利用的端口 {}", p.port))
                        .target(d.ip)
                        .what(format!("{name} 的 {} 端口处于开放状态：{note}。", p.port))
                        .risk("端口开放不代表已经被入侵，但说明设备运行着曾被攻击的服务，如果固件没有更新就可能被利用。")
                        .fix("升级设备到官方最新固件；能关闭对应功能（如 UPnP、调试服务）就关闭；已停止更新的老设备建议更换。")
                        .evidences(ev.clone()),
                );
            }
        }
        if SUSPICIOUS_PORTS.contains(&p.port) && iot_like && !p.has("shell") {
            out.push(
                Finding::new("EXP-SUSP", Module::Exposure, Severity::Yellow, format!("{name} 开放了可疑端口 {}", p.port))
                    .strength(Strength::Weak)
                    .target(d.ip)
                    .what(format!("{name} 的 {} 端口处于开放状态，这个端口常被木马和后门程序使用，正常的家用设备很少开放它。", p.port))
                    .risk("可能是后门程序，也可能是某些软件的正常功能（本软件无法单凭端口号断定）。")
                    .fix("确认这台设备是否运行了你安装的软件会用到该端口；不确定时，恢复出厂设置后重新体检。")
                    .evidences(ev.clone()),
            );
        }
    }
    out
}

fn port_evidence(d: &Device, p: &OpenPort) -> Vec<String> {
    let mut v = vec![format!(
        "设备 {}，MAC {}，厂商 {}",
        d.ip,
        d.mac.clone().unwrap_or("未知".into()),
        d.vendor.clone().unwrap_or("未知".into())
    )];
    v.push(format!(
        "端口 {}/{}，识别为 {}，标记 {:?}",
        p.port, p.proto, p.service, p.tags
    ));
    if let Some(b) = &p.banner {
        v.push(format!("欢迎信息：{b}"));
    }
    if let Some(x) = &p.detail {
        v.push(format!("详情：{x}"));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dev(ports: Vec<OpenPort>) -> Device {
        let mut d = Device::new("192.168.1.50".parse().unwrap());
        d.kind = DeviceKind::Camera;
        d.open_ports = ports;
        d
    }
    fn port(p: u16, svc: &str, tags: &[&str], banner: Option<&str>) -> OpenPort {
        OpenPort {
            port: p,
            proto: "tcp".into(),
            service: svc.into(),
            banner: banner.map(|s| s.into()),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            detail: None,
        }
    }
    #[test]
    fn shell_is_red() {
        let f = evaluate_device(&dev(vec![port(23, "telnet", &["shell"], Some("~ #"))]));
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Red);
    }
    #[test]
    fn telnet_login_is_yellow_and_rtsp_unauth() {
        let f = evaluate_device(&dev(vec![
            port(23, "telnet", &[], Some("login:")),
            port(554, "rtsp", &["unauth"], None),
        ]));
        assert_eq!(
            f.iter().filter(|x| x.severity == Severity::Yellow).count(),
            2
        );
    }
    #[test]
    fn exploit_port() {
        let f = evaluate_device(&dev(vec![port(37215, "http", &[], None)]));
        assert!(f.iter().any(|x| x.rule_id == "EXP-KNOWN"));
    }
}
