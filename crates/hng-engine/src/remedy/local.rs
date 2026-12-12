//! 一键修复的本机部分：修改/还原这台电脑的 DNS 设置。
//!
//! - Windows：`netsh interface ip set dns name=<网卡> source=dhcp` / `... static 223.5.5.5`
//!   （需要管理员权限；先用 `net session` 检测，不是管理员就明确提示“需要管理员权限”）；
//!   备份从注册表 `HKLM\...\Tcpip\Parameters\Interfaces\{GUID}` 的 `NameServer` 读取
//!   （为空表示自动获取）。
//! - macOS：`networksetup -setdnsservers <服务> Empty|<IP...>`；备份用 `-getdnsservers`。
//! - Linux：有 NetworkManager 时用 `nmcli connection modify`（+ `nmcli device reapply`），
//!   否则用 systemd-resolved 的 `resolvectl dns|revert`。
//!
//! 安全：所有外部命令都以固定参数直接执行（不经过 shell），网卡/服务/连接名先经过
//! `validate_name` 校验（拒绝引号、控制字符、以 `-` 开头等），IP 都来自解析后的 `IpAddr`。

use super::actions::{trusted_dns, DnsTarget};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;

/// 本机 DNS 的设置方式（后端）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Windows,
    MacOs,
    LinuxNm,
    LinuxResolved,
}

/// 修改前的本机 DNS 设置（备份）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LocalDnsBackup {
    pub platform: Platform,
    /// 网卡名（Windows 为“以太网”这类友好名称，Linux 为 eth0 等）。
    pub iface: String,
    /// 平台相关的句柄：Windows 网卡 GUID / macOS 网络服务名 / NetworkManager 连接名。
    pub handle: String,
    /// 修改前是否为“自动获取”。`None` 表示无法判断（resolvectl）。
    pub automatic: Option<bool>,
    /// 修改前手动设置的（或当前生效的）DNS 服务器。
    pub servers: Vec<IpAddr>,
    /// NetworkManager：修改前的 ipv4.ignore-auto-dns（yes/no）。
    #[serde(default)]
    pub nm_ignore_auto: Option<bool>,
}

/// 一条要执行的外部命令（程序 + 固定参数）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub program: &'static str,
    pub args: Vec<String>,
}

fn cmd(program: &'static str, args: &[&str]) -> Cmd {
    Cmd {
        program,
        args: args.iter().map(|s| s.to_string()).collect(),
    }
}

/// 校验要传给系统命令的网卡/服务/连接名：非空、≤128 字符、不以 `-` 开头、
/// 不含引号/反引号/控制字符/换行。
pub fn validate_name(s: &str) -> Result<(), String> {
    if s.is_empty() || s.chars().count() > 128 {
        return Err("网卡名称为空或过长".into());
    }
    if s.starts_with('-') {
        return Err(format!("网卡名称不合法：{s}"));
    }
    if s.chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '`' | '\u{0}'))
    {
        return Err("网卡名称中含有引号或控制字符，已拒绝".into());
    }
    Ok(())
}

/// Windows 网卡 GUID：`{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}`。
pub fn validate_guid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    s[1..37].char_indices().all(|(i, c)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            c == '-'
        } else {
            c.is_ascii_hexdigit()
        }
    })
}

fn ips(list: &[IpAddr]) -> Vec<String> {
    list.iter().map(|i| i.to_string()).collect()
}

/// 把 DNS 设为指定列表（`None`/空 = 自动获取）的命令序列。
pub fn set_commands(
    p: Platform,
    iface: &str,
    handle: &str,
    servers: Option<&[IpAddr]>,
    nm_ignore_auto: Option<bool>,
) -> Vec<Cmd> {
    let list = servers.unwrap_or(&[]);
    match p {
        Platform::Windows => {
            let name = format!("name={iface}");
            if list.is_empty() {
                vec![cmd(
                    "netsh",
                    &["interface", "ip", "set", "dns", &name, "source=dhcp"],
                )]
            } else {
                let mut v = vec![cmd(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &name,
                        "static",
                        &list[0].to_string(),
                        "primary",
                    ],
                )];
                for (i, ip) in list.iter().enumerate().skip(1) {
                    v.push(cmd(
                        "netsh",
                        &[
                            "interface",
                            "ip",
                            "add",
                            "dns",
                            &name,
                            &ip.to_string(),
                            &format!("index={}", i + 1),
                        ],
                    ));
                }
                v
            }
        }
        Platform::MacOs => {
            let mut args = vec!["-setdnsservers".to_string(), handle.to_string()];
            if list.is_empty() {
                args.push("Empty".into());
            } else {
                args.extend(ips(list));
            }
            vec![Cmd {
                program: "networksetup",
                args,
            }]
        }
        Platform::LinuxNm => {
            let ignore = nm_ignore_auto.unwrap_or(!list.is_empty());
            vec![
                Cmd {
                    program: "nmcli",
                    args: vec![
                        "connection".into(),
                        "modify".into(),
                        "id".into(),
                        handle.into(),
                        "ipv4.dns".into(),
                        ips(list).join(","),
                        "ipv4.ignore-auto-dns".into(),
                        if ignore { "yes" } else { "no" }.into(),
                    ],
                },
                cmd("nmcli", &["device", "reapply", iface]),
            ]
        }
        Platform::LinuxResolved => {
            if list.is_empty() {
                vec![cmd("resolvectl", &["revert", iface])]
            } else {
                let mut args = vec!["dns".to_string(), iface.to_string()];
                args.extend(ips(list));
                vec![Cmd {
                    program: "resolvectl",
                    args,
                }]
            }
        }
    }
}

/// 修复动作对应的命令序列。
pub fn fix_commands(p: Platform, iface: &str, handle: &str, target: DnsTarget) -> Vec<Cmd> {
    match target {
        DnsTarget::Automatic => set_commands(p, iface, handle, None, Some(false)),
        DnsTarget::Trusted => {
            let t = trusted_dns();
            set_commands(p, iface, handle, Some(&t), Some(true))
        }
    }
}

/// 从备份还原的命令序列。
pub fn restore_commands(b: &LocalDnsBackup) -> Vec<Cmd> {
    let servers = if b.automatic == Some(true) {
        None
    } else {
        Some(b.servers.as_slice())
    };
    set_commands(b.platform, &b.iface, &b.handle, servers, b.nm_ignore_auto)
}

// --------------------------------------------------------------------------- 输出解析

/// 解析 `reg query ... /v NameServer` 的输出：返回 Some(列表)（空 = 自动获取）。
pub fn parse_reg_nameserver(out: &str) -> Option<Vec<IpAddr>> {
    for line in out.lines() {
        let t = line.trim();
        if !t.starts_with("NameServer") {
            continue;
        }
        let rest = t.split_once("REG_SZ").map(|(_, r)| r).unwrap_or("");
        return Some(
            rest.split([',', ' '])
                .filter_map(|s| s.trim().parse().ok())
                .collect(),
        );
    }
    None
}

/// 解析 `networksetup -getdnsservers <svc>`：没有设置时输出一句话（自动获取）。
pub fn parse_networksetup_dns(out: &str) -> Vec<IpAddr> {
    out.lines()
        .filter_map(|l| l.trim().parse::<IpAddr>().ok())
        .collect()
}

/// 解析 `networksetup -listallhardwareports`，找到设备（如 en0）对应的硬件端口/服务名。
pub fn parse_hardware_ports(out: &str, device: &str) -> Option<String> {
    let mut port: Option<String> = None;
    for line in out.lines() {
        let t = line.trim();
        if let Some(p) = t.strip_prefix("Hardware Port:") {
            port = Some(p.trim().to_string());
        } else if let Some(d) = t.strip_prefix("Device:") {
            if d.trim() == device {
                return port;
            }
        }
    }
    None
}

/// 解析 `resolvectl dns <iface>`：`Link 2 (eth0): 1.2.3.4 5.6.7.8`。
pub fn parse_resolvectl_dns(out: &str) -> Vec<IpAddr> {
    out.lines()
        .filter_map(|l| l.split_once("):").map(|(_, r)| r))
        .flat_map(|r| r.split_whitespace())
        .filter_map(|s| s.split('%').next().and_then(|x| x.parse().ok()))
        .collect()
}

/// 解析 `nmcli -t -g ipv4.dns,ipv4.ignore-auto-dns connection show id <conn>`（两行）。
pub fn parse_nmcli_dns(out: &str) -> (Vec<IpAddr>, Option<bool>) {
    let mut lines = out.lines();
    let dns = lines
        .next()
        .unwrap_or("")
        .split([',', ' '])
        .filter_map(|s| s.trim().trim_start_matches('\\').parse().ok())
        .collect();
    let ignore = match lines.next().map(|s| s.trim()) {
        Some("yes") => Some(true),
        Some("no") => Some(false),
        _ => None,
    };
    (dns, ignore)
}

// --------------------------------------------------------------------------- 执行

/// 运行一条命令，返回（是否成功, 输出）。不经过 shell，带超时。
pub async fn run_status(c: &Cmd) -> (bool, String) {
    let mut command = tokio::process::Command::new(crate::util::system_program(c.program));
    command
        .args(&c.args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        command.creation_flags(0x0800_0000);
    }
    match tokio::time::timeout(Duration::from_secs(30), command.output()).await {
        Ok(Ok(out)) => {
            let mut text = crate::util::clean_text(&out.stdout, 2000);
            let err = crate::util::clean_text(&out.stderr, 500);
            if !err.is_empty() {
                text.push(' ');
                text.push_str(&err);
            }
            (out.status.success(), text)
        }
        Ok(Err(e)) => (false, format!("无法运行 {}：{e}", c.program)),
        Err(_) => (false, format!("{} 运行超时", c.program)),
    }
}

/// 原样运行输出（逐行保留），用于解析。
async fn run_lines(program: &'static str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(crate::util::system_program(program));
    command
        .args(args)
        .kill_on_drop(true)
        .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        command.creation_flags(0x0800_0000);
    }
    let out = tokio::time::timeout(Duration::from_secs(15), command.output())
        .await
        .ok()?
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

pub const NEED_ADMIN: &str =
    "需要管理员权限：请关闭本软件后，右键选择“以管理员身份运行”（macOS/Linux 请用管理员账号运行）再重试。";

/// 读取当前默认网卡的 DNS 设置，作为备份（也确定用哪个后端修改）。
pub async fn snapshot() -> Result<LocalDnsBackup, String> {
    let iface = netdev::get_default_interface().map_err(|e| format!("无法确定默认网卡：{e}"))?;
    if cfg!(target_os = "windows") {
        let friendly = iface
            .friendly_name
            .clone()
            .unwrap_or_else(|| iface.name.clone());
        validate_name(&friendly)?;
        let guid = iface.name.clone();
        let mut automatic = None;
        let mut servers: Vec<IpAddr> = vec![];
        if validate_guid(&guid) {
            let key = format!(
                r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}"
            );
            if let Some(out) = run_lines("reg", &["query", &key, "/v", "NameServer"]).await {
                if let Some(list) = parse_reg_nameserver(&out) {
                    automatic = Some(list.is_empty());
                    servers = list;
                }
            }
        }
        // 读不到注册表就不知道修改前是“自动获取”还是“手动指定”：系统报告的生效 DNS 里
        // 可能正是 DHCP 下发的地址，按它回滚会把“自动获取”错改成固定 DNS。无法保证原样还原，拒绝修改。
        if automatic.is_none() {
            return Err(
                "无法读取当前 DNS 是“自动获取”还是“手动指定”，不能保证修复后能原样还原，已拒绝修改。请按教程手动修改。"
                    .into(),
            );
        }
        // 先检测管理员权限（`net session` 只有管理员才能成功）。
        let (admin, _) = run_status(&cmd("net", &["session"])).await;
        if !admin {
            return Err(NEED_ADMIN.into());
        }
        return Ok(LocalDnsBackup {
            platform: Platform::Windows,
            iface: friendly,
            handle: guid,
            automatic,
            servers,
            nm_ignore_auto: None,
        });
    }
    if cfg!(target_os = "macos") {
        let dev = iface.name.clone();
        validate_name(&dev)?;
        let ports = run_lines("networksetup", &["-listallhardwareports"])
            .await
            .ok_or("无法运行 networksetup")?;
        let svc = parse_hardware_ports(&ports, &dev)
            .ok_or_else(|| format!("找不到网卡 {dev} 对应的网络服务"))?;
        validate_name(&svc)?;
        let out = run_lines("networksetup", &["-getdnsservers", &svc])
            .await
            .unwrap_or_default();
        let servers = parse_networksetup_dns(&out);
        return Ok(LocalDnsBackup {
            platform: Platform::MacOs,
            iface: dev,
            automatic: Some(servers.is_empty()),
            handle: svc,
            servers,
            nm_ignore_auto: None,
        });
    }
    // Linux / 其他 Unix
    let dev = iface.name.clone();
    validate_name(&dev)?;
    if let Some(out) = run_lines(
        "nmcli",
        &["-t", "-g", "GENERAL.CONNECTION", "device", "show", &dev],
    )
    .await
    {
        let conn = out.lines().next().unwrap_or("").trim().to_string();
        if !conn.is_empty() && conn != "--" && validate_name(&conn).is_ok() {
            let out = run_lines(
                "nmcli",
                &[
                    "-t",
                    "-g",
                    "ipv4.dns,ipv4.ignore-auto-dns",
                    "connection",
                    "show",
                    "id",
                    &conn,
                ],
            )
            .await
            .ok_or("无法读取 NetworkManager 连接设置")?;
            let (servers, ignore) = parse_nmcli_dns(&out);
            return Ok(LocalDnsBackup {
                platform: Platform::LinuxNm,
                iface: dev,
                handle: conn,
                automatic: Some(servers.is_empty() && ignore != Some(true)),
                servers,
                nm_ignore_auto: ignore,
            });
        }
    }
    if let Some(out) = run_lines("resolvectl", &["dns", &dev]).await {
        let servers = parse_resolvectl_dns(&out);
        return Ok(LocalDnsBackup {
            platform: Platform::LinuxResolved,
            iface: dev.clone(),
            handle: dev,
            automatic: None,
            servers,
            nm_ignore_auto: None,
        });
    }
    Err("本机系统不支持自动修改 DNS（未找到 NetworkManager 或 systemd-resolved），请按教程手动修改。".into())
}

async fn run_all(cmds: &[Cmd]) -> Result<(), String> {
    for c in cmds {
        let (ok, out) = run_status(c).await;
        if !ok {
            let lower = out.to_lowercase();
            if lower.contains("elevation")
                || lower.contains("administrator")
                || lower.contains("permission")
                || lower.contains("not authorized")
                || lower.contains("access denied")
                || lower.contains("requires admin")
            {
                return Err(NEED_ADMIN.into());
            }
            return Err(format!(
                "修改失败（{} 返回错误，可能需要管理员权限）：{}",
                c.program,
                crate::util::clean_text(out.as_bytes(), 200)
            ));
        }
    }
    Ok(())
}

/// 按目标修改本机 DNS。
pub async fn apply(b: &LocalDnsBackup, target: DnsTarget) -> Result<(), String> {
    validate_name(&b.iface)?;
    validate_name(&b.handle)?;
    run_all(&fix_commands(b.platform, &b.iface, &b.handle, target)).await
}

/// 从备份还原本机 DNS。
pub async fn restore(b: &LocalDnsBackup) -> Result<(), String> {
    validate_name(&b.iface)?;
    validate_name(&b.handle)?;
    run_all(&restore_commands(b)).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn name_validation() {
        assert!(validate_name("以太网").is_ok());
        assert!(validate_name("Wi-Fi 2").is_ok());
        assert!(validate_name("eth0").is_ok());
        assert!(validate_name("").is_err());
        assert!(validate_name("-x").is_err());
        assert!(validate_name("a\"b").is_err());
        assert!(validate_name("a'b").is_err());
        assert!(validate_name("a`b").is_err());
        assert!(validate_name("a\nb").is_err());
        assert!(validate_name("a\u{7}b").is_err());
        assert!(validate_name(&"x".repeat(129)).is_err());
        assert!(validate_guid("{4D36E972-E325-11CE-BFC1-08002BE10318}"));
        assert!(!validate_guid("{4D36E972-E325-11CE-BFC1-08002BE1031Z}"));
        assert!(!validate_guid("4D36E972-E325-11CE-BFC1-08002BE10318"));
    }

    #[test]
    fn windows_commands() {
        let c = fix_commands(Platform::Windows, "Wi-Fi 2", "{G}", DnsTarget::Automatic);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].program, "netsh");
        assert_eq!(
            c[0].args,
            [
                "interface",
                "ip",
                "set",
                "dns",
                "name=Wi-Fi 2",
                "source=dhcp"
            ]
        );
        let c = fix_commands(Platform::Windows, "以太网", "{G}", DnsTarget::Trusted);
        assert_eq!(
            c[0].args,
            [
                "interface",
                "ip",
                "set",
                "dns",
                "name=以太网",
                "static",
                "223.5.5.5",
                "primary"
            ]
        );
        assert_eq!(
            c[1].args,
            [
                "interface",
                "ip",
                "add",
                "dns",
                "name=以太网",
                "119.29.29.29",
                "index=2"
            ]
        );
    }

    #[test]
    fn macos_commands() {
        let c = fix_commands(Platform::MacOs, "en0", "Wi-Fi", DnsTarget::Automatic);
        assert_eq!(c[0].program, "networksetup");
        assert_eq!(c[0].args, ["-setdnsservers", "Wi-Fi", "Empty"]);
        let c = fix_commands(Platform::MacOs, "en0", "Wi-Fi", DnsTarget::Trusted);
        assert_eq!(
            c[0].args,
            ["-setdnsservers", "Wi-Fi", "223.5.5.5", "119.29.29.29"]
        );
    }

    #[test]
    fn linux_commands() {
        let c = fix_commands(
            Platform::LinuxResolved,
            "eth0",
            "eth0",
            DnsTarget::Automatic,
        );
        assert_eq!(c[0].program, "resolvectl");
        assert_eq!(c[0].args, ["revert", "eth0"]);
        let c = fix_commands(Platform::LinuxResolved, "eth0", "eth0", DnsTarget::Trusted);
        assert_eq!(c[0].args, ["dns", "eth0", "223.5.5.5", "119.29.29.29"]);
        let c = fix_commands(Platform::LinuxNm, "wlp2s0", "家里 WiFi", DnsTarget::Trusted);
        assert_eq!(
            c[0].args,
            [
                "connection",
                "modify",
                "id",
                "家里 WiFi",
                "ipv4.dns",
                "223.5.5.5,119.29.29.29",
                "ipv4.ignore-auto-dns",
                "yes"
            ]
        );
        assert_eq!(c[1].args, ["device", "reapply", "wlp2s0"]);
        let c = fix_commands(
            Platform::LinuxNm,
            "wlp2s0",
            "家里 WiFi",
            DnsTarget::Automatic,
        );
        assert_eq!(c[0].args[5], "");
        assert_eq!(c[0].args[7], "no");
    }

    #[test]
    fn restore_uses_backup() {
        let mut b = LocalDnsBackup {
            platform: Platform::Windows,
            iface: "以太网".into(),
            handle: "{G}".into(),
            automatic: Some(false),
            servers: vec![ip("192.168.1.53"), ip("8.8.8.8")],
            nm_ignore_auto: None,
        };
        let c = restore_commands(&b);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].args[6], "192.168.1.53");
        assert_eq!(c[1].args[5], "8.8.8.8");
        b.automatic = Some(true);
        let c = restore_commands(&b);
        assert_eq!(c[0].args[5], "source=dhcp");
        // resolvectl：无法判断是否自动 → 按备份的列表恢复；列表为空则 revert。
        b.platform = Platform::LinuxResolved;
        b.iface = "eth0".into();
        b.automatic = None;
        assert_eq!(
            restore_commands(&b)[0].args,
            ["dns", "eth0", "192.168.1.53", "8.8.8.8"]
        );
        b.servers.clear();
        assert_eq!(restore_commands(&b)[0].args, ["revert", "eth0"]);
        // NetworkManager 恢复原来的 ignore-auto-dns
        b.platform = Platform::LinuxNm;
        b.handle = "Wired 1".into();
        b.servers = vec![ip("192.168.1.53")];
        b.nm_ignore_auto = Some(false);
        b.automatic = Some(false);
        let c = restore_commands(&b);
        assert_eq!(c[0].args[5], "192.168.1.53");
        assert_eq!(c[0].args[7], "no");
    }

    #[test]
    fn parsers() {
        let reg = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\...\\{G}\r\n    NameServer    REG_SZ    192.168.1.53,8.8.8.8\r\n";
        assert_eq!(
            parse_reg_nameserver(reg).unwrap(),
            vec![ip("192.168.1.53"), ip("8.8.8.8")]
        );
        let reg_empty = "    NameServer    REG_SZ    \r\n";
        assert!(parse_reg_nameserver(reg_empty).unwrap().is_empty());
        assert!(parse_reg_nameserver("nothing").is_none());
        assert!(parse_networksetup_dns("There aren't any DNS Servers set on Wi-Fi.").is_empty());
        assert_eq!(
            parse_networksetup_dns("192.168.1.53\n1.1.1.1\n"),
            vec![ip("192.168.1.53"), ip("1.1.1.1")]
        );
        let hp = "Hardware Port: Ethernet\nDevice: en1\nEthernet Address: x\n\nHardware Port: Wi-Fi\nDevice: en0\n";
        assert_eq!(parse_hardware_ports(hp, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(parse_hardware_ports(hp, "en9"), None);
        assert_eq!(
            parse_resolvectl_dns("Link 2 (eth0): 192.168.1.53 fe80::1%eth0\n"),
            vec![ip("192.168.1.53"), ip("fe80::1")]
        );
        assert!(parse_resolvectl_dns("Link 2 (eth0):\n").is_empty());
        let (d, i) = parse_nmcli_dns("192.168.1.53,8.8.8.8\nyes\n");
        assert_eq!(d.len(), 2);
        assert_eq!(i, Some(true));
        let (d, i) = parse_nmcli_dns("\nno\n");
        assert!(d.is_empty());
        assert_eq!(i, Some(false));
    }
}
