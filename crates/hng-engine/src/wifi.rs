//! 模块 4：WiFi 安全。读取当前连接的 WiFi 的加密方式、WPS 状态、管理帧保护，以及附近的同名热点。
//! - Windows：系统 Native WiFi API（wlanapi），可读取信标帧中的信息元素（RSN/WPA/WPS）；
//! - Linux：nmcli；macOS：system_profiler（这两个平台读不到 WPS 信息，对应项标灰）。

use crate::context::Context;
use crate::model::{Finding, Module, Severity, Strength};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Auth {
    Open,
    Wep,
    Wpa1,
    /// WPA 与 WPA2 混合（可被降级到 WPA/TKIP）
    Wpa1Wpa2,
    Wpa2,
    /// WPA2/WPA3 过渡模式
    Wpa2Wpa3,
    Wpa3,
    Enterprise,
    Owe,
    Unknown,
}

impl Auth {
    pub fn label(&self) -> &'static str {
        match self {
            Auth::Open => "不加密（开放网络）",
            Auth::Wep => "WEP（已被淘汰）",
            Auth::Wpa1 => "WPA（第一代，已不安全）",
            Auth::Wpa1Wpa2 => "WPA/WPA2 混合模式",
            Auth::Wpa2 => "WPA2-个人",
            Auth::Wpa2Wpa3 => "WPA2/WPA3 过渡模式",
            Auth::Wpa3 => "WPA3-个人（SAE）",
            Auth::Enterprise => "企业级 802.1X",
            Auth::Owe => "增强型开放（OWE）",
            Auth::Unknown => "未知",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WpsInfo {
    pub configured: Option<bool>,
    pub locked: bool,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub device_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bss {
    pub bssid: String,
    pub rssi: Option<i32>,
    pub auth: Auth,
    pub tkip: bool,
    pub wps: Option<WpsInfo>,
    pub pmf_capable: Option<bool>,
    pub pmf_required: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiStatus {
    pub ssid: String,
    pub bssid: Option<String>,
    pub auth: Auth,
    pub tkip: bool,
    /// None = 该平台无法读取
    pub wps: Option<Option<WpsInfo>>,
    pub pmf_capable: Option<bool>,
    pub pmf_required: Option<bool>,
    pub same_ssid: Vec<Bss>,
    pub source: String,
}

/// 解析 802.11 信息元素（RSN、WPA、WPS）。纯函数，便于测试。
pub fn parse_ies(ies: &[u8], privacy_bit: bool) -> Bss {
    let mut rsn: Option<(Vec<u32>, Vec<u32>, u16)> = None; // (pairwise, akm, caps)
    let mut wpa1 = false;
    let mut wpa1_tkip = false;
    let mut wps: Option<WpsInfo> = None;
    let mut i = 0;
    while i + 2 <= ies.len() {
        let id = ies[i];
        let len = ies[i + 1] as usize;
        let Some(body) = ies.get(i + 2..i + 2 + len) else {
            break;
        };
        match id {
            48 => rsn = parse_rsn(body),
            221 if body.len() >= 4 && body[0..3] == [0x00, 0x50, 0xF2] => match body[3] {
                1 => {
                    wpa1 = true;
                    if let Some((pw, _, _)) = parse_rsn_like(&body[4..], [0x00, 0x50, 0xF2]) {
                        wpa1_tkip = pw.contains(&2);
                    }
                }
                4 => wps = Some(parse_wps(&body[4..])),
                _ => {}
            },
            _ => {}
        }
        i += 2 + len;
    }
    let (auth, tkip, pmf_c, pmf_r) = match &rsn {
        Some((pw, akm, caps)) => {
            let sae = akm.iter().any(|a| *a == 8 || *a == 24);
            let psk = akm.iter().any(|a| *a == 2 || *a == 6);
            let ent = akm
                .iter()
                .any(|a| *a == 1 || *a == 3 || *a == 5 || *a == 12 || *a == 13);
            let owe = akm.contains(&18);
            let a = if sae && psk {
                Auth::Wpa2Wpa3
            } else if sae {
                Auth::Wpa3
            } else if owe {
                Auth::Owe
            } else if ent && !psk {
                Auth::Enterprise
            } else if wpa1 {
                Auth::Wpa1Wpa2
            } else {
                Auth::Wpa2
            };
            (
                a,
                pw.contains(&2) || wpa1_tkip,
                Some(caps & 0x80 != 0),
                Some(caps & 0x40 != 0),
            )
        }
        None if wpa1 => (Auth::Wpa1, true, None, None),
        None if privacy_bit => (Auth::Wep, false, None, None),
        None => (Auth::Open, false, None, None),
    };
    Bss {
        bssid: String::new(),
        rssi: None,
        auth,
        tkip,
        wps,
        pmf_capable: pmf_c,
        pmf_required: pmf_r,
    }
}

fn parse_rsn(b: &[u8]) -> Option<(Vec<u32>, Vec<u32>, u16)> {
    if b.len() < 2 {
        return None;
    }
    parse_rsn_like(&b[2..], [0x00, 0x0F, 0xAC])
}

/// RSN 与 WPA1 的结构相同（版本号之后）：组加密套件、成对套件列表、AKM 列表、能力字段。
fn parse_rsn_like(b: &[u8], oui: [u8; 3]) -> Option<(Vec<u32>, Vec<u32>, u16)> {
    let suite = |s: &[u8]| -> u32 {
        if s[0..3] == oui {
            s[3] as u32
        } else {
            1000 + s[3] as u32
        }
    };
    let mut off = 0;
    // WPA1 的信息元素在 OUI/类型之后还有 2 字节版本号
    if oui == [0x00, 0x50, 0xF2] {
        off += 2;
    }
    if b.len() < off + 4 {
        return Some((vec![], vec![], 0));
    }
    off += 4; // 组加密套件
    let mut pw = vec![];
    if b.len() >= off + 2 {
        let n = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        off += 2;
        for _ in 0..n {
            if b.len() < off + 4 {
                break;
            }
            pw.push(suite(&b[off..off + 4]));
            off += 4;
        }
    }
    let mut akm = vec![];
    if b.len() >= off + 2 {
        let n = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        off += 2;
        for _ in 0..n {
            if b.len() < off + 4 {
                break;
            }
            akm.push(suite(&b[off..off + 4]));
            off += 4;
        }
    }
    let caps = if b.len() >= off + 2 {
        u16::from_le_bytes([b[off], b[off + 1]])
    } else {
        0
    };
    Some((pw, akm, caps))
}

fn parse_wps(b: &[u8]) -> WpsInfo {
    let mut w = WpsInfo::default();
    let mut i = 0;
    while i + 4 <= b.len() {
        let t = u16::from_be_bytes([b[i], b[i + 1]]);
        let l = u16::from_be_bytes([b[i + 2], b[i + 3]]) as usize;
        let Some(v) = b.get(i + 4..i + 4 + l) else {
            break;
        };
        let s = || Some(crate::util::clean_text(v, 64)).filter(|s| !s.is_empty());
        match t {
            0x1044 => w.configured = v.first().map(|x| *x == 2),
            0x1057 => w.locked = v.first() == Some(&1),
            0x1021 => w.manufacturer = s(),
            0x1023 => w.model = s(),
            0x1011 => w.device_name = s(),
            _ => {}
        }
        i += 4 + l;
    }
    w
}

pub async fn read_status() -> Result<WifiStatus, String> {
    #[cfg(windows)]
    {
        tokio::task::spawn_blocking(win::read)
            .await
            .map_err(|e| e.to_string())?
    }
    #[cfg(target_os = "linux")]
    {
        linux_read().await
    }
    #[cfg(target_os = "macos")]
    {
        mac_read().await
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err("此平台暂不支持读取 WiFi 信息".into())
    }
}

#[cfg(target_os = "linux")]
async fn linux_read() -> Result<WifiStatus, String> {
    let out = crate::util::run_cmd(
        "nmcli",
        &[
            "-t",
            "-f",
            "IN-USE,SSID,BSSID,SECURITY,SIGNAL",
            "device",
            "wifi",
            "list",
            "--rescan",
            "no",
        ],
    )
    .await
    .ok_or("系统没有 nmcli，或没有无线网卡")?;
    parse_nmcli(&out).ok_or_else(|| "当前没有连接 WiFi（可能使用网线）".to_string())
}

/// 解析 nmcli -t 输出（冒号分隔，字段内的冒号以反斜杠转义）。
pub fn parse_nmcli(out: &str) -> Option<WifiStatus> {
    let split = |l: &str| -> Vec<String> {
        let mut v = vec![];
        let mut cur = String::new();
        let mut esc = false;
        for c in l.chars() {
            if esc {
                cur.push(c);
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == ':' {
                v.push(std::mem::take(&mut cur));
            } else {
                cur.push(c);
            }
        }
        v.push(cur);
        v
    };
    let rows: Vec<Vec<String>> = out.lines().map(split).filter(|r| r.len() >= 5).collect();
    let cur = rows.iter().find(|r| r[0] == "*")?;
    let auth_of = |sec: &str| -> (Auth, bool) {
        let s = sec.to_uppercase();
        let a = if s.trim().is_empty() || s == "--" {
            Auth::Open
        } else if s.contains("802.1X") {
            Auth::Enterprise
        } else if s.contains("WPA3") && s.contains("WPA2") {
            Auth::Wpa2Wpa3
        } else if s.contains("WPA3") {
            Auth::Wpa3
        } else if s.contains("WPA1") && s.contains("WPA2") {
            Auth::Wpa1Wpa2
        } else if s.contains("WPA2") {
            Auth::Wpa2
        } else if s.contains("WPA") {
            Auth::Wpa1
        } else if s.contains("WEP") {
            Auth::Wep
        } else if s.contains("OWE") {
            Auth::Owe
        } else {
            Auth::Unknown
        };
        (a, s.contains("WPA1"))
    };
    let (auth, tkip) = auth_of(&cur[3]);
    let same: Vec<Bss> = rows
        .iter()
        .filter(|r| r[1] == cur[1] && r[2] != cur[2])
        .map(|r| {
            let (a, t) = auth_of(&r[3]);
            Bss {
                bssid: r[2].to_lowercase(),
                rssi: r[4].parse().ok(),
                auth: a,
                tkip: t,
                wps: None,
                pmf_capable: None,
                pmf_required: None,
            }
        })
        .collect();
    Some(WifiStatus {
        ssid: cur[1].clone(),
        bssid: Some(cur[2].to_lowercase()),
        auth,
        tkip,
        wps: None,
        pmf_capable: None,
        pmf_required: None,
        same_ssid: same,
        source: "nmcli".into(),
    })
}

#[cfg(target_os = "macos")]
async fn mac_read() -> Result<WifiStatus, String> {
    let out = crate::util::run_cmd("system_profiler", &["SPAirPortDataType", "-json"])
        .await
        .ok_or("无法读取 WiFi 信息")?;
    parse_system_profiler(&out)
}

/// 解析 `system_profiler SPAirPortDataType -json` 的输出（SSID 由附近任意 AP 控制）。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_system_profiler(out: &str) -> Result<WifiStatus, String> {
    let v: serde_json::Value = serde_json::from_str(out).map_err(|e| e.to_string())?;
    let ifs = v["SPAirPortDataType"][0]["spairport_airport_interfaces"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for i in ifs {
        let c = &i["spairport_current_network_information"];
        if let Some(name) = c["_name"].as_str() {
            let mode = c["spairport_security_mode"]
                .as_str()
                .unwrap_or("")
                .to_lowercase();
            let auth = if mode.contains("wpa3") && mode.contains("wpa2") {
                Auth::Wpa2Wpa3
            } else if mode.contains("wpa3") {
                Auth::Wpa3
            } else if mode.contains("enterprise") {
                Auth::Enterprise
            } else if mode.contains("wpa2") && mode.contains("wpa1") || mode.contains("wpa_wpa2") {
                Auth::Wpa1Wpa2
            } else if mode.contains("wpa2") {
                Auth::Wpa2
            } else if mode.contains("wpa") {
                Auth::Wpa1
            } else if mode.contains("wep") {
                Auth::Wep
            } else if mode.contains("none") {
                Auth::Open
            } else {
                Auth::Unknown
            };
            return Ok(WifiStatus {
                ssid: name.to_string(),
                bssid: None,
                auth,
                tkip: matches!(auth, Auth::Wpa1 | Auth::Wpa1Wpa2),
                wps: None,
                pmf_capable: None,
                pmf_required: None,
                same_ssid: vec![],
                source: "system_profiler".into(),
            });
        }
    }
    Err("当前没有连接 WiFi（可能使用网线）".into())
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod win {
    //! Windows Native WiFi API。所有不安全代码都集中在这里，指针在使用前做边界检查，用完立即释放。
    use super::*;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WiFi::*;

    struct Client(HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            unsafe {
                WlanCloseHandle(self.0, std::ptr::null());
            }
        }
    }

    fn mac(b: &[u8; 6]) -> String {
        b.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    pub fn read() -> Result<WifiStatus, String> {
        unsafe {
            let mut ver = 0u32;
            let mut h: HANDLE = std::ptr::null_mut();
            let rc = WlanOpenHandle(2, std::ptr::null(), &mut ver, &mut h);
            if rc != 0 {
                return Err(format!(
                    "无法打开 WiFi 服务（错误码 {rc}），可能没有无线网卡或 WLAN 服务未启动"
                ));
            }
            let client = Client(h);
            let mut list: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            if WlanEnumInterfaces(client.0, std::ptr::null(), &mut list) != 0 || list.is_null() {
                return Err("没有找到无线网卡".into());
            }
            let n = (*list).dwNumberOfItems as usize;
            let first = std::ptr::addr_of!((*list).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
            let mut result: Result<WifiStatus, String> =
                Err("当前没有连接 WiFi（可能使用网线）".into());
            for i in 0..n {
                let info = &*first.add(i);
                let guid = info.InterfaceGuid;
                let mut size = 0u32;
                let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                let mut vt: WLAN_OPCODE_VALUE_TYPE = 0;
                if WlanQueryInterface(
                    client.0,
                    &guid,
                    wlan_intf_opcode_current_connection,
                    std::ptr::null(),
                    &mut size,
                    &mut data,
                    &mut vt,
                ) != 0
                    || data.is_null()
                {
                    continue;
                }
                if (size as usize) < std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                    WlanFreeMemory(data);
                    continue;
                }
                let conn = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                let assoc = &conn.wlanAssociationAttributes;
                let sec = &conn.wlanSecurityAttributes;
                let ssid_len = (assoc.dot11Ssid.uSSIDLength as usize).min(32);
                let ssid = String::from_utf8_lossy(&assoc.dot11Ssid.ucSSID[..ssid_len]).to_string();
                let bssid = mac(&assoc.dot11Bssid);
                let auth_api = match sec.dot11AuthAlgorithm {
                    1 => {
                        if sec.bSecurityEnabled != 0 {
                            Auth::Wep
                        } else {
                            Auth::Open
                        }
                    }
                    2 => Auth::Wep,
                    3 | 4 => Auth::Wpa1,
                    6 | 11 | 8 => Auth::Enterprise,
                    7 => Auth::Wpa2,
                    9 => Auth::Wpa3,
                    10 => Auth::Owe,
                    _ => Auth::Unknown,
                };
                let tkip_api = sec.dot11CipherAlgorithm == 2;
                let ssid_struct = assoc.dot11Ssid;
                WlanFreeMemory(data);

                // 信标帧信息元素
                let mut bss_list: *mut WLAN_BSS_LIST = std::ptr::null_mut();
                let mut cur: Option<Bss> = None;
                let mut same = vec![];
                if WlanGetNetworkBssList(
                    client.0,
                    &guid,
                    &ssid_struct,
                    dot11_BSS_type_any,
                    0,
                    std::ptr::null(),
                    &mut bss_list,
                ) == 0
                    && !bss_list.is_null()
                {
                    let total = (*bss_list).dwTotalSize as usize;
                    let cnt = (*bss_list).dwNumberOfItems as usize;
                    let base = bss_list as *const u8;
                    let entries =
                        std::ptr::addr_of!((*bss_list).wlanBssEntries) as *const WLAN_BSS_ENTRY;
                    for j in 0..cnt {
                        let e = &*entries.add(j);
                        let ent_off = (entries.add(j) as *const u8).offset_from(base) as usize;
                        let ie_start = ent_off + e.ulIeOffset as usize;
                        let ie_end = ie_start + e.ulIeSize as usize;
                        if ie_end > total {
                            continue;
                        }
                        let ies =
                            std::slice::from_raw_parts(base.add(ie_start), e.ulIeSize as usize);
                        let mut b = parse_ies(ies, e.usCapabilityInformation & 0x0010 != 0);
                        b.bssid = mac(&e.dot11Bssid);
                        b.rssi = Some(e.lRssi);
                        if b.bssid == bssid {
                            cur = Some(b);
                        } else {
                            same.push(b);
                        }
                    }
                    WlanFreeMemory(bss_list as *mut _);
                }
                let (auth, tkip, wps, pmf_c, pmf_r) = match &cur {
                    Some(b) => (
                        if b.auth == Auth::Unknown {
                            auth_api
                        } else {
                            b.auth
                        },
                        b.tkip || tkip_api,
                        Some(b.wps.clone()),
                        b.pmf_capable,
                        b.pmf_required,
                    ),
                    None => (auth_api, tkip_api, None, None, None),
                };
                result = Ok(WifiStatus {
                    ssid,
                    bssid: Some(bssid),
                    auth,
                    tkip,
                    wps,
                    pmf_capable: pmf_c,
                    pmf_required: pmf_r,
                    same_ssid: same,
                    source: "Windows WLAN API".into(),
                });
                break;
            }
            WlanFreeMemory(list as *mut _);
            result
        }
    }
}

pub async fn run(ctx: &Context) -> (Option<WifiStatus>, Vec<Finding>) {
    match read_status().await {
        Ok(mut s) => {
            // SSID 是任何人都能随意设置的（可以含终端控制字符、HTML、shell 元字符）：
            // 进入报告前统一清洗；它只作为文字显示，从不作为命令参数。
            s.ssid = crate::util::clean_text(s.ssid.as_bytes(), 64);
            let f = evaluate(&s);
            (Some(s), f)
        }
        Err(e) => {
            let msg = if ctx.net.is_wireless_hint {
                e.clone()
            } else {
                format!("{e}。本机似乎通过网线上网，可在连接家中 WiFi 的电脑上再体检一次。")
            };
            (
                None,
                vec![Finding::new(
                    "WIFI-000",
                    Module::Wifi,
                    Severity::Gray,
                    "未检测 WiFi 加密方式",
                )
                .what(msg)
                .risk("无法判断 WiFi 加密是否安全、WPS 是否开启。")],
            )
        }
    }
}

pub fn evaluate(s: &WifiStatus) -> Vec<Finding> {
    let mut out = vec![];
    let ev = vec![
        format!("WiFi 名称：{}", s.ssid),
        format!("接入点：{}", s.bssid.clone().unwrap_or("未知".into())),
        format!(
            "加密方式：{}{}",
            s.auth.label(),
            if s.tkip { "，允许 TKIP" } else { "" }
        ),
        format!(
            "管理帧保护(802.11w)：{}",
            match (s.pmf_capable, s.pmf_required) {
                (Some(_), Some(true)) => "强制开启",
                (Some(true), _) => "支持（可选）",
                (Some(false), _) => "不支持",
                _ => "无法读取",
            }
        ),
        format!("数据来源：{}", s.source),
    ];
    let (sev, title, risk, fix) = match s.auth {
        Auth::Open => (
            Severity::Red,
            "WiFi 没有设置密码",
            "任何人都能连上你的网络，并看到家里其他设备和未加密的通信内容。",
            "立即登录路由器，在无线设置中选择 WPA2-个人（AES）或 WPA3，并设置强密码。",
        ),
        Auth::Wep => (
            Severity::Red,
            "WiFi 使用已被淘汰的 WEP 加密",
            "WEP 可以在几分钟内被破解，等同于没有密码。",
            "在路由器无线设置中改为 WPA2-个人（AES）或 WPA3。如果路由器不支持，建议更换路由器。",
        ),
        Auth::Wpa1 => (
            Severity::Red,
            "WiFi 使用第一代 WPA 加密",
            "WPA/TKIP 存在已知弱点，已被 WiFi 联盟弃用。",
            "在路由器无线设置中改为 WPA2-个人（AES）或 WPA3。",
        ),
        Auth::Wpa1Wpa2 => (
            Severity::Yellow,
            "WiFi 开启了 WPA/WPA2 混合模式",
            "混合模式允许设备使用较弱的 WPA/TKIP 连接，攻击者可借此降级攻击。",
            "在路由器无线设置中改为“仅 WPA2-AES”或“WPA2/WPA3”。",
        ),
        _ if s.tkip => (
            Severity::Yellow,
            "WiFi 允许使用较弱的 TKIP 加密",
            "TKIP 已被弃用，存在已知弱点。",
            "在路由器无线设置中把加密算法改为“AES”（或 CCMP）。",
        ),
        Auth::Wpa2 | Auth::Wpa2Wpa3 | Auth::Wpa3 | Auth::Enterprise | Auth::Owe => (
            Severity::Green,
            "WiFi 加密方式安全",
            "加密方式本身安全；安全程度还取决于 WiFi 密码强度。",
            "",
        ),
        Auth::Unknown => (Severity::Gray, "无法识别 WiFi 加密方式", "", ""),
    };
    let mut f = Finding::new("WIFI-001", Module::Wifi, sev, title)
        .what(format!("当前 WiFi「{}」使用 {}。", s.ssid, s.auth.label()))
        .risk(risk)
        .fix(fix)
        .evidences(ev);
    if s.auth == Auth::Wpa2 && sev == Severity::Green {
        f.fix = "如果路由器和设备都支持，可以开启 WPA2/WPA3 混合模式进一步提升安全性。".into();
    }
    out.push(f);

    match &s.wps {
        None => out.push(
            Finding::new("WIFI-002", Module::Wifi, Severity::Gray, "未检测 WPS 是否开启")
                .what("当前系统无法读取路由器广播中的 WPS 信息（Windows 版可检测）。")
                .risk("WPS 的 PIN 码可被暴力破解。建议手动登录路由器确认已关闭 WPS。"),
        ),
        Some(None) => out.push(Finding::new("WIFI-002", Module::Wifi, Severity::Green, "路由器没有开启 WPS").what("路由器的无线广播中没有 WPS 信息。")),
        Some(Some(w)) => out.push(
            Finding::new("WIFI-002", Module::Wifi, Severity::Yellow, "路由器开启了 WPS 功能")
                .strength(Strength::Strong)
                .what(format!("你的路由器开启了 WPS（“一键连接”）{}。", if w.locked { "，当前处于锁定状态" } else { "" }))
                .risk("WPS 的 8 位 PIN 码设计有缺陷，附近的人可以在几小时内破解并连上你的 WiFi，然后看到家里其他设备。")
                .fix("登录路由器，在无线设置（或“WPS/QSS”页面）中关闭 WPS。")
                .evidences([
                    format!("WPS 状态：{}", match w.configured { Some(true) => "已配置", Some(false) => "未配置", None => "未知" }),
                    format!("AP 锁定：{}", if w.locked { "是" } else { "否" }),
                    format!("WPS 中声明的厂商/型号：{} {} {}", w.manufacturer.clone().unwrap_or_default(), w.model.clone().unwrap_or_default(), w.device_name.clone().unwrap_or_default()),
                ]),
        ),
    }

    // 同名但加密更弱的热点（钓鱼热点的基本迹象）
    let weaker: Vec<&Bss> = s
        .same_ssid
        .iter()
        .filter(|b| {
            b.auth != Auth::Unknown
                && b.auth < s.auth
                && matches!(b.auth, Auth::Open | Auth::Wep | Auth::Wpa1)
        })
        .collect();
    if !weaker.is_empty() {
        out.push(
            Finding::new("WIFI-003", Module::Wifi, Severity::Yellow, "附近有和你家 WiFi 同名、但加密更弱的热点")
                .what(format!("发现 {} 个与「{}」同名的热点，它们的加密方式比你的路由器弱。", weaker.len(), s.ssid))
                .risk("这可能是钓鱼热点（Evil Twin）：设备误连后，所有流量都会经过攻击者。也可能是你家另一台没设置好的路由器/中继器。")
                .fix("确认家里是否有其他路由器或中继器使用了同一个名字；若没有，把你家 WiFi 改一个独特的名字，并在手机上删除旧的连接记录。")
                .evidences(weaker.iter().map(|b| format!("{}：{}，信号 {:?} dBm", b.bssid, b.auth.label(), b.rssi))),
        );
    }
    out
}

/// WiFi 密码强度评估：只在内存中进行，调用方负责在用后清零。
pub fn password_strength(pw: &str) -> Finding {
    // 假设攻击者拿到握手包后用 10 块高端显卡离线破解，WPA2 约每秒 2500 万次尝试。
    const GUESSES_PER_SEC: f64 = 2.5e7;
    let chinese_weak = [
        "woaini",
        "aini1314",
        "5201314",
        "1314520",
        "iloveyou",
        "qwer1234",
        "a123456",
        "abc123",
        "88888888",
        "66666666",
        "12345678",
        "123456789",
        "1234567890",
        "11111111",
        "00000000",
        "password",
        "admin123",
        "wifi",
        "mima",
        "zhangwei",
        "wangwei",
        "liuyang",
    ];
    let lower = pw.to_lowercase();
    let mut notes = vec![];
    let entropy = zxcvbn::zxcvbn(pw, &chinese_weak);
    let mut guesses = entropy.guesses() as f64;
    if regex::Regex::new(r"^1[3-9]\d{9}$").unwrap().is_match(pw) {
        notes.push("是手机号格式（攻击者会优先尝试手机号）".to_string());
        guesses = guesses.min(1e9);
    }
    if regex::Regex::new(r"^(19|20)\d{6}$").unwrap().is_match(pw) {
        notes.push("是生日日期格式".to_string());
        guesses = guesses.min(1e5);
    }
    if pw.chars().all(|c| c.is_ascii_digit()) {
        notes.push("全部是数字".to_string());
        guesses = guesses.min(10f64.powi(pw.len() as i32));
    }
    if chinese_weak.iter().any(|w| lower.contains(w)) {
        notes.push("包含常见弱口令或拼音".to_string());
    }
    if pw.chars().count() < 8 {
        notes.push("少于 8 位（WPA2 要求至少 8 位）".to_string());
    }
    let secs = guesses / GUESSES_PER_SEC;
    let human = human_duration(secs);
    let sev = if secs < 30.0 * 86400.0 {
        Severity::Yellow
    } else {
        Severity::Green
    };
    let mut f = Finding::new(
        "WIFI-PW",
        Module::Wifi,
        sev,
        if sev == Severity::Yellow {
            "WiFi 密码太弱"
        } else {
            "WiFi 密码强度足够"
        },
    )
    .what(format!("估算离线破解时间：约 {human}。"))
    .risk(if sev == Severity::Yellow {
        "附近的人只要抓到一次连接过程，就能在家里电脑上离线破解出密码。"
    } else {
        "密码强度足够抵御离线破解（前提是不泄露给他人）。"
    })
    .evidence(format!(
        "估算尝试次数约 10^{:.1}，按每秒 {:.0e} 次计算",
        guesses.max(1.0).log10(),
        GUESSES_PER_SEC
    ))
    .evidence("密码只在本机内存中评估，未保存、未上传".to_string());
    if !notes.is_empty() {
        f = f.evidence(format!("弱点：{}", notes.join("；")));
    }
    if sev == Severity::Yellow {
        f.fix = "改成至少 12 位、包含大小写字母和数字的密码，不要用生日、手机号、拼音或连续数字。例如把几个不相关的词和数字组合起来。".into();
    }
    f
}

fn human_duration(secs: f64) -> String {
    if secs < 1.0 {
        "不到 1 秒".into()
    } else if secs < 3600.0 {
        format!("{:.0} 分钟", (secs / 60.0).max(1.0))
    } else if secs < 86400.0 {
        format!("{:.0} 小时", secs / 3600.0)
    } else if secs < 86400.0 * 365.0 {
        format!("{:.0} 天", secs / 86400.0)
    } else if secs < 86400.0 * 365.0 * 1e4 {
        format!("{:.0} 年", secs / 86400.0 / 365.0)
    } else {
        "上万年".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rsn_ie(akms: &[u8], pairwise: &[u8], caps: u16) -> Vec<u8> {
        let mut b = vec![1, 0, 0x00, 0x0F, 0xAC, 4];
        b.extend_from_slice(&(pairwise.len() as u16).to_le_bytes());
        for p in pairwise {
            b.extend_from_slice(&[0x00, 0x0F, 0xAC, *p]);
        }
        b.extend_from_slice(&(akms.len() as u16).to_le_bytes());
        for a in akms {
            b.extend_from_slice(&[0x00, 0x0F, 0xAC, *a]);
        }
        b.extend_from_slice(&caps.to_le_bytes());
        let mut ie = vec![48, b.len() as u8];
        ie.extend(b);
        ie
    }

    #[test]
    fn parse_wpa2_psk() {
        let b = parse_ies(&rsn_ie(&[2], &[4], 0x0080), true);
        assert_eq!(b.auth, Auth::Wpa2);
        assert!(!b.tkip);
        assert_eq!(b.pmf_capable, Some(true));
        assert!(b.wps.is_none());
    }

    #[test]
    fn parse_transition_and_wps() {
        let mut ies = rsn_ie(&[2, 8], &[4], 0x0080);
        // WPS IE: 00 50 F2 04 + 属性 (state=2 configured)
        let wps = [
            0xDD, 13, 0x00, 0x50, 0xF2, 0x04, 0x10, 0x4A, 0x00, 0x01, 0x10, 0x10, 0x44, 0x00, 0x01,
            0x02,
        ];
        let _ = wps; // 长度字段手工计算如下
        let mut w = vec![
            0x00, 0x50, 0xF2, 0x04, 0x10, 0x4A, 0x00, 0x01, 0x10, 0x10, 0x44, 0x00, 0x01, 0x02,
        ];
        let mut ie = vec![221, w.len() as u8];
        ie.append(&mut w);
        ies.extend(ie);
        let b = parse_ies(&ies, true);
        assert_eq!(b.auth, Auth::Wpa2Wpa3);
        assert_eq!(b.wps.unwrap().configured, Some(true));
    }

    #[test]
    fn parse_mixed_and_wep_open() {
        let mut ies = rsn_ie(&[2], &[2, 4], 0);
        ies.extend([
            221, 22, 0x00, 0x50, 0xF2, 0x01, 1, 0, 0x00, 0x50, 0xF2, 2, 1, 0, 0x00, 0x50, 0xF2, 2,
            1, 0, 0x00, 0x50, 0xF2, 2,
        ]);
        let b = parse_ies(&ies, true);
        assert_eq!(b.auth, Auth::Wpa1Wpa2);
        assert!(b.tkip);
        assert_eq!(parse_ies(&[], true).auth, Auth::Wep);
        assert_eq!(parse_ies(&[], false).auth, Auth::Open);
    }

    #[test]
    fn system_profiler_parse() {
        let j = r#"{"SPAirPortDataType":[{"spairport_airport_interfaces":[{"_name":"en0","spairport_current_network_information":{"_name":"Home\u001b<x>","spairport_security_mode":"spairport_security_mode_wpa2_personal"}}]}]}"#;
        let s = parse_system_profiler(j).unwrap();
        assert_eq!(s.auth, Auth::Wpa2);
        assert!(parse_system_profiler("{}").is_err());
        assert!(parse_system_profiler(&"[".repeat(100_000)).is_err());
        assert!(parse_system_profiler(r#"{"SPAirPortDataType":7}"#).is_err());
    }

    #[test]
    fn nmcli_parse() {
        let out = "*:HomeWiFi:A4\\:5E\\:60\\:00\\:11\\:22:WPA2:80\n :HomeWiFi:66\\:55\\:44\\:33\\:22\\:11::40\n :Other:11\\:11\\:11\\:11\\:11\\:11:WPA2 WPA3:30\n";
        let s = parse_nmcli(out).unwrap();
        assert_eq!(s.ssid, "HomeWiFi");
        assert_eq!(s.auth, Auth::Wpa2);
        assert_eq!(s.same_ssid.len(), 1);
        assert_eq!(s.same_ssid[0].auth, Auth::Open);
        let f = evaluate(&s);
        assert!(f
            .iter()
            .any(|x| x.rule_id == "WIFI-003" && x.severity == Severity::Yellow));
    }

    #[test]
    fn passwords() {
        assert_eq!(password_strength("12345678").severity, Severity::Yellow);
        assert_eq!(password_strength("13812345678").severity, Severity::Yellow);
        assert_eq!(password_strength("woaini1314").severity, Severity::Yellow);
        assert_eq!(password_strength("19900101").severity, Severity::Yellow);
        assert_eq!(
            password_strength("Tq7!vRp2#Lm9xZ4w").severity,
            Severity::Green
        );
    }
}
