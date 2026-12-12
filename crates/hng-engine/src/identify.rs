//! 设备识别（打分制）：每条线索给候选类型加分，取最高分；置信度低于 60 时界面显示“可能是……”。

use crate::model::{Device, DeviceKind};
use std::collections::HashMap;

pub fn identify(d: &mut Device) {
    if d.is_self {
        d.kind = DeviceKind::ThisComputer;
        d.confidence = 100;
        return;
    }
    let mut score: HashMap<DeviceKind, i32> = HashMap::new();
    let mut add = |k: DeviceKind, s: i32| *score.entry(k).or_default() += s;

    // 1) MAC 厂商
    if let Some(v) = &d.vendor {
        let (brand, kind) = crate::oui::brand_hint(v);
        if let Some(k) = kind {
            add(k, 35);
        }
        if let Some(b) = brand {
            if !d.clues.iter().any(|c| c.contains(b)) {
                d.clues.insert(0, format!("MAC 厂商：{b}（{v}）"));
            }
        } else {
            d.clues.insert(0, format!("MAC 厂商：{v}"));
        }
    } else if d.random_mac {
        add(DeviceKind::Phone, 30);
        d.clues.insert(
            0,
            "使用随机（隐私）MAC 地址，通常是手机、平板或新版电脑".into(),
        );
    }

    // 2) 文本线索（mDNS/UPnP/主机名/HTTP 标题）
    let text = format!(
        "{} {} {}",
        d.hostnames.join(" "),
        d.model.clone().unwrap_or_default(),
        d.clues.join(" ")
    )
    .to_lowercase();
    let rules: &[(&[&str], DeviceKind, i32)] = &[
        (
            &[
                "internetgatewaydevice",
                "miwifi",
                "router",
                "路由",
                "tl-wr",
                "tl-xdr",
                "tl-wdr",
                "redmi ax",
                "xiaomi ax",
                "ax3000",
                "ax6000",
                "ax1800",
                "be3600",
                "be6500",
                "wireless router",
            ],
            DeviceKind::Router,
            40,
        ),
        (
            &[
                "echolife", "hg8", "zxhn", "f6", "hg6", "an550", "光猫", "ont", "gpon", "epon",
                "pt9", "ws5200",
            ],
            DeviceKind::Ont,
            35,
        ),
        (
            &[
                "camera",
                "ipcam",
                "摄像",
                "_rtsp",
                "_onvif",
                "hikvision",
                "ezviz",
                "dahua",
                "chuangmi",
                "isa.camera",
                "xiaomi.camera",
                "imilab",
            ],
            DeviceKind::Camera,
            40,
        ),
        (
            &[
                "_googlecast",
                "_airplay",
                "_androidtvremote",
                "mediarenderer",
                "tv",
                "电视",
                "mibox",
                "mitv",
                "小米盒子",
                "天猫魔盒",
                "hisense",
                "skyworth",
                "_amzn-wplay",
                "dlna",
            ],
            DeviceKind::Tv,
            30,
        ),
        (
            &[
                "xiaoai",
                "小爱",
                "speaker",
                "音箱",
                "xiaodu",
                "小度",
                "tmall genie",
                "天猫精灵",
                "_raop",
                "homepod",
                "sonos",
                "echo",
            ],
            DeviceKind::Speaker,
            35,
        ),
        (
            &[
                "iphone",
                "ipad",
                "android",
                "galaxy",
                "redmi-",
                "huawei-p",
                "mate",
                "oppo",
                "vivo",
                "honor",
                "_companion-link",
                "iphone-sync",
            ],
            DeviceKind::Phone,
            35,
        ),
        (
            &[
                "desktop-",
                "laptop",
                "macbook",
                "imac",
                "_workstation",
                "windows",
                "thinkpad",
                "-pc",
                "_smb",
                "rdp",
            ],
            DeviceKind::Computer,
            30,
        ),
        (
            &[
                "printer",
                "_ipp",
                "_pdl-datastream",
                "打印",
                "laserjet",
                "epson",
                "canon",
                "brother",
            ],
            DeviceKind::Printer,
            45,
        ),
        (
            &[
                "synology",
                "diskstation",
                "qnap",
                "nas",
                "_afpovertcp",
                "truenas",
                "unraid",
                "群晖",
            ],
            DeviceKind::Nas,
            40,
        ),
        (
            &[
                "_hap",
                "_homekit",
                "_miio",
                "_matter",
                "esp_",
                "esp-",
                "espressif",
                "tuya",
                "plug",
                "插座",
                "lumi",
                "yeelight",
                "aqara",
                "midea",
                "gree",
                "haier",
                "light",
                "灯",
                "空调",
                "扫地",
                "roborock",
                "dreame",
            ],
            DeviceKind::IotModule,
            30,
        ),
        (
            &["playstation", "xbox", "nintendo", "switch"],
            DeviceKind::GameConsole,
            40,
        ),
    ];
    for (keys, kind, s) in rules {
        if keys.iter().any(|k| text.contains(k)) {
            add(*kind, *s);
        }
    }

    // 3) 端口组合
    let has = |p: u16| d.open_ports.iter().any(|o| o.port == p);
    if has(554) || has(8554) || has(34567) || has(37777) || has(8000) && has(554) {
        add(DeviceKind::Camera, 30);
    }
    if has(9100) || has(631) || has(515) {
        add(DeviceKind::Printer, 35);
    }
    if has(62078) {
        add(DeviceKind::Phone, 45);
    }
    if has(3389) || has(135) || (has(445) && has(139)) {
        add(DeviceKind::Computer, 25);
    }
    if has(5000) && has(5001) {
        add(DeviceKind::Nas, 25);
    }
    if has(8009) || has(8008) {
        add(DeviceKind::Tv, 25);
    }
    if has(7547) {
        add(DeviceKind::Ont, 15);
        add(DeviceKind::Router, 10);
    }
    if d.is_gateway {
        add(DeviceKind::Router, 45);
    }

    if let Some((k, s)) = score.into_iter().max_by_key(|(_, s)| *s) {
        d.kind = k;
        d.confidence = s.clamp(0, 100) as u8;
    } else {
        d.kind = DeviceKind::Unknown;
        d.confidence = 0;
    }
    // 网关若被识别为光猫则保留光猫，否则为路由器
    if d.is_gateway && d.kind != DeviceKind::Ont {
        d.kind = DeviceKind::Router;
        d.confidence = d.confidence.max(80);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OpenPort;
    #[test]
    fn camera_by_vendor_and_rtsp() {
        let mut d = Device::new("192.168.1.20".parse().unwrap());
        d.vendor = Some("Hangzhou Hikvision Digital Technology Co.,Ltd.".into());
        d.open_ports.push(OpenPort {
            port: 554,
            proto: "tcp".into(),
            service: "rtsp".into(),
            banner: None,
            tags: vec![],
            detail: None,
        });
        identify(&mut d);
        assert_eq!(d.kind, DeviceKind::Camera);
        assert!(d.confidence >= 60);
    }
    #[test]
    fn random_mac_phone() {
        let mut d = Device::new("192.168.1.30".parse().unwrap());
        d.random_mac = true;
        identify(&mut d);
        assert_eq!(d.kind, DeviceKind::Phone);
        assert!(d.confidence < 60);
    }
}
