//! MAC 厂商（OUI）查询。数据来自 IEEE 公开注册表（经 npm 包 oui-data 转换，见 scripts/build_oui.py），
//! 内置在程序里离线查询，不联网。

use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::io::Read;

static DB_GZ: &[u8] = include_bytes!("../data/oui.tsv.gz");

struct Db {
    /// key: 前缀十六进制（大写，6/7/9 位）
    map: HashMap<String, String>,
}

static DB: Lazy<Db> = Lazy::new(|| {
    let mut s = String::new();
    let mut map = HashMap::with_capacity(60_000);
    if flate2::read::GzDecoder::new(DB_GZ)
        .read_to_string(&mut s)
        .is_ok()
    {
        for line in s.lines() {
            if let Some((k, v)) = line.split_once('\t') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    Db { map }
});

/// 查询厂商名（IEEE 注册名，英文）。优先匹配更长的前缀（MA-S 36 位 > MA-M 28 位 > MA-L 24 位）。
pub fn lookup(mac: &str) -> Option<String> {
    let hex: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect::<String>()
        .to_uppercase();
    if hex.len() < 6 {
        return None;
    }
    for len in [9usize, 7, 6] {
        if hex.len() >= len {
            if let Some(v) = DB.map.get(&hex[..len]) {
                return Some(v.clone());
            }
        }
    }
    None
}

/// 把 IEEE 注册名映射为大陆用户熟悉的品牌名，并给出可能的设备类型提示。
pub fn brand_hint(vendor: &str) -> (Option<&'static str>, Option<crate::model::DeviceKind>) {
    use crate::model::DeviceKind as K;
    let v = vendor.to_lowercase();
    let table: &[(&str, &str, Option<K>)] = &[
        ("xiaomi", "小米", None),
        ("beijing xiaomi", "小米", None),
        ("huawei device", "华为", None),
        ("huawei", "华为", None),
        ("honor device", "荣耀", Some(K::Phone)),
        ("zte", "中兴", None),
        ("fiberhome", "烽火", Some(K::Ont)),
        ("tp-link", "TP-Link", None),
        ("mercury", "水星", Some(K::Router)),
        ("shenzhen tenda", "腾达", Some(K::Router)),
        ("tenda", "腾达", Some(K::Router)),
        ("asustek", "华硕", None),
        ("hikvision", "海康威视", Some(K::Camera)),
        ("hangzhou ezviz", "萤石", Some(K::Camera)),
        ("ezviz", "萤石", Some(K::Camera)),
        ("zhejiang dahua", "大华", Some(K::Camera)),
        ("dahua", "大华", Some(K::Camera)),
        ("hangzhou xiongmai", "雄迈", Some(K::Camera)),
        ("espressif", "乐鑫(物联网模块)", Some(K::IotModule)),
        ("tuya", "涂鸦", Some(K::IotModule)),
        ("realme", "realme", Some(K::Phone)),
        ("guangdong oppo", "OPPO", Some(K::Phone)),
        ("oppo", "OPPO", Some(K::Phone)),
        ("vivo mobile", "vivo", Some(K::Phone)),
        ("oneplus", "一加", Some(K::Phone)),
        ("apple", "苹果", None),
        ("samsung", "三星", None),
        ("sony interactive", "索尼 PlayStation", Some(K::GameConsole)),
        ("nintendo", "任天堂", Some(K::GameConsole)),
        ("microsoft", "微软", None),
        ("intel corporate", "Intel(电脑网卡)", Some(K::Computer)),
        ("liteon", "光宝(电脑网卡)", Some(K::Computer)),
        ("azurewave", "海华(电脑网卡)", Some(K::Computer)),
        ("hon hai", "鸿海/富士康", None),
        ("realtek", "瑞昱", None),
        ("synology", "群晖", Some(K::Nas)),
        ("qnap", "威联通", Some(K::Nas)),
        ("hewlett packard", "惠普", None),
        ("canon", "佳能", Some(K::Printer)),
        ("seiko epson", "爱普生", Some(K::Printer)),
        ("brother", "兄弟", Some(K::Printer)),
        ("tcl", "TCL", Some(K::Tv)),
        ("hisense", "海信", Some(K::Tv)),
        ("skyworth", "创维", None),
        ("changhong", "长虹", Some(K::Tv)),
        ("konka", "康佳", Some(K::Tv)),
        ("baidu", "小度", Some(K::Speaker)),
        ("alibaba", "阿里/天猫精灵", None),
        ("amazon", "亚马逊", None),
        ("google", "谷歌", None),
        ("nokia shanghai bell", "诺基亚贝尔", Some(K::Ont)),
        ("youhua", "优华(光猫)", Some(K::Ont)),
        ("gd midea", "美的", Some(K::IotModule)),
        ("midea", "美的", Some(K::IotModule)),
        ("gree", "格力", Some(K::IotModule)),
        ("haier", "海尔", Some(K::IotModule)),
        ("lumi united", "绿米/Aqara", Some(K::IotModule)),
        ("yeelight", "易来", Some(K::IotModule)),
        ("raspberry pi", "树莓派", Some(K::Computer)),
        ("routerboard", "MikroTik", Some(K::Router)),
        ("netgear", "网件", Some(K::Router)),
        ("d-link", "D-Link", Some(K::Router)),
        ("ruijie", "锐捷", Some(K::Router)),
        ("h3c", "新华三", Some(K::Router)),
    ];
    for (k, name, kind) in table {
        if v.contains(k) {
            return (Some(name), *kind);
        }
    }
    (None, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lookups() {
        // 00:00:00 是 XEROX（IEEE 注册表第一条）。
        assert!(lookup("00:00:00:11:22:33")
            .unwrap()
            .to_lowercase()
            .contains("xerox"));
        // 随机 MAC 不应命中
        assert!(lookup("zz").is_none());
        let (b, _) = brand_hint("Beijing Xiaomi Mobile Software Co., Ltd");
        assert_eq!(b, Some("小米"));
        let (b, k) = brand_hint("Hangzhou Hikvision Digital Technology Co.,Ltd.");
        assert_eq!(b, Some("海康威视"));
        assert_eq!(k, Some(crate::model::DeviceKind::Camera));
    }
}
