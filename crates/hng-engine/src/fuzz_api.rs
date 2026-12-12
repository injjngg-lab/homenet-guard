//! 仅供模糊测试（cargo-fuzz，`--cfg fuzzing`）使用的窄接口：把内部解析函数暴露给 `fuzz/` 下的
//! 各个目标。正常构建不会编译这个模块，不属于公开 API。

use crate::model::OpenPort;
use std::net::Ipv4Addr;

pub fn http_parse_response(b: &[u8]) {
    let _ = crate::http::parse_response(b);
}

pub fn upnp_find_control(desc: &str) -> Vec<(String, String)> {
    let base = url::Url::parse("http://192.168.1.1:5000/rootDesc.xml").unwrap();
    crate::upnp::find_control(desc, &base)
}

pub fn telnet_refuse(b: &[u8]) -> Vec<u8> {
    crate::portscan::telnet_refuse(b)
}

pub fn classify_banner(op: &mut OpenPort, clean: &str, raw: &[u8]) {
    crate::portscan::classify_banner(op, clean, raw)
}

pub fn tplink_url_unquote(s: &str) -> String {
    crate::router::tplink::url_unquote(s)
}

/// 把一组 Set-Cookie 头喂给适配器的 Cookie 罐，返回之后要发回设备的 Cookie 头。
pub fn cookie_jar(set_cookies: &[String]) -> Option<String> {
    let mut w = crate::router::web::Web::new(
        std::net::IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        80,
        crate::http::Tls::None,
    );
    let r = crate::http::HttpResponse {
        status: 200,
        headers: set_cookies
            .iter()
            .map(|v| ("Set-Cookie".to_string(), v.clone()))
            .collect(),
        body: vec![],
        certs: vec![],
        bytes_sent: 0,
        bytes_received: 0,
    };
    w.remember_cookies(&r);
    w.cookie_header()
}

/// HTTP 读取循环的“是否读完”判断：按 `cuts` 切分逐段喂入，返回（增量结果, 一次性结果, 在哪个切点判定读完）。
pub fn http_progress(buf: &[u8], cuts: &[usize]) -> (Option<bool>, Option<bool>, Option<usize>) {
    let mut p = crate::http::ResponseProgress::default();
    let mut last = None;
    let mut done_at = None;
    for &c in cuts.iter().chain(std::iter::once(&buf.len())) {
        let c = c.min(buf.len());
        last = p.update(&buf[..c]);
        if last == Some(true) {
            done_at = Some(c);
            break;
        }
    }
    let one_shot =
        crate::http::ResponseProgress::default().update(&buf[..done_at.unwrap_or(buf.len())]);
    (last, one_shot, done_at)
}

/// mDNS 报文：解析后合并进同一个设备记录（模拟一台设备连续发很多包）。返回每类条数与追问数。
pub fn mdns_messages(packets: &[&[u8]]) -> ([usize; 4], usize) {
    let mut info = crate::discovery::MdnsInfo::default();
    let mut asked = std::collections::HashSet::new();
    let mut asked_total = 0;
    for p in packets {
        if let Ok(m) = hickory_proto::op::Message::from_vec(p) {
            asked_total += crate::discovery::apply_mdns_message(&mut info, &m, &mut asked).len();
        }
    }
    (
        [
            info.hostnames.len(),
            info.services.len(),
            info.instance_names.len(),
            info.models.len(),
        ],
        asked_total,
    )
}

pub const MAX_ITEMS_PER_DEVICE: usize = crate::discovery::MAX_ITEMS_PER_DEVICE;

/// SSDP 回应：合并进同一个设备记录，返回合并后的信息。
pub fn ssdp_responses(src: Ipv4Addr, packets: &[&[u8]]) -> crate::discovery::SsdpInfo {
    let mut info = crate::discovery::SsdpInfo::default();
    for p in packets {
        crate::discovery::apply_ssdp_response(&mut info, src, p);
    }
    info
}

/// 主动协议探测的应答分类（Redis、memcached、RTSP、MQTT、ADB）。
pub fn classify_probe_reply(which: u8, op: &mut OpenPort, r: &[u8]) {
    use crate::portscan as p;
    match which % 5 {
        0 => p::classify_redis(op, r),
        1 => p::classify_memcached(op, r),
        2 => p::classify_rtsp(op, r),
        3 => p::classify_mqtt(op, r),
        _ => p::classify_adb(op, r),
    }
}

/// 路由器适配器解析设备响应：按 `which` 选择解析函数，返回解析出的配置（以及登录令牌）。
pub fn router_response(
    which: u8,
    body: &[u8],
) -> (crate::router::model::RouterConfig, Option<String>) {
    use crate::router::{tplink, xiaomi, zte};
    let mut cfg = crate::router::model::RouterConfig::default();
    let tok = match which % 10 {
        0 => xiaomi::parse_login(body).ok(),
        1 => {
            xiaomi::apply_newstatus(&mut cfg, body);
            None
        }
        2 => {
            xiaomi::apply_wan_info(&mut cfg, body);
            None
        }
        3 => {
            xiaomi::apply_wifi_detail(&mut cfg, body);
            None
        }
        4 => tplink::parse_login(body).ok(),
        5 => {
            tplink::apply_device_info(&mut cfg, body);
            None
        }
        6 => {
            tplink::apply_wan_status(&mut cfg, body);
            None
        }
        7 => zte::parse_sess_token(body).ok(),
        8 => zte::parse_nonce(body).ok(),
        _ => {
            let _ = zte::login_succeeded(body);
            let _ = zte::xml_text(&String::from_utf8_lossy(body));
            None
        }
    };
    (cfg, tok)
}

pub fn wifi_system_profiler(s: &str) {
    let _ = crate::wifi::parse_system_profiler(s);
}
