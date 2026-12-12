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
