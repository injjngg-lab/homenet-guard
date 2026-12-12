//! 适配器专用的极简 HTTP 客户端：在引擎自带的 `http` 模块之上加了一个最小的 Cookie 罐，
//! 因为设备的登录会话大多靠 Cookie 维持。只连到已通过 `Scope::check` 的局域网地址。
//!
//! 安全：密码只在构造请求体的那一刻出现，调用方用完即由 `Zeroizing` 清零；本模块不记录
//! 任何请求体、不把响应写盘。

use crate::http::{self, HttpResponse, Request, Tls};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// 一个带 Cookie 的会话。
pub struct Web {
    addr: IpAddr,
    port: u16,
    tls: Tls,
    host: String,
    cookies: Vec<(String, String)>,
    timeout: Duration,
}

impl Web {
    pub fn new(addr: IpAddr, port: u16, tls: Tls) -> Self {
        Web {
            addr,
            port,
            tls,
            host: addr.to_string(),
            cookies: vec![],
            timeout: Duration::from_secs(8),
        }
    }

    pub fn cookie_header(&self) -> Option<String> {
        if self.cookies.is_empty() {
            return None;
        }
        Some(
            self.cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; "),
        )
    }

    pub(crate) fn remember_cookies(&mut self, r: &HttpResponse) {
        for (k, v) in &r.headers {
            if !k.eq_ignore_ascii_case("set-cookie") {
                continue;
            }
            let pair = v.split(';').next().unwrap_or("").trim();
            if let Some((name, val)) = pair.split_once('=') {
                let name = name.trim().to_string();
                self.cookies.retain(|(n, _)| n != &name);
                self.cookies.push((name, val.trim().to_string()));
            }
        }
    }

    /// 发送一个请求（自动带上已有 Cookie、记录新 Cookie）。
    pub async fn request(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: Option<Vec<u8>>,
    ) -> anyhow::Result<HttpResponse> {
        let addr = SocketAddr::new(self.addr, self.port);
        let mut hdrs: Vec<(&str, String)> = headers.to_vec();
        let cookie = self.cookie_header();
        if let Some(c) = &cookie {
            hdrs.push(("Cookie", c.clone()));
        }
        let req = Request {
            addr,
            host: &self.host,
            method,
            path,
            headers: hdrs,
            body,
            tls: self.tls,
            timeout: self.timeout,
            max_bytes: 512 * 1024,
        };
        let r = http::send(req).await?;
        self.remember_cookies(&r);
        Ok(r)
    }

    pub async fn get(&mut self, path: &str) -> anyhow::Result<HttpResponse> {
        self.request("GET", path, &[], None).await
    }

    /// 发送 `application/x-www-form-urlencoded` 表单。
    pub async fn post_form(&mut self, path: &str, body: Vec<u8>) -> anyhow::Result<HttpResponse> {
        self.request(
            "POST",
            path,
            &[(
                "Content-Type",
                "application/x-www-form-urlencoded".to_string(),
            )],
            Some(body),
        )
        .await
    }

    /// 发送 JSON 请求体。
    pub async fn post_json(&mut self, path: &str, body: Vec<u8>) -> anyhow::Result<HttpResponse> {
        self.request(
            "POST",
            path,
            &[("Content-Type", "application/json".to_string())],
            Some(body),
        )
        .await
    }
}

/// 对表单值做百分号编码（只保留非保留字符）。
pub fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::Tls;
    use std::net::Ipv4Addr;

    #[test]
    fn cookies_accumulate_and_override() {
        let mut w = Web::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80, Tls::None);
        let r = HttpResponse {
            status: 200,
            headers: vec![
                ("Set-Cookie".into(), "sid=abc; Path=/; HttpOnly".into()),
                ("Set-Cookie".into(), "stok=1; Path=/".into()),
            ],
            body: vec![],
            certs: vec![],
            bytes_sent: 0,
            bytes_received: 0,
        };
        w.remember_cookies(&r);
        assert_eq!(w.cookie_header().as_deref(), Some("sid=abc; stok=1"));
        let r2 = HttpResponse {
            status: 200,
            headers: vec![("set-cookie".into(), "sid=xyz".into())],
            body: vec![],
            certs: vec![],
            bytes_sent: 0,
            bytes_received: 0,
        };
        w.remember_cookies(&r2);
        assert_eq!(w.cookie_header().as_deref(), Some("stok=1; sid=xyz"));
    }

    #[test]
    fn urlencode_basics() {
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(urlencode("Abc-1_2.3~"), "Abc-1_2.3~");
    }
}
