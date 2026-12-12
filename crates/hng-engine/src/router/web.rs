//! 适配器专用的极简 HTTP 客户端：在引擎自带的 `http` 模块之上加了一个最小的 Cookie 罐，
//! 因为设备的登录会话大多靠 Cookie 维持。只连到已通过 `Scope::check` 的局域网地址。
//!
//! 安全：密码只在构造请求体的那一刻出现，调用方用完即由 `Zeroizing` 清零；本模块不记录
//! 任何请求体、不把响应写盘。

use crate::http::{self, HttpResponse, Request, Tls};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Cookie 罐上限：家用路由器的登录会话只用一两个 Cookie。
const MAX_COOKIES: usize = 32;
const MAX_COOKIE_NAME: usize = 256;
const MAX_COOKIE_VALUE: usize = 4096;

fn cookie_token_ok(s: &str, max: usize) -> bool {
    s.len() <= max && !s.chars().any(|c| c.is_control() || c == ';')
}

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
                let name = name.trim();
                let val = val.trim();
                // Cookie 会原样放进发回设备的请求头：带控制字符（如单独的 \n）会注入额外的请求头，
                // 超长或数量过多会让每个请求都背上巨大的头部。
                if !cookie_token_ok(name, MAX_COOKIE_NAME)
                    || !cookie_token_ok(val, MAX_COOKIE_VALUE)
                {
                    continue;
                }
                if name.is_empty() {
                    continue;
                }
                self.cookies.retain(|(n, _)| n != name);
                if self.cookies.len() >= MAX_COOKIES {
                    continue;
                }
                self.cookies.push((name.to_string(), val.to_string()));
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

/// 设备在登录响应里返回的会话令牌（小米 token、TP-Link stok）会被直接拼进请求行的路径：
/// 只接受 URL 非保留字符，拒绝空格、`/`、`?`、`#`、`\r\n` 等能改写请求的字符，并限制长度。
pub fn session_token_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

/// 设备返回的展示用字符串（型号、固件版本、加密方式）：去控制字符并截断。
pub fn device_str(s: &str) -> Option<String> {
    let t = crate::util::clean_text(s.as_bytes(), 120);
    (!t.is_empty()).then_some(t)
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

    fn resp(cookies: Vec<String>) -> HttpResponse {
        HttpResponse {
            status: 200,
            headers: cookies
                .into_iter()
                .map(|v| ("Set-Cookie".to_string(), v))
                .collect(),
            body: vec![],
            certs: vec![],
            bytes_sent: 0,
            bytes_received: 0,
        }
    }

    #[test]
    fn hostile_cookies_are_bounded_and_cannot_inject_headers() {
        let mut w = Web::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80, Tls::None);
        // HTTP 解析只按 \r\n 分行，单独的 \n 会留在头部值里。
        w.remember_cookies(&resp(vec![
            "sid=a\nX-Injected: 1".into(),
            "x\ry=1".into(),
            "=empty".into(),
            format!("big={}", "A".repeat(100_000)),
        ]));
        assert_eq!(w.cookie_header(), None);
        // 海量不同名字的 Cookie：数量有上限，且同名覆盖仍然生效。
        w.remember_cookies(&resp((0..20_000).map(|i| format!("c{i}=v")).collect()));
        assert_eq!(w.cookies.len(), MAX_COOKIES);
        w.remember_cookies(&resp(vec!["c0=new".into()]));
        assert_eq!(w.cookies.len(), MAX_COOKIES);
        assert!(w.cookie_header().unwrap().ends_with("c0=new"));
    }

    #[test]
    fn urlencode_basics() {
        assert_eq!(urlencode("a b&c=d"), "a%20b%26c%3Dd");
        assert_eq!(urlencode("Abc-1_2.3~"), "Abc-1_2.3~");
    }
}
