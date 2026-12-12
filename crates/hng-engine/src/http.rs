//! 极简 HTTP/1.1 客户端。
//!
//! 为什么不用现成的 HTTP 库：检测需要完全控制连接（连到指定 IP、不跟随跳转、拿到原始
//! 响应头和证书链、限制读取大小），并且要尽量减少依赖以缩小攻击面。外部设备返回的数据
//! 一律视为不可信：严格限制大小与超时。

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// TLS 时服务器发来的证书链（DER）。
    pub certs: Vec<Vec<u8>>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls {
    /// 明文 HTTP。
    None,
    /// TLS，但不校验证书（仅用于读取局域网设备的页面标题/证书，例如路由器自签名证书）。
    NoVerify,
    /// TLS，用内置的 Mozilla 根证书库校验。
    VerifyWebpki,
}

pub struct Request<'a> {
    pub addr: SocketAddr,
    pub host: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub headers: Vec<(&'a str, String)>,
    pub body: Option<Vec<u8>>,
    pub tls: Tls,
    pub timeout: Duration,
    pub max_bytes: usize,
}

impl<'a> Request<'a> {
    pub fn get(addr: SocketAddr, host: &'a str, path: &'a str, tls: Tls) -> Self {
        Request {
            addr,
            host,
            method: "GET",
            path,
            headers: vec![],
            body: None,
            tls,
            timeout: Duration::from_secs(6),
            max_bytes: 256 * 1024,
        }
    }
}

/// 使用 ring 作为加密后端（纯 Rust/汇编，Windows/macOS 构建无需额外工具链）。
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn webpki_roots() -> rustls::RootCertStore {
    let mut r = rustls::RootCertStore::empty();
    r.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    r
}

/// 接受任何证书的校验器（只用于读取信息，绝不用于传输敏感数据）。
#[derive(Debug)]
pub struct AcceptAny(pub Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _e: &CertificateDer<'_>,
        _i: &[CertificateDer<'_>],
        _n: &ServerName<'_>,
        _o: &[u8],
        _t: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

pub fn tls_config(tls: Tls) -> Arc<ClientConfig> {
    let p = provider();
    let builder = ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions");
    let mut cfg = match tls {
        Tls::NoVerify | Tls::None => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(p)))
            .with_no_client_auth(),
        Tls::VerifyWebpki => builder
            .with_root_certificates(webpki_roots())
            .with_no_client_auth(),
    };
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

/// 建立 TLS 连接并返回证书链（不发送 HTTP）。用于中间人检测。
pub async fn tls_handshake_chain(
    addr: SocketAddr,
    sni: &str,
    timeout: Duration,
) -> anyhow::Result<Vec<Vec<u8>>> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addr)).await??;
    let name = ServerName::try_from(sni.to_string())?;
    let conn = tokio_rustls::TlsConnector::from(tls_config(Tls::NoVerify));
    let s = tokio::time::timeout(timeout, conn.connect(name, tcp)).await??;
    let (_, c) = s.get_ref();
    Ok(c.peer_certificates()
        .map(|v| v.iter().map(|c| c.to_vec()).collect())
        .unwrap_or_default())
}

pub async fn send(req: Request<'_>) -> anyhow::Result<HttpResponse> {
    tokio::time::timeout(req.timeout, send_inner(&req))
        .await
        .map_err(|_| anyhow::anyhow!("超时"))?
}

async fn send_inner(req: &Request<'_>) -> anyhow::Result<HttpResponse> {
    let tcp = TcpStream::connect(req.addr).await?;
    let _ = tcp.set_nodelay(true);
    match req.tls {
        Tls::None => exchange(tcp, req, vec![]).await,
        t => {
            let sni = if req.host.parse::<std::net::IpAddr>().is_ok() {
                "localhost".to_string()
            } else {
                req.host.to_string()
            };
            let name = ServerName::try_from(sni)?;
            let conn = tokio_rustls::TlsConnector::from(tls_config(t));
            let s = conn.connect(name, tcp).await?;
            let certs = s
                .get_ref()
                .1
                .peer_certificates()
                .map(|v| v.iter().map(|c| c.to_vec()).collect())
                .unwrap_or_default();
            exchange(s, req, certs).await
        }
    }
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    req: &Request<'_>,
    certs: Vec<Vec<u8>>,
) -> anyhow::Result<HttpResponse> {
    let host_hdr = if (req.tls == Tls::None && req.addr.port() == 80)
        || (req.tls != Tls::None && req.addr.port() == 443)
    {
        req.host.to_string()
    } else {
        format!("{}:{}", req.host, req.addr.port())
    };
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: HomeNetGuard/{}\r\nAccept: */*\r\nConnection: close\r\n",
        req.method,
        req.path,
        host_hdr,
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in &req.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = &req.body {
        head.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if let Some(b) = &req.body {
        out.extend_from_slice(b);
    }
    s.write_all(&out).await?;
    s.flush().await?;
    let sent = out.len() as u64;

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        let n = match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => n,
            // 部分设备不发送 TLS close_notify，读到的数据仍然有效。
            Err(e) if !buf.is_empty() && e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) if !buf.is_empty() && e.kind() == std::io::ErrorKind::ConnectionReset => break,
            Err(e) => return Err(e.into()),
        };
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > req.max_bytes {
            buf.truncate(req.max_bytes);
            break;
        }
        if let Some(done) = response_complete(&buf) {
            if done {
                break;
            }
        }
    }
    let recv = buf.len() as u64;
    let mut r = parse_response(&buf)?;
    r.certs = certs;
    r.bytes_sent = sent;
    r.bytes_received = recv;
    Ok(r)
}

/// 判断是否已读完（有 Content-Length 或 chunked 结束），避免等待对方关闭连接。
fn response_complete(buf: &[u8]) -> Option<bool> {
    let pos = find(buf, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
    let body = &buf[pos + 4..];
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("content-length:") {
            let n: usize = v.trim().parse().ok()?;
            return Some(body.len() >= n);
        }
        if line.starts_with("transfer-encoding:") && line.contains("chunked") {
            return Some(find(body, b"0\r\n\r\n").is_some());
        }
    }
    if head.starts_with("http/1.1 204")
        || head.starts_with("http/1.1 304")
        || head.starts_with("http/1.0 204")
    {
        return Some(true);
    }
    None
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

pub fn parse_response(buf: &[u8]) -> anyhow::Result<HttpResponse> {
    let pos = find(buf, b"\r\n\r\n").ok_or_else(|| anyhow::anyhow!("响应不完整"))?;
    let head = String::from_utf8_lossy(&buf[..pos]);
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.split_whitespace();
    let proto = parts.next().unwrap_or_default();
    if !proto.starts_with("HTTP/") {
        anyhow::bail!("不是 HTTP 响应");
    }
    let status: u16 = parts.next().unwrap_or("0").parse().unwrap_or(0);
    let mut headers = vec![];
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut body = buf[pos + 4..].to_vec();
    let chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_lowercase().contains("chunked")
    });
    if chunked {
        body = dechunk(&body);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
        certs: vec![],
        bytes_sent: 0,
        bytes_received: 0,
    })
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    while let Some(p) = find(b, b"\r\n") {
        let size_s = String::from_utf8_lossy(&b[..p]);
        let size =
            usize::from_str_radix(size_s.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = p + 2;
        // chunk 长度来自不可信设备（可能是 ffffffffffffffff）：用饱和加法，避免溢出崩溃。
        let end = start.saturating_add(size).min(b.len());
        out.extend_from_slice(&b[start..end]);
        if end + 2 > b.len() {
            break;
        }
        b = &b[end + 2..];
    }
    out
}

/// 从 HTML 中提取 <title>。
pub fn html_title(body: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(body);
    // 只做 ASCII 小写：to_lowercase() 会改变部分字符的字节长度（如 'İ'），
    // 导致在 l 上找到的下标用于切 s 时错位甚至落在多字节字符中间而崩溃。
    let l = s.to_ascii_lowercase();
    let a = l.find("<title")?;
    let a2 = l[a..].find('>')? + a + 1;
    let b = l[a2..].find("</title")? + a2;
    let t = crate::util::clean_text(s[a2..b].as_bytes(), 80);
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nServer: x\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello world");
        assert_eq!(r.header("server"), Some("x"));
        assert_eq!(response_complete(raw), Some(true));
    }
    #[test]
    fn hostile_chunk_size_does_not_panic() {
        // 设备返回超大的 chunk 长度：不能因整数溢出/越界切片而崩溃。
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nAAAA\r\n0\r\n\r\n";
        let r = parse_response(raw).unwrap();
        assert!(r.body.starts_with(b"AAAA"));
    }
    #[test]
    fn title_with_case_folding_chars() {
        // 'İ' 小写后字节数变长：下标不能错位到多字节字符中间。
        assert_eq!(
            html_title("İİİ<title>中文路由器</title>".as_bytes()).as_deref(),
            Some("中文路由器")
        );
        assert_eq!(
            html_title("İ<title>中文</title>".as_bytes()).as_deref(),
            Some("中文")
        );
    }
    #[test]
    fn title() {
        assert_eq!(
            html_title(b"<html><head><TITLE>\n HG8546M </title>").as_deref(),
            Some("HG8546M")
        );
        assert_eq!(html_title(b"<html>"), None);
    }
}
