//! 模块 5（部分）：TLS 中间人检测。
//!
//! 对一组常用站点建立 TLS 连接，拿到证书链后分别用两套根证书校验：
//! - 内置的独立根证书库（Mozilla，随程序发布，不受本机系统影响）；
//! - 本机操作系统的根证书库。
//!
//! 系统认可而独立库不认可 → 本机被安装了额外的根证书（杀毒软件 HTTPS 扫描、公司管理、抓包工具或恶意软件）；
//!
//! 两者都不认可 → 网络路径上有人在伪造证书。

use crate::context::Context;
use crate::http;
use crate::model::{Finding, Module, Severity, Strength};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// 检测用的站点：国内外各若干，含银行与支付类。
pub const TLS_SITES: &[&str] = &[
    "www.baidu.com",
    "www.qq.com",
    "www.taobao.com",
    "www.jd.com",
    "www.alipay.com",
    "www.icbc.com.cn",
    "www.apple.com",
    "www.microsoft.com",
    "github.com",
    "www.bing.com",
];

#[derive(Debug, Clone)]
pub enum Verdict {
    Ok,
    Fail(String),
}

pub fn verifier_webpki() -> Arc<WebPkiServerVerifier> {
    WebPkiServerVerifier::builder_with_provider(Arc::new(http::webpki_roots()), http::provider())
        .build()
        .expect("verifier")
}

pub fn verifier_native() -> Option<Arc<WebPkiServerVerifier>> {
    let res = rustls_native_certs::load_native_certs();
    let mut store = rustls::RootCertStore::empty();
    for c in res.certs {
        let _ = store.add(c);
    }
    if store.is_empty() {
        return None;
    }
    WebPkiServerVerifier::builder_with_provider(Arc::new(store), http::provider())
        .build()
        .ok()
}

pub fn verify_chain(v: &WebPkiServerVerifier, chain: &[Vec<u8>], sni: &str) -> Verdict {
    if chain.is_empty() {
        return Verdict::Fail("服务器没有提供证书".into());
    }
    let ee = CertificateDer::from(chain[0].clone());
    let inter: Vec<CertificateDer> = chain[1..]
        .iter()
        .map(|c| CertificateDer::from(c.clone()))
        .collect();
    let Ok(name) = ServerName::try_from(sni.to_string()) else {
        return Verdict::Fail("域名无效".into());
    };
    match v.verify_server_cert(&ee, &inter, &name, &[], UnixTime::now()) {
        Ok(_) => Verdict::Ok,
        Err(e) => Verdict::Fail(e.to_string()),
    }
}

pub fn issuer_of(der: &[u8]) -> String {
    // 签发者名称来自对方（可能是中间人）的证书，会进入结论和报告：去控制字符并截断。
    x509_parser::parse_x509_certificate(der)
        .map(|(_, c)| crate::util::clean_text(c.issuer().to_string().as_bytes(), 200))
        .unwrap_or_else(|_| "无法解析".into())
}

/// 常见的“合法但会解密你流量”的本地根证书来源，用于在报告里给出更准确的解释。
fn known_local_interceptor(issuer: &str) -> Option<&'static str> {
    let l = issuer.to_lowercase();
    for (k, v) in [
        ("kaspersky", "卡巴斯基"),
        ("avast", "Avast"),
        ("avg ", "AVG"),
        ("eset", "ESET"),
        ("bitdefender", "Bitdefender"),
        ("norton", "Norton"),
        ("sophos", "Sophos"),
        ("fortinet", "Fortinet 防火墙"),
        ("zscaler", "Zscaler（公司网络）"),
        ("palo alto", "Palo Alto 防火墙"),
        ("fiddler", "Fiddler 抓包工具"),
        ("charles", "Charles 抓包工具"),
        ("mitmproxy", "mitmproxy 抓包工具"),
        ("burp", "Burp Suite 抓包工具"),
        ("sangfor", "深信服（上网行为管理）"),
        ("qihu", "360"),
        ("360", "360"),
    ] {
        if l.contains(k) {
            return Some(v);
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct SiteResult {
    pub site: String,
    pub addr: Option<SocketAddr>,
    pub error: Option<String>,
    pub webpki: Option<Verdict>,
    pub native: Option<Verdict>,
    pub issuer: Option<String>,
}

pub async fn check_site(
    site: &str,
    native: Option<&WebPkiServerVerifier>,
    wp: &WebPkiServerVerifier,
) -> SiteResult {
    let mut r = SiteResult {
        site: site.to_string(),
        addr: None,
        error: None,
        webpki: None,
        native: None,
        issuer: None,
    };
    let addr =
        match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((site, 443)))
            .await
        {
            Ok(Ok(mut it)) => it.find(|a| a.is_ipv4()),
            _ => None,
        };
    let Some(addr) = addr else {
        r.error = Some("域名解析失败".into());
        return r;
    };
    r.addr = Some(addr);
    match http::tls_handshake_chain(addr, site, Duration::from_secs(6)).await {
        Ok(chain) => {
            r.issuer = chain.first().map(|c| issuer_of(c));
            r.webpki = Some(verify_chain(wp, &chain, site));
            r.native = native.map(|n| verify_chain(n, &chain, site));
        }
        Err(e) => r.error = Some(format!("TLS 握手失败：{e}")),
    }
    r
}

pub async fn run(ctx: &Context) -> Vec<Finding> {
    if !ctx.opts.allow_internet {
        return vec![Finding::new(
            "TLS-000",
            Module::Mitm,
            Severity::Gray,
            "未检测 HTTPS 证书是否被伪造",
        )
        .what("你选择了不访问外部网络，因此没有检测 HTTPS 中间人。")
        .risk("无法判断访问网站时是否有人在伪造证书窃听。")];
    }
    let wp = verifier_webpki();
    let native = tokio::task::spawn_blocking(verifier_native)
        .await
        .ok()
        .flatten();
    let futs = TLS_SITES
        .iter()
        .map(|s| check_site(s, native.as_deref(), &wp));
    let results = futures::future::join_all(futs).await;
    for r in &results {
        if r.addr.is_some() {
            ctx.log_net(
                format!(
                    "{} ({})",
                    r.site,
                    r.addr.map(|a| a.ip().to_string()).unwrap_or_default()
                ),
                "HTTPS 证书校验（只做握手，不发送任何数据）",
                0,
                0,
            );
        }
    }
    evaluate(&results, native.is_some())
}

pub fn evaluate(results: &[SiteResult], have_native: bool) -> Vec<Finding> {
    let mut out = vec![];
    let tested: Vec<&SiteResult> = results.iter().filter(|r| r.webpki.is_some()).collect();
    if tested.is_empty() {
        out.push(
            Finding::new(
                "TLS-000",
                Module::Mitm,
                Severity::Gray,
                "未能检测 HTTPS 证书是否被伪造",
            )
            .what("所有检测站点都连接失败，可能当前网络无法访问外网。")
            .risk("无法判断访问网站时是否有人在伪造证书窃听。")
            .evidences(
                results
                    .iter()
                    .map(|r| format!("{}：{}", r.site, r.error.clone().unwrap_or_default())),
            ),
        );
        return out;
    }
    let mut network_mitm = vec![];
    let mut local_root = vec![];
    for r in &tested {
        let wp_ok = matches!(r.webpki, Some(Verdict::Ok));
        let nat_ok = matches!(r.native, Some(Verdict::Ok));
        let line = format!(
            "{} → {}；颁发者：{}；独立根证书库：{}；系统根证书库：{}",
            r.site,
            r.addr.map(|a| a.ip().to_string()).unwrap_or_default(),
            r.issuer.clone().unwrap_or_default(),
            verdict_text(&r.webpki),
            if have_native {
                verdict_text(&r.native)
            } else {
                "无法读取".into()
            }
        );
        if !wp_ok && nat_ok {
            local_root.push((line, r.issuer.clone().unwrap_or_default()));
        } else if !wp_ok {
            network_mitm.push(line);
        }
    }
    if !network_mitm.is_empty() {
        let sev_strength = if network_mitm.len() >= 2 {
            Strength::Strong
        } else {
            Strength::Medium
        };
        out.push(
            Finding::new("TLS-001", Module::Mitm, if network_mitm.len() >= 2 { Severity::Red } else { Severity::Yellow }, "访问 HTTPS 网站时收到了伪造或无效的证书")
                .strength(sev_strength)
                .what(format!("在 {} 个检测站点中，有 {} 个返回的证书无法通过校验（本机系统也不认可）。", tested.len(), network_mitm.len()))
                .risk("这通常意味着网络路径上有设备在冒充网站（中间人攻击），可能窃取你的账号密码。也可能是电脑时间不准、或该站点临时故障。")
                .fix("1. 先确认电脑的日期和时间正确；2. 换用手机流量访问同一网站对比；3. 如果仍然出现，检查路由器是否被篡改（重置路由器并修改管理密码），并暂停在这个网络上登录重要账号。")
                .evidences(network_mitm),
        );
    }
    if !local_root.is_empty() {
        let who = local_root
            .iter()
            .find_map(|(_, i)| known_local_interceptor(i));
        out.push(
            Finding::new("TLS-002", Module::Mitm, Severity::Yellow, "本机安装了会解密 HTTPS 的额外根证书")
                .what(match who {
                    Some(w) => format!("访问网站时证书由本机安装的根证书签发，看起来来自「{w}」。"),
                    None => "访问网站时证书由本机安装的、不属于公开信任体系的根证书签发。".into(),
                })
                .risk("装了这类根证书的软件可以看到你所有 HTTPS 通信的内容。杀毒软件、公司管理软件、抓包工具会这样做；如果你不认识它，可能是恶意软件。")
                .fix("在系统证书管理中查看最近安装的根证书（Windows：运行 certmgr.msc →“受信任的根证书颁发机构”）。不认识的请删除，并用杀毒软件全盘扫描。")
                .evidences(local_root.into_iter().map(|(l, _)| l)),
        );
    }
    if out.is_empty() {
        out.push(
            Finding::new(
                "TLS-OK",
                Module::Mitm,
                Severity::Green,
                "HTTPS 证书正常，未发现中间人",
            )
            .what(format!(
                "{} 个常用网站（含银行、支付）的证书都通过了独立根证书库的校验。",
                tested.len()
            ))
            .risk("只能说明检测时这些站点未被拦截；针对特定网站或特定时段的攻击可能检测不到。")
            .evidences(
                tested
                    .iter()
                    .map(|r| format!("{}：{}", r.site, r.issuer.clone().unwrap_or_default())),
            ),
        );
    }
    out
}

fn verdict_text(v: &Option<Verdict>) -> String {
    match v {
        Some(Verdict::Ok) => "通过".into(),
        Some(Verdict::Fail(e)) => format!("不通过（{e}）"),
        None => "未检测".into(),
    }
}
