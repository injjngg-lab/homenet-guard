//! 模块 5（部分）：HTTP 注入检测。
//!
//! 访问几个内容固定、长期不变的明文 HTTP 地址（各大厂商用于“联网检测”的页面），
//! 比对返回内容。被插入脚本、iframe 或被 302 跳转，说明运营商或中间设备在篡改明文流量。
//! 局限：这些地址由第三方提供（不是我们自建的探针服务器，自建探针在后续阶段上线）；
//! 只针对特定网站的注入检测不到。

use crate::context::Context;
use crate::http::{self, Tls};
use crate::model::{Finding, Module, Severity, Strength};
use crate::util::clean_text;
use std::net::SocketAddr;
use std::time::Duration;

pub struct Probe {
    pub host: &'static str,
    pub path: &'static str,
    pub expect_status: u16,
    /// 期望的完整响应体（去掉首尾空白后比较）。
    pub expect_body: &'static str,
}

pub const PROBES: &[Probe] = &[
    Probe {
        host: "www.msftconnecttest.com",
        path: "/connecttest.txt",
        expect_status: 200,
        expect_body: "Microsoft Connect Test",
    },
    Probe {
        host: "detectportal.firefox.com",
        path: "/success.txt",
        expect_status: 200,
        expect_body: "success",
    },
    Probe {
        host: "captive.apple.com",
        path: "/hotspot-detect.html",
        expect_status: 200,
        expect_body: "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>",
    },
    Probe {
        host: "connect.rom.miui.com",
        path: "/generate_204",
        expect_status: 204,
        expect_body: "",
    },
];

#[derive(Debug)]
pub enum Outcome {
    Clean,
    Unreachable(String),
    Redirected(String),
    Modified {
        injected_markup: bool,
        sample: String,
    },
}

pub fn judge(p: &Probe, status: u16, location: Option<&str>, body: &[u8]) -> Outcome {
    if (300..400).contains(&status) {
        return Outcome::Redirected(location.unwrap_or("").to_string());
    }
    let text = String::from_utf8_lossy(body);
    if status == p.expect_status && text.trim() == p.expect_body {
        return Outcome::Clean;
    }
    let l = text.to_lowercase();
    let injected = l.contains("<script")
        || l.contains("<iframe")
        || l.contains("window.location")
        || l.contains("document.write");
    Outcome::Modified {
        injected_markup: injected,
        sample: clean_text(&body[..body.len().min(400)], 300),
    }
}

pub async fn run(ctx: &Context) -> Vec<Finding> {
    if !ctx.opts.allow_internet {
        return vec![Finding::new(
            "HTTP-001",
            Module::Mitm,
            Severity::Gray,
            "未检测明文网页是否被注入广告或脚本",
        )
        .what("你选择了不访问外部网络。")];
    }
    let mut clean = vec![];
    let mut redirected = vec![];
    let mut modified = vec![];
    let mut injected = false;
    let mut unreachable = vec![];
    for p in PROBES {
        let addr = match tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::lookup_host((p.host, 80)),
        )
        .await
        {
            Ok(Ok(mut it)) => it.find(|a: &SocketAddr| a.is_ipv4()),
            _ => None,
        };
        let Some(addr) = addr else {
            unreachable.push(format!("{}：域名解析失败", p.host));
            continue;
        };
        let mut req = http::Request::get(addr, p.host, p.path, Tls::None);
        req.timeout = Duration::from_secs(6);
        req.max_bytes = 64 * 1024;
        match http::send(req).await {
            Ok(r) => {
                ctx.log_net(
                    format!("{} ({})", p.host, addr.ip()),
                    "HTTP 注入检测：读取内容固定的联网检测页面",
                    r.bytes_sent,
                    r.bytes_received,
                );
                let url = format!("http://{}{}", p.host, p.path);
                match judge(p, r.status, r.header("location"), &r.body) {
                    Outcome::Clean => clean.push(format!("{url}：内容与预期完全一致")),
                    Outcome::Redirected(loc) => redirected.push(format!(
                        "{url}：被 {} 跳转到 {}",
                        r.status,
                        clean_text(loc.as_bytes(), 120)
                    )),
                    Outcome::Modified {
                        injected_markup,
                        sample,
                    } => {
                        injected |= injected_markup;
                        modified.push(format!(
                            "{url}：返回 HTTP {}，内容与预期不同。内容片段：{sample}",
                            r.status
                        ));
                    }
                    Outcome::Unreachable(e) => unreachable.push(e),
                }
            }
            Err(e) => {
                // 连接失败也已经向外发起了连接，同样要记入联网记录。
                ctx.log_net(
                    format!("{} ({})", p.host, addr.ip()),
                    "HTTP 注入检测：读取内容固定的联网检测页面（未成功）",
                    0,
                    0,
                );
                unreachable.push(format!("{}：{e}", p.host))
            }
        }
    }
    let mut out = vec![];
    if !modified.is_empty() {
        let sev = if injected {
            Severity::Red
        } else {
            Severity::Yellow
        };
        out.push(
            Finding::new("HTTP-001", Module::Mitm, sev, if injected { "明文网页被插入了脚本（HTTP 注入）" } else { "明文网页内容被修改" })
                .strength(if injected { Strength::Strong } else { Strength::Medium })
                .what("访问内容固定不变的检测页面时，收到的内容和原本不一样。")
                .risk("说明运营商、路由器或其他中间设备在修改你的网络流量。插入广告脚本是最常见的情况，但同样的手段也能插入恶意代码。如果你正连着需要网页登录的 WiFi（酒店、商场），这也可能是登录页。")
                .fix("尽量只访问 https 开头的网站；保存这份报告作为证据向运营商投诉（工信部投诉网站：dxss.miit.gov.cn）；同时检查路由器是否被篡改。")
                .evidences(modified.into_iter().chain(redirected.clone())),
        );
    } else if !redirected.is_empty() {
        out.push(
            Finding::new("HTTP-002", Module::Mitm, Severity::Yellow, "明文网页被跳转到了别的地址")
                .what("访问检测页面时被重定向到其他网址。")
                .risk("如果你正连着需要网页登录的公共 WiFi，这是正常的登录跳转；在家庭网络中出现则说明有设备在劫持明文网页。")
                .fix("在家庭网络中出现时，检查路由器设置（DNS、是否安装了不明插件），并保存报告向运营商反映。")
                .evidences(redirected),
        );
    }
    if out.is_empty() {
        if clean.is_empty() {
            out.push(
                Finding::new(
                    "HTTP-001",
                    Module::Mitm,
                    Severity::Gray,
                    "未能检测明文网页是否被注入",
                )
                .what("所有检测页面都无法访问。")
                .evidences(unreachable),
            );
        } else {
            out.push(
                Finding::new(
                    "HTTP-001",
                    Module::Mitm,
                    Severity::Green,
                    "明文网页未被篡改",
                )
                .what(format!(
                    "{} 个内容固定的检测页面返回内容完全一致。",
                    clean.len()
                ))
                .risk("只针对特定网站、特定时段或特定设备的注入可能检测不到。")
                .evidences(clean.into_iter().chain(unreachable)),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn judge_cases() {
        let p = &PROBES[0];
        assert!(matches!(
            judge(p, 200, None, b"Microsoft Connect Test"),
            Outcome::Clean
        ));
        assert!(matches!(
            judge(p, 302, Some("http://ad.example/"), b""),
            Outcome::Redirected(_)
        ));
        match judge(
            p,
            200,
            None,
            b"Microsoft Connect Test<script src=//ad.x/a.js></script>",
        ) {
            Outcome::Modified {
                injected_markup, ..
            } => assert!(injected_markup),
            _ => panic!(),
        }
        assert!(matches!(judge(&PROBES[3], 204, None, b""), Outcome::Clean));
    }
}
