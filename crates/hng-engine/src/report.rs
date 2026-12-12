//! 体检报告导出：自包含 HTML（可在浏览器中“打印 → 另存为 PDF”）与 JSON。
//! 报告中出现的所有设备返回内容都经过 HTML 转义（外部设备可能故意返回恶意脚本）。

use crate::model::{Report, Severity};

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

fn color(s: Severity) -> &'static str {
    match s {
        Severity::Red => "#c62828",
        Severity::Yellow => "#b26a00",
        Severity::Green => "#2e7d32",
        Severity::Gray => "#616161",
    }
}

pub fn to_json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_default()
}

pub fn to_html(r: &Report) -> String {
    let mut h = String::new();
    let verdict = if r.count(Severity::Red) > 0 {
        "发现需要立刻处理的问题"
    } else if r.count(Severity::Yellow) > 0 {
        "没有发现入侵迹象，但有需要改进的地方"
    } else {
        "本次检测范围内未发现问题"
    };
    let score_color = if r.score < 60 {
        "#c62828"
    } else if r.score < 85 {
        "#b26a00"
    } else {
        "#2e7d32"
    };
    h.push_str("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
    h.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">");
    h.push_str("<title>家庭网络体检报告</title><style>");
    h.push_str(CSS);
    h.push_str("</style></head><body><main>");
    h.push_str(&format!(
        "<header><div class=score style=\"border-color:{score_color};color:{score_color}\">{}<small>分</small></div><div><h1>家庭网络体检报告</h1><p class=verdict>{}</p><p class=meta>{} · 用时 {:.0} 秒 · {}体检 · HomeNet Guard {}</p></div></header>",
        r.score,
        verdict,
        esc(&r.started_at),
        r.duration_secs,
        if r.deep_scan { "深度" } else { "常规" },
        esc(&r.tool_version)
    ));
    h.push_str(&format!(
        "<section class=counts><span style=\"background:#c62828\">紧急 {}</span><span style=\"background:#b26a00\">重要 {}</span><span style=\"background:#2e7d32\">正常 {}</span><span style=\"background:#616161\">未检测 {}</span></section>",
        r.count(Severity::Red),
        r.count(Severity::Yellow),
        r.count(Severity::Green),
        r.count(Severity::Gray)
    ));
    if r.count(Severity::Gray) > 0 {
        h.push_str(&format!("<p class=note>有 {} 项因权限或环境限制未能检测，未检测不代表安全，详见下方灰色项目。</p>", r.count(Severity::Gray)));
    }

    // 网络概况
    let n = &r.network;
    h.push_str("<h2>网络概况</h2><table class=kv>");
    let rows = [
        ("网卡", n.interface.clone()),
        (
            "本机地址",
            n.local_ip.map(|i| i.to_string()).unwrap_or_default(),
        ),
        ("网段", n.subnet.clone().unwrap_or_default()),
        (
            "网关",
            format!(
                "{} {}",
                n.gateway_ip.map(|i| i.to_string()).unwrap_or_default(),
                n.gateway_mac.clone().unwrap_or_default()
            ),
        ),
        (
            "DNS 服务器",
            n.dns_servers
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join("，"),
        ),
        (
            "外网地址",
            match (n.wan_ip, n.cgnat) {
                (Some(ip), Some(true)) => format!("{ip}（运营商内部地址）"),
                (Some(ip), _) => ip.to_string(),
                _ => "未知".into(),
            },
        ),
        (
            "公网 IPv6",
            if n.has_global_ipv6 {
                "有".into()
            } else {
                "无".into()
            },
        ),
    ];
    for (k, v) in rows {
        h.push_str(&format!("<tr><th>{}</th><td>{}</td></tr>", k, esc(&v)));
    }
    h.push_str("</table>");

    // 问题与检测结果
    h.push_str("<h2>检测结果</h2>");
    for f in &r.findings {
        h.push_str(&format!(
            "<article class=f style=\"border-left-color:{}\"><div class=ft><span class=badge style=\"background:{}\">{}</span><b>{}</b><span class=mod>{}</span></div>",
            color(f.severity),
            color(f.severity),
            f.severity.label(),
            esc(&f.title),
            f.module.label()
        ));
        if !f.what.is_empty() {
            h.push_str(&format!("<p><b>发生了什么：</b>{}</p>", esc(&f.what)));
        }
        if !f.risk.is_empty() {
            let label = match f.severity {
                Severity::Red | Severity::Yellow => "有什么风险：",
                Severity::Gray => "影响：",
                Severity::Green => "说明：",
            };
            h.push_str(&format!("<p><b>{label}</b>{}</p>", esc(&f.risk)));
        }
        if !f.fix.is_empty() {
            h.push_str(&format!("<p><b>怎么修：</b>{}</p>", esc(&f.fix)));
        } else if f.guide.is_some() {
            h.push_str("<p><b>怎么修：</b></p>");
        }
        if let Some(g) = &f.guide {
            h.push_str(&guide_html(g));
        }
        if !f.evidence.is_empty() {
            h.push_str(&format!(
                "<details><summary>技术细节（规则 {}，证据强度 {:?}）</summary><ul>",
                esc(&f.rule_id),
                f.strength
            ));
            for e in &f.evidence {
                h.push_str(&format!("<li>{}</li>", esc(e)));
            }
            h.push_str("</ul></details>");
        }
        h.push_str("</article>");
    }

    // 设备清单
    h.push_str(&format!("<h2>设备清单（{} 台）</h2><table class=dev><tr><th>地址</th><th>类型</th><th>名称/厂商</th><th>MAC</th><th>开放端口</th></tr>", r.devices.len()));
    for d in &r.devices {
        let mut tags = vec![];
        if d.is_gateway {
            tags.push("网关");
        }
        if d.is_self {
            tags.push("本机");
        }
        if d.is_new {
            tags.push("新设备");
        }
        let kind = if d.confidence < 60 && !d.is_self {
            format!("可能是{}", d.kind.label())
        } else {
            d.kind.label().to_string()
        };
        let ports = d
            .open_ports
            .iter()
            .map(|p| format!("{}/{}", p.port, p.service))
            .collect::<Vec<_>>()
            .join(" ");
        h.push_str(&format!(
            "<tr><td>{}{}</td><td>{}</td><td>{}{}</td><td>{}{}</td><td class=ports>{}</td></tr>",
            esc(&d.ip.to_string()),
            if tags.is_empty() {
                String::new()
            } else {
                format!(" <em>{}</em>", tags.join("·"))
            },
            esc(&kind),
            esc(&d.display_name()),
            if d.hostnames.is_empty() {
                String::new()
            } else {
                format!("<br><small>{}</small>", esc(&d.hostnames.join("，")))
            },
            esc(&d.mac.clone().unwrap_or_default()),
            if d.random_mac {
                "<br><small>随机MAC</small>"
            } else {
                ""
            },
            esc(&ports)
        ));
    }
    h.push_str("</table>");

    h.push_str("<h2>本产品检测不了的范围</h2><ul class=oos>");
    for s in &r.out_of_scope {
        h.push_str(&format!("<li>{}</li>", esc(s)));
    }
    h.push_str("</ul><p class=note>“全部绿色”只代表在以上检测项目和检测时刻没有发现问题，不等于绝对安全。</p>");

    h.push_str(&format!("<h2>本软件联网记录（{} 次）</h2><p class=note>本次体检中本软件访问的所有外部地址，均只用于检测，没有上传任何数据。</p><table class=dev><tr><th>时间</th><th>目的地</th><th>用途</th><th>发送/接收字节</th></tr>", r.netlog.len()));
    for e in &r.netlog {
        h.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}/{}</td></tr>",
            esc(&e.time),
            esc(&e.destination),
            esc(&e.purpose),
            e.bytes_sent,
            e.bytes_received
        ));
    }
    h.push_str("</table><footer>报告由 HomeNet Guard 在本机生成，未上传至任何服务器。</footer></main></body></html>");
    h
}

/// 分步教程：有序列表，全部文字经过转义。
fn guide_html(g: &crate::remedy::guides::Guide) -> String {
    let mut h = format!(
        "<div class=guide><p class=gt><b>分步教程：{}</b><span class=ga>适用：{}</span></p><ol>",
        esc(&g.title),
        esc(&g.applies_to)
    );
    for st in &g.steps {
        h.push_str(&format!("<li>{}", esc(&st.text)));
        if let Some(n) = &st.note {
            h.push_str(&format!("<br><small>{}</small>", esc(n)));
        }
        h.push_str("</li>");
    }
    h.push_str(&format!(
        "</ol><p class=gs>{}{}</p></div>",
        if g.verified {
            ""
        } else {
            "未经官方文档逐条核实。"
        },
        esc(&g.source_note)
    ));
    h
}

const CSS: &str = r#"
body{font-family:-apple-system,"Microsoft YaHei","PingFang SC","Noto Sans CJK SC",sans-serif;background:#f5f6f8;color:#1f2329;margin:0}
main{max-width:960px;margin:0 auto;padding:24px}
header{display:flex;gap:20px;align-items:center;background:#fff;border-radius:12px;padding:20px}
.score{width:96px;height:96px;border:6px solid;border-radius:50%;display:flex;align-items:center;justify-content:center;font-size:36px;font-weight:700;flex-shrink:0}
.score small{font-size:14px;margin-left:2px}
h1{margin:0 0 6px;font-size:24px}.verdict{font-size:17px;margin:0 0 4px}.meta{color:#646a73;font-size:13px;margin:0}
h2{font-size:18px;margin:28px 0 10px}
.counts{display:flex;gap:8px;margin:14px 0}.counts span{color:#fff;border-radius:6px;padding:4px 12px;font-size:14px}
.note{color:#646a73;font-size:13px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:8px;overflow:hidden;font-size:13px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid #eef0f3;vertical-align:top}
.kv th{width:110px;color:#646a73;font-weight:400}
.dev th{background:#fafbfc}.ports{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
td em{font-style:normal;color:#3370ff;font-size:12px}
.f{background:#fff;border-radius:8px;border-left:5px solid;padding:12px 16px;margin:10px 0}
.f p{margin:6px 0;font-size:14px;line-height:1.6}
.ft{display:flex;gap:8px;align-items:center}.ft b{font-size:15px}
.badge{color:#fff;font-size:12px;border-radius:4px;padding:1px 6px;flex-shrink:0}
.mod{margin-left:auto;color:#8f959e;font-size:12px;flex-shrink:0}
details{font-size:12px;color:#4e5969;margin-top:6px}details li{word-break:break-all;margin:2px 0}
.guide{background:#f7f9fa;border-radius:6px;padding:8px 12px;margin:6px 0}.guide .gt{margin:0 0 4px}.ga{display:block;color:#646a73;font-size:12px}
.guide ol{margin:4px 0;padding-left:22px;font-size:14px;line-height:1.6}.guide li{margin:3px 0}.guide small{color:#646a73}.gs{color:#8f959e;font-size:12px!important;margin:4px 0 0!important}
.oos li{font-size:14px;margin:4px 0}
footer{color:#8f959e;font-size:12px;text-align:center;margin:30px 0}
@media print{body{background:#fff}details{display:block}details>summary{display:none}.f,header,table{break-inside:avoid}}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guide_text_is_escaped() {
        use crate::remedy::guides::{Guide, GuideStep};
        let g = Guide {
            title: "<b>t</b>".into(),
            steps: vec![
                GuideStep {
                    text: "<script>alert(1)</script>".into(),
                    note: Some("a&b".into()),
                },
                GuideStep {
                    text: "第二步".into(),
                    note: None,
                },
            ],
            applies_to: "\"x\"".into(),
            source_note: "'s'".into(),
            verified: false,
        };
        let h = guide_html(&g);
        assert!(!h.contains("<script>"));
        assert!(!h.contains("<b>t</b>"));
        assert!(h.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(h.contains("a&amp;b") && h.contains("&quot;x&quot;") && h.contains("&#39;s&#39;"));
        assert_eq!(h.matches("<li>").count(), 2);
        assert!(h.contains("<ol>"));
    }

    use crate::model::*;

    /// 用 `next()` 提供的字符串填满报告里所有设备可控的文本字段。
    fn build(next: &mut dyn FnMut() -> String) -> Report {
        let mut d = Device::new("192.168.1.9".parse().unwrap());
        d.mac = Some(next());
        d.vendor = Some(next());
        d.model = Some(next());
        d.hostnames = vec![next(), next()];
        d.clues = vec![next()];
        d.open_ports.push(OpenPort {
            port: 80,
            proto: "tcp".into(),
            service: next(),
            banner: Some(next()),
            tags: vec![next()],
            detail: Some(next()),
        });
        let mut f = Finding::new("HOSTILE", Module::Exposure, Severity::Red, next())
            .what(next())
            .risk(next())
            .fix(next())
            .evidence(next());
        f.guide = Some(crate::remedy::guides::Guide {
            title: next(),
            steps: vec![crate::remedy::guides::GuideStep {
                text: next(),
                note: Some(next()),
            }],
            applies_to: next(),
            source_note: next(),
            verified: false,
        });
        Report {
            tool_version: next(),
            started_at: next(),
            finished_at: next(),
            duration_secs: 1.0,
            deep_scan: false,
            score: 50,
            network: NetworkSummary {
                interface: next(),
                local_ip: None,
                local_mac: Some(next()),
                subnet: Some(next()),
                gateway_ip: None,
                gateway_mac: Some(next()),
                dns_servers: vec![],
                has_global_ipv6: false,
                wan_ip: None,
                cgnat: None,
            },
            devices: vec![d],
            findings: vec![f],
            netlog: vec![NetLogEntry {
                time: next(),
                destination: next(),
                purpose: next(),
                bytes_sent: 0,
                bytes_received: 0,
            }],
            out_of_scope: vec![next()],
        }
    }

    fn structure(h: &str) -> [usize; 4] {
        ['<', '>', '"', '\''].map(|c| h.matches(c).count())
    }

    proptest::proptest! {
        /// 设备可控的字符串无论是什么，都不能改变 HTML 的结构：与全部填 "x" 的基线相比，
        /// `< > " '` 的个数完全相同（多一个就意味着可以插入标签或截断属性），也不会出现 `<script`。
        #[test]
        fn hostile_strings_cannot_change_html_structure(
            strings in proptest::collection::vec(
                proptest::string::string_regex("[<>\"'&a-z /=;:()\\-]{0,24}|<script>alert(1)</script>|\"><img src=x onerror=alert(1)>|</textarea><svg/onload=1>").unwrap(),
                1..40,
            )
        ) {
            let mut it = strings.iter().map(|s| format!("x{s}")).cycle();
            let hostile = to_html(&build(&mut || it.next().unwrap()));
            let baseline = to_html(&build(&mut || "x".to_string()));
            proptest::prop_assert_eq!(structure(&hostile), structure(&baseline));
            proptest::prop_assert!(!hostile.to_ascii_lowercase().contains("<script"));
            proptest::prop_assert!(!hostile.to_ascii_lowercase().contains("<img"));
            proptest::prop_assert!(!hostile.to_ascii_lowercase().contains("<svg"));
        }
    }

    #[test]
    fn escaping() {
        assert_eq!(
            esc("<script>alert('x')</script>&"),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt;&amp;"
        );
    }
}
