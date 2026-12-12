//! HomeNet Guard 命令行版：与桌面版使用同一个检测引擎。
#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use hng_engine::context::Options;
use hng_engine::model::Severity;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Parser)]
#[command(
    name = "hng",
    version,
    about = "HomeNet Guard：家庭网络安全体检（本地运行，不上传任何数据）"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 对当前所在的家庭网络做一次体检
    Scan {
        /// 确认这是你自己的网络（必须）。不加此参数时会交互式询问。
        #[arg(long)]
        yes_this_is_my_network: bool,
        /// 深度体检：扫描全部 65535 个端口（约 15 分钟）
        #[arg(long)]
        deep: bool,
        /// 不访问任何外部网络（DNS 比对、HTTPS、HTTP 注入检测将标为未检测）
        #[arg(long)]
        no_internet: bool,
        /// 交互式输入 WiFi 密码以评估强度（只在内存中评估，不保存）
        #[arg(long)]
        wifi_password: bool,
        /// 路由器/光猫管理用户名（配合 --router-password-prompt 做登录检测）
        #[arg(long)]
        router_user: Option<String>,
        /// 交互式输入路由器/光猫管理密码（只在内存中使用，不保存、不记录）
        #[arg(long)]
        router_password_prompt: bool,
        /// 尝试少量“公开出厂默认口令”登录（会在路由器日志留下登录记录；默认关闭）
        #[arg(long)]
        try_default_router_password: bool,
        /// 导出 HTML 报告
        #[arg(long)]
        html: Option<PathBuf>,
        /// 导出 JSON 报告
        #[arg(long)]
        json: Option<PathBuf>,
        /// 本地数据目录（默认在用户目录下）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 只输出 JSON 到标准输出
        #[arg(long)]
        json_stdout: bool,
        /// 对紧急/重要项目额外打印分步修复教程
        #[arg(long)]
        guides: bool,
    },
    /// 彻底删除本软件在本机保存的所有数据
    Wipe {
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Wipe { data_dir } => {
            let st = hng_engine::store::Store::open(
                data_dir.unwrap_or_else(hng_engine::store::Store::default_dir),
            )?;
            st.wipe()?;
            println!("已删除本机保存的全部数据。");
        }
        Cmd::Scan {
            yes_this_is_my_network,
            deep,
            no_internet,
            wifi_password,
            router_user,
            router_password_prompt,
            try_default_router_password,
            html,
            json,
            data_dir,
            json_stdout,
            guides,
        } => {
            let mut confirmed = yes_this_is_my_network;
            if !confirmed {
                if !std::io::stdin().is_terminal() {
                    anyhow::bail!("请加上 --yes-this-is-my-network 确认这是你自己的网络");
                }
                eprintln!("本软件只用于检测你自己的家庭网络。会扫描本网段内的设备端口，并访问少量外部地址做劫持检测（不上传数据）。");
                eprint!("这是你自己的网络吗？输入 y 确认：");
                std::io::stderr().flush()?;
                let mut s = String::new();
                std::io::stdin().read_line(&mut s)?;
                confirmed = s.trim().eq_ignore_ascii_case("y");
            }
            if !confirmed {
                anyhow::bail!("未确认，已取消。");
            }
            let pw = if wifi_password {
                let p = rpassword::prompt_password("WiFi 密码（输入时不显示）：")?;
                Some(zeroize::Zeroizing::new(p))
            } else {
                None
            };
            let router_credentials = if router_password_prompt {
                let p = rpassword::prompt_password("路由器/光猫管理密码（输入时不显示）：")?;
                Some(hng_engine::context::RouterCredentials {
                    username: router_user.unwrap_or_else(|| "admin".into()),
                    password: zeroize::Zeroizing::new(p),
                })
            } else if router_user.is_some() {
                anyhow::bail!("提供了 --router-user 时请同时加 --router-password-prompt 输入密码");
            } else {
                None
            };
            let opts = Options {
                deep,
                allow_internet: !no_internet,
                confirmed_own_network: true,
                wifi_password: pw,
                router_credentials,
                try_default_router_password,
                ..Default::default()
            };
            let quiet = json_stdout;
            let progress: hng_engine::context::ProgressFn =
                Arc::new(move |stage: &str, pct: u8| {
                    if !quiet {
                        eprintln!("[{pct:>3}%] {stage}");
                    }
                });
            let report = hng_engine::scan::run(opts, Some(progress), data_dir).await?;
            if let Some(p) = &html {
                std::fs::write(p, hng_engine::report::to_html(&report))?;
            }
            if let Some(p) = &json {
                std::fs::write(p, hng_engine::report::to_json(&report))?;
            }
            if json_stdout {
                println!("{}", hng_engine::report::to_json(&report));
                return Ok(());
            }
            println!();
            println!(
                "体检得分：{} 分   紧急 {} · 重要 {} · 正常 {} · 未检测 {}",
                report.score,
                report.count(Severity::Red),
                report.count(Severity::Yellow),
                report.count(Severity::Green),
                report.count(Severity::Gray)
            );
            println!(
                "发现设备 {} 台，用时 {:.0} 秒，本软件对外联网 {} 次（仅用于检测）",
                report.devices.len(),
                report.duration_secs,
                report.netlog.len()
            );
            println!();
            for f in &report.findings {
                let tag = match f.severity {
                    Severity::Red => "【紧急】",
                    Severity::Yellow => "【重要】",
                    Severity::Green => "【正常】",
                    Severity::Gray => "【未检测】",
                };
                println!("{tag} {}  ({})", f.title, f.rule_id);
                if matches!(f.severity, Severity::Red | Severity::Yellow) {
                    if !f.what.is_empty() {
                        println!("    发生了什么：{}", f.what);
                    }
                    if !f.fix.is_empty() {
                        println!("    怎么修：{}", f.fix);
                    }
                    if let Some(g) = f.guide.as_ref().filter(|_| guides) {
                        println!("    分步教程：{}（适用：{}）", g.title, g.applies_to);
                        for (i, st) in g.steps.iter().enumerate() {
                            println!("      {}. {}", i + 1, st.text);
                            if let Some(n) = &st.note {
                                println!("         注意：{n}");
                            }
                        }
                        if !g.verified {
                            println!("      （{}）", g.source_note);
                        }
                    }
                }
            }
            if !guides
                && report.findings.iter().any(|f| {
                    f.guide.is_some() && matches!(f.severity, Severity::Red | Severity::Yellow)
                })
            {
                println!("\n提示：加上 --guides 可查看每个问题的分步修复教程。");
            }
            if let Some(p) = html {
                println!("\nHTML 报告已保存：{}", p.display());
            }
        }
    }
    Ok(())
}
