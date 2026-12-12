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
    /// 一键修复：列出可修复项、逐项确认后修复、或从备份回滚
    Fix {
        /// 体检报告 JSON（由 `hng scan --json` 导出）；--list / --apply 需要
        #[arg(long)]
        report: Option<PathBuf>,
        /// 列出报告中可以修复的项（含不支持自动修复的项及原因）
        #[arg(long)]
        list: bool,
        /// 要修复的项，逗号分隔，例如 local-dns-auto,router-upnp-off（每项都会单独询问确认）
        #[arg(long, value_delimiter = ',')]
        apply: Vec<String>,
        /// 从备份一键回滚（备份编号在修复完成时显示）
        #[arg(long)]
        rollback: Option<String>,
        /// 列出本机保存的修复备份
        #[arg(long)]
        backups: bool,
        /// 路由器管理用户名（配合 --router-password-prompt）
        #[arg(long)]
        router_user: Option<String>,
        /// 交互式输入路由器管理密码（只在内存中使用，不保存、不记录）
        #[arg(long)]
        router_password_prompt: bool,
        /// 修复后自检不访问外网（只检查网关与 DNS，不做 HTTPS 握手）
        #[arg(long)]
        no_internet: bool,
        /// 本地数据目录（备份保存在这里，默认在用户目录下）
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// 把修复/回滚结果写成 JSON 文件
        #[arg(long)]
        json_out: Option<PathBuf>,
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
        Cmd::Fix {
            report,
            list,
            apply,
            rollback,
            backups,
            router_user,
            router_password_prompt,
            no_internet,
            data_dir,
            json_out,
        } => {
            let opts = hng_engine::remedy::FixOptions {
                allow_internet: !no_internet,
                store_dir: data_dir,
            };
            if router_user.is_some() && !router_password_prompt {
                anyhow::bail!("提供了 --router-user 时请同时加 --router-password-prompt 输入密码");
            }
            if backups {
                return fix_list_backups(&opts);
            }
            if let Some(id) = rollback {
                return fix_rollback(&id, router_user, router_password_prompt, &opts, json_out)
                    .await;
            }
            let Some(rp) = report else {
                anyhow::bail!("请用 --report 指定体检报告 JSON（hng scan --json r.json 导出）");
            };
            let text = std::fs::read_to_string(&rp)?;
            let report: hng_engine::model::Report = serde_json::from_str(&text)
                .map_err(|e| anyhow::anyhow!("无法解析体检报告：{e}"))?;
            if list || apply.is_empty() {
                fix_list(&report);
                return Ok(());
            }
            fix_apply(
                &report,
                &apply,
                router_user,
                router_password_prompt,
                &opts,
                json_out,
            )
            .await?;
        }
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

// --------------------------------------------------------------------------- 一键修复

fn ask_yes(prompt: &str) -> anyhow::Result<bool> {
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().eq_ignore_ascii_case("y"))
}

fn print_action(a: &hng_engine::remedy::FixAction) {
    println!("[{}] {}", a.id, a.title);
    for c in &a.changes {
        println!("    会改什么：{c}");
    }
    for s in &a.side_effects {
        println!("    可能的影响：{s}");
    }
    let req = match a.requires {
        hng_engine::remedy::Requirement::Admin => "需要本机管理员权限",
        hng_engine::remedy::Requirement::RouterLogin => "需要路由器管理密码",
        hng_engine::remedy::Requirement::None => "无",
    };
    println!("    条件：{req}");
    if !a.supported {
        println!(
            "    不支持自动修复：{}",
            a.unsupported_reason.clone().unwrap_or_default()
        );
    } else if let Some(n) = a.unverified_note() {
        println!("    注意：{n}");
    }
}

fn fix_list(report: &hng_engine::model::Report) {
    let plan = hng_engine::remedy::plan(report);
    if plan.is_empty() {
        println!("这份报告里没有可以一键修复的项。");
        return;
    }
    let ok = plan.iter().filter(|a| a.supported).count();
    println!(
        "共 {} 个修复项，其中 {ok} 个支持一键修复（其余请按报告中的“怎么修”手动处理）：\n",
        plan.len()
    );
    for a in &plan {
        print_action(a);
        println!();
    }
    if ok > 0 {
        println!("修复：hng fix --report <报告.json> --apply <编号>[,<编号>]");
    }
}

fn prompt_router_creds(
    user: Option<String>,
) -> anyhow::Result<hng_engine::context::RouterCredentials> {
    let p = rpassword::prompt_password("路由器管理密码（输入时不显示）：")?;
    Ok(hng_engine::context::RouterCredentials {
        username: user.unwrap_or_else(|| "admin".into()),
        password: zeroize::Zeroizing::new(p),
    })
}

fn cli_progress() -> hng_engine::context::ProgressFn {
    Arc::new(|stage: &str, pct: u8| eprintln!("[{pct:>3}%] {stage}"))
}

fn status_label(s: hng_engine::remedy::ItemStatus) -> &'static str {
    match s {
        hng_engine::remedy::ItemStatus::Applied => "已修复",
        hng_engine::remedy::ItemStatus::RolledBack => "已自动还原",
        hng_engine::remedy::ItemStatus::Failed => "失败",
        hng_engine::remedy::ItemStatus::Skipped => "未执行",
    }
}

async fn fix_apply(
    report: &hng_engine::model::Report,
    ids: &[String],
    router_user: Option<String>,
    router_password_prompt: bool,
    opts: &hng_engine::remedy::FixOptions,
    json_out: Option<PathBuf>,
) -> anyhow::Result<()> {
    use hng_engine::remedy::{Confirmations, FixInputs};
    let plan = hng_engine::remedy::plan(report);
    let mut selected = vec![];
    for id in ids.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let Some(a) = plan.iter().find(|a| a.id == id) else {
            anyhow::bail!("修复项 {id} 不在这份报告的修复计划里（用 --list 查看）");
        };
        if !a.supported {
            anyhow::bail!(
                "“{}”暂不支持自动修复：{}",
                a.title,
                a.unsupported_reason.clone().unwrap_or_default()
            );
        }
        if !selected
            .iter()
            .any(|s: &&hng_engine::remedy::FixAction| s.id == a.id)
        {
            selected.push(a);
        }
    }
    eprintln!("将逐项询问。只会修改你确认的项，修改前会自动加密备份，每项修改后都会自检网络，失败会立即还原并停止。\n");
    let mut conf = Confirmations::default();
    for a in &selected {
        print_action(a);
        if ask_yes("确认修复这一项吗？输入 y 确认，其他键跳过：")? {
            conf.confirmed_ids.push(a.id.clone());
        }
        println!();
    }
    let chosen: Vec<String> = conf.confirmed_ids.clone();
    if chosen.is_empty() {
        anyhow::bail!("没有确认任何修复项，未做任何修改。");
    }
    let unverified: Vec<&str> = selected
        .iter()
        .filter(|a| chosen.contains(&a.id))
        .filter_map(|a| a.unverified_note())
        .collect();
    if !unverified.is_empty() {
        let mut notes = unverified.clone();
        notes.dedup();
        for n in notes {
            eprintln!("注意：{n}");
        }
        conf.unverified_acknowledged = ask_yes("我已了解上述风险，仍要继续？输入 y 继续：")?;
        if !conf.unverified_acknowledged {
            anyhow::bail!("未确认风险，未做任何修改。");
        }
    }
    let needs_router = selected
        .iter()
        .any(|a| chosen.contains(&a.id) && a.kind.is_router());
    let router_credentials = if needs_router {
        if !router_password_prompt {
            anyhow::bail!("修复路由器需要加 --router-password-prompt 输入管理密码");
        }
        Some(prompt_router_creds(router_user)?)
    } else {
        None
    };
    let inputs = FixInputs {
        router_credentials,
        new_admin_password: None,
    };
    let r = hng_engine::remedy::apply(report, &chosen, inputs, &conf, opts, Some(cli_progress()))
        .await?;
    println!();
    for it in &r.items {
        println!(
            "【{}】{}{}",
            status_label(it.status),
            it.title,
            it.reason
                .as_deref()
                .map(|s| format!("：{s}"))
                .unwrap_or_default()
        );
    }
    if !r.after.is_empty() {
        println!("\n修复前 → 修复后：");
        for f in &r.before {
            let after = r
                .after
                .iter()
                .find(|a| a.rule_id == f.rule_id)
                .map(|a| format!("{}「{}」", a.severity.label(), a.title))
                .unwrap_or_else(|| "（未复查）".into());
            println!(
                "  {}：{}「{}」 → {after}",
                f.rule_id,
                f.severity.label(),
                f.title
            );
        }
    }
    if let Some(p) = &r.new_admin_password {
        println!(
            "\n新的路由器管理密码（只显示这一次，请立即保存到密码管理器）：{}",
            p.as_str()
        );
    }
    println!("\n{}", r.message);
    let any_applied = r
        .items
        .iter()
        .any(|i| i.status == hng_engine::remedy::ItemStatus::Applied);
    if let (Some(id), true) = (&r.backup_id, any_applied) {
        println!("撤销修复：hng fix --rollback {id}");
    }
    if let Some(p) = json_out {
        let mut v = serde_json::to_value(&r)?;
        if let Some(o) = v.as_object_mut() {
            o.remove("new_admin_password"); // 新密码绝不写盘
        }
        std::fs::write(p, serde_json::to_string_pretty(&v)?)?;
    }
    Ok(())
}

async fn fix_rollback(
    id: &str,
    router_user: Option<String>,
    router_password_prompt: bool,
    opts: &hng_engine::remedy::FixOptions,
    json_out: Option<PathBuf>,
) -> anyhow::Result<()> {
    let creds = if router_password_prompt {
        Some(prompt_router_creds(router_user)?)
    } else {
        None
    };
    let r = hng_engine::remedy::rollback(id, creds, opts, Some(cli_progress())).await?;
    for it in &r.items {
        let label = match it.status {
            hng_engine::remedy::ItemStatus::RolledBack => "已撤销",
            s => status_label(s),
        };
        println!(
            "【{label}】{}{}",
            it.title,
            it.reason
                .as_deref()
                .map(|s| format!("：{s}"))
                .unwrap_or_default()
        );
    }
    println!("{}", r.message);
    if let Some(p) = json_out {
        std::fs::write(p, serde_json::to_string_pretty(&r)?)?;
    }
    Ok(())
}

fn fix_list_backups(opts: &hng_engine::remedy::FixOptions) -> anyhow::Result<()> {
    let v = hng_engine::remedy::list_backups(opts);
    if v.is_empty() {
        println!("本机没有修复备份。");
    }
    for b in v {
        println!(
            "{}  {}  已修改：{}{}",
            b.id,
            b.created_at,
            if b.applied.is_empty() {
                "无".to_string()
            } else {
                b.applied.join("、")
            },
            b.rolled_back_at
                .map(|t| format!("（已于 {t} 回滚）"))
                .unwrap_or_default()
        );
    }
    Ok(())
}
