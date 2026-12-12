//! 模块 2b：路由器/光猫“登录检测”。
//!
//! 只在用户提供了管理凭据、或显式勾选“尝试出厂默认口令”时才运行；只检测用户自己的
//! 网关或其上游光猫（均已通过 `Scope::check`）。全程**只读**：不改设置、不重启。
//! 口令只在内存中以 `Zeroizing` 持有，绝不写盘、绝不进日志、绝不出现在报告/证据里。

pub mod adapter;
pub mod crypto;
pub mod defaults;
pub mod fiberhome;
pub mod huawei;
pub mod model;
pub mod rules;
pub mod tplink;
pub mod web;
pub mod xiaomi;
pub mod zte;

pub use crate::context::RouterCredentials;

use adapter::{Adapter, AdapterError, Fingerprint};
use defaults::Credential;
use model::RouterConfig;

use crate::context::Context;
use crate::gateway::Brand;
use crate::model::{Device, DeviceKind, Finding, Module, Severity, Strength};
use std::net::IpAddr;
use std::time::Duration;
use zeroize::Zeroizing;

/// 可用适配器的标识（固定集合，便于按指纹分发）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdapterId {
    Xiaomi,
    TpLink,
    Zte,
    Huawei,
    Fiberhome,
}

impl AdapterId {
    fn all() -> [AdapterId; 5] {
        [
            AdapterId::Xiaomi,
            AdapterId::TpLink,
            AdapterId::Zte,
            AdapterId::Huawei,
            AdapterId::Fiberhome,
        ]
    }

    /// 适配器展示名。
    pub fn name(self) -> &'static str {
        match self {
            AdapterId::Xiaomi => xiaomi::XiaomiAdapter.name(),
            AdapterId::TpLink => tplink::TpLinkAdapter.name(),
            AdapterId::Zte => zte::ZteAdapter.name(),
            AdapterId::Huawei => huawei::HuaweiAdapter.name(),
            AdapterId::Fiberhome => fiberhome::FiberhomeAdapter.name(),
        }
    }

    fn brand(self) -> Brand {
        match self {
            AdapterId::Xiaomi => Brand::Xiaomi,
            AdapterId::TpLink => Brand::TpLink,
            AdapterId::Zte => Brand::Zte,
            AdapterId::Huawei => Brand::Huawei,
            AdapterId::Fiberhome => Brand::Fiberhome,
        }
    }

    fn confidence(self, fp: &Fingerprint) -> u8 {
        match self {
            AdapterId::Xiaomi => xiaomi::XiaomiAdapter.matches(fp),
            AdapterId::TpLink => tplink::TpLinkAdapter.matches(fp),
            AdapterId::Zte => zte::ZteAdapter.matches(fp),
            AdapterId::Huawei => huawei::HuaweiAdapter.matches(fp),
            AdapterId::Fiberhome => fiberhome::FiberhomeAdapter.matches(fp),
        }
    }

    fn supports_login(self) -> bool {
        match self {
            AdapterId::Xiaomi => xiaomi::XiaomiAdapter.supports_login(),
            AdapterId::TpLink => tplink::TpLinkAdapter.supports_login(),
            AdapterId::Zte => zte::ZteAdapter.supports_login(),
            AdapterId::Huawei => huawei::HuaweiAdapter.supports_login(),
            AdapterId::Fiberhome => fiberhome::FiberhomeAdapter.supports_login(),
        }
    }

    fn verified(self) -> bool {
        false
    }
}

/// 按指纹挑选最匹配的适配器（置信度 > 0 才算命中）。
pub fn select(fp: &Fingerprint) -> Option<(AdapterId, u8)> {
    AdapterId::all()
        .into_iter()
        .map(|a| (a, a.confidence(fp)))
        .filter(|(_, c)| *c > 0)
        .max_by_key(|(_, c)| *c)
}

/// 给不登录（无凭据）时的 GW-LOGIN 灰色结论用的提示：命中品牌的适配器名与是否支持登录。
pub fn adapter_hint(brand: Brand) -> Option<(&'static str, bool)> {
    AdapterId::all()
        .into_iter()
        .find(|a| a.brand() == brand)
        .map(|a| (a.name(), a.supports_login()))
}

/// 一次登录尝试的凭据（口令以 `Zeroizing` 持有）。
struct Attempt {
    username: String,
    password: Zeroizing<String>,
    /// 给报告看的说明（出厂默认口令时只写账号名/用途，绝不写口令）。
    label: Option<String>,
    is_default: bool,
}

/// 一次登录检测的结果（不含任何口令）。
struct AuditOutcome {
    logged_in: bool,
    config: RouterConfig,
    /// 成功登录用的若是出厂默认口令，这里是其说明（账号名）。
    matched_default: Option<String>,
    /// 尝试过但全部失败。
    all_failed: bool,
    /// 尝试次数。
    tried: usize,
    note: Option<String>,
}

fn cred_to_attempt(c: &Credential) -> Attempt {
    Attempt {
        username: c.username.to_string(),
        password: Zeroizing::new(c.password.to_string()),
        label: Some(c.label.to_string()),
        is_default: true,
    }
}

/// 构造本次要尝试的凭据序列：用户凭据在前（无延时），随后才是默认口令（如已勾选）。
fn build_attempts(ctx: &Context, brand: Brand, is_ont: bool) -> Vec<Attempt> {
    let mut v = vec![];
    if let Some(rc) = &ctx.opts.router_credentials {
        v.push(Attempt {
            username: rc.username.clone(),
            password: Zeroizing::new(rc.password.to_string()),
            label: None,
            is_default: false,
        });
    }
    if ctx.opts.try_default_router_password {
        for c in defaults::common_admin_defaults(brand) {
            v.push(cred_to_attempt(&c));
        }
        if is_ont {
            for c in defaults::ont_super_admin_defaults() {
                v.push(cred_to_attempt(&c));
            }
        }
    }
    v
}

/// 通用：对某个具体适配器依次尝试凭据，成功即读配置并退出登录。
async fn run_attempts<A: Adapter>(adapter: &A, addr: IpAddr, attempts: &[Attempt]) -> AuditOutcome {
    let mut outcome = AuditOutcome {
        logged_in: false,
        config: RouterConfig::default(),
        matched_default: None,
        all_failed: false,
        tried: 0,
        note: None,
    };
    if !adapter.supports_login() {
        outcome.note = Some("该型号登录检测尚未适配".into());
        return outcome;
    }
    let mut first_default_done = false;
    for a in attempts {
        // 默认口令之间至少间隔 2 秒，避免给设备造成压力、也更像人工操作。
        if a.is_default {
            if first_default_done {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            first_default_done = true;
        }
        outcome.tried += 1;
        match adapter.login(addr, &a.username, &a.password).await {
            Ok(session) => {
                outcome.logged_in = true;
                if a.is_default {
                    outcome.matched_default = a.label.clone();
                }
                outcome.config = adapter.read_config(addr, &session).await;
                adapter.logout(addr, &session).await;
                return outcome;
            }
            Err(AdapterError::NotAdapted) => {
                outcome.note = Some("该型号登录检测尚未适配".into());
                return outcome;
            }
            Err(AdapterError::BadCredentials) => continue,
            Err(e) => {
                // 连接/协议错误：记下来继续试下一组。
                outcome.note = Some(format!("登录过程出错：{e}"));
                continue;
            }
        }
    }
    outcome.all_failed = true;
    outcome
}

/// 按选中的适配器分发（各适配器 Session 类型不同，用 match 分发而非 trait 对象）。
async fn dispatch(id: AdapterId, addr: IpAddr, attempts: &[Attempt]) -> AuditOutcome {
    match id {
        AdapterId::Xiaomi => run_attempts(&xiaomi::XiaomiAdapter, addr, attempts).await,
        AdapterId::TpLink => run_attempts(&tplink::TpLinkAdapter, addr, attempts).await,
        AdapterId::Zte => run_attempts(&zte::ZteAdapter, addr, attempts).await,
        AdapterId::Huawei => run_attempts(&huawei::HuaweiAdapter, addr, attempts).await,
        AdapterId::Fiberhome => run_attempts(&fiberhome::FiberhomeAdapter, addr, attempts).await,
    }
}

/// 登录检测入口。只应在（有用户凭据 或 勾选了默认口令尝试）时调用。
/// 返回的 findings 包含 GW-LOGIN 的替换结论与 RT-*；调用方应据此移除旧的 GW-LOGIN。
pub async fn audit(
    ctx: &Context,
    gateway: Option<&Device>,
    upstream: Option<&Device>,
    upnp_model: Option<&str>,
    wan_public: Option<bool>,
) -> Vec<Finding> {
    // 选择目标设备：优先用能被某个适配器识别的那台（网关或上游光猫）。
    let mut target: Option<(&Device, AdapterId, u8, Fingerprint)> = None;
    for d in [gateway, upstream].into_iter().flatten() {
        let fp = Fingerprint::from_device(d, upnp_model);
        if let Some((id, c)) = select(&fp) {
            let better = target.as_ref().map(|(_, _, bc, _)| c > *bc).unwrap_or(true);
            if better {
                target = Some((d, id, c, fp));
            }
        }
    }

    let Some((dev, id, _conf, _fp)) = target else {
        return vec![gw_login_unidentified()];
    };

    // 安全边界：绝不对不在范围内的地址发起登录。
    if ctx.scope.check(dev.ip).is_err() {
        return vec![gw_login_unidentified()];
    }

    let is_ont = dev.kind == DeviceKind::Ont;
    let brand = id.brand();

    // 指纹-only 适配器：如实说明尚未适配。
    if !id.supports_login() {
        return vec![gw_login_fingerprint_only(id, dev)];
    }

    let attempts = build_attempts(ctx, brand, is_ont);
    if attempts.is_empty() {
        return vec![gw_login_unidentified()];
    }

    let outcome = dispatch(id, dev.ip, &attempts).await;
    build_findings(id, dev, &outcome, wan_public)
}

fn build_findings(
    id: AdapterId,
    dev: &Device,
    outcome: &AuditOutcome,
    wan_public: Option<bool>,
) -> Vec<Finding> {
    let mut out = vec![];
    let verified = id.verified();

    if outcome.logged_in {
        // RT-PW：若是默认口令登录成功 → 弱口令风险。
        if let Some(label) = &outcome.matched_default {
            let remote_on = outcome
                .config
                .remote_mgmt
                .as_ref()
                .and_then(|r| r.any_enabled())
                == Some(true);
            let sev = if remote_on {
                Severity::Red
            } else {
                Severity::Yellow
            };
            let mut f = Finding::new(
                "RT-PW",
                Module::Gateway,
                sev,
                "用公开的默认口令就能登录你的路由器/光猫",
            )
            .strength(if remote_on { Strength::Strong } else { Strength::Medium })
            .what(format!("本软件用“{label}”成功登录了设备——说明管理口令还是公开可查的默认值。"))
            .risk(if remote_on {
                "同时还开着远程管理，互联网上的人可以用同样的默认口令直接登录并完全控制你的网络，风险极高。"
            } else {
                "任何到过你家、或蹭到你 WiFi 的人，都能用这个公开默认口令登录设备、篡改设置。"
            })
            .fix("立即登录设备，把管理密码改成只有你知道的强密码（光猫普通用户与超级管理员都要改）。");
            if !verified {
                f = f.evidence("适配器依据公开开源实现编写，尚未在真机上验证".to_string());
            }
            out.push(f);
        }

        if outcome.config.has_any() {
            // 成功读到配置：GW-LOGIN 变为“已完成”，并给出 RT-* 规则结论。
            out.push(gw_login_done(id, dev, true));
            let gw_ip = Some(dev.ip);
            out.extend(rules::evaluate(
                &outcome.config,
                gw_ip,
                wan_public,
                verified,
            ));
        } else {
            // 登录成功但未读到配置（例如 ZTE：配置解析尚未适配）。
            out.push(gw_login_done(id, dev, false));
        }
    } else if let Some(note) = &outcome.note {
        out.push(gw_login_failed(id, dev, note));
    } else if outcome.all_failed {
        out.push(gw_login_failed(
            id,
            dev,
            "登录失败：用户名或密码错误（已尝试全部提供/默认的凭据）",
        ));
    } else {
        out.push(gw_login_unidentified());
    }
    out
}

fn gw_login_done(id: AdapterId, dev: &Device, got_config: bool) -> Finding {
    let base = Finding::new(
        "GW-LOGIN",
        Module::Gateway,
        Severity::Green,
        "已登录设备并检查内部配置",
    )
    .target(dev.ip);
    if got_config {
        base.what(format!(
            "已用“{}”适配器成功登录 {}（{}）并读取了配置，相关结论见 RT- 开头的各项。",
            id.name(),
            dev.ip,
            dev.display_name()
        ))
        .evidence("适配器依据公开开源实现编写，尚未在真机上验证".to_string())
    } else {
        base.what(format!(
            "已用“{}”适配器成功登录 {}（{}），验证了管理密码可用；但该型号的内部配置读取（DNS、端口转发等）尚未适配，这些项仍需你手动核对。",
            id.name(),
            dev.ip,
            dev.display_name()
        ))
        .fix("手动登录设备确认：管理密码非默认、无陌生端口转发/DMZ、远程管理已关闭、DNS 为自动或可信地址。")
        .evidence("适配器依据公开开源实现编写，尚未在真机上验证".to_string())
    }
}

fn gw_login_failed(id: AdapterId, dev: &Device, note: &str) -> Finding {
    Finding::new("GW-LOGIN", Module::Gateway, Severity::Gray, "路由器/光猫登录检测未成功")
        .target(dev.ip)
        .what(format!(
            "已识别 {}（{}），尝试用“{}”适配器登录，但未成功：{note}。",
            dev.ip,
            dev.display_name(),
            id.name()
        ))
        .risk("未能登录就无法读取内部配置（默认密码、DNS、端口转发、远程管理、TR-069 等），这些项按“未检测”对待。")
        .fix("确认管理用户名/密码无误后重试；或手动登录设备自查上述项目。")
}

fn gw_login_fingerprint_only(id: AdapterId, dev: &Device) -> Finding {
    Finding::new(
        "GW-LOGIN",
        Module::Gateway,
        Severity::Gray,
        "该型号登录检测尚未适配",
    )
    .target(dev.ip)
    .what(format!(
        "已识别 {}（{}），对应适配器“{}”目前只能识别品牌型号，登录读取尚未适配。",
        dev.ip,
        dev.display_name(),
        id.name()
    ))
    .risk("默认密码、上游 DNS、端口转发/DMZ、远程管理、TR-069、WPS 等需要登录才能读取，本次按“未检测”对待。")
    .fix("请手动登录设备自查：管理密码非默认、无陌生端口转发/DMZ、远程管理已关闭、DNS 为自动或你信任的地址。")
}

fn gw_login_unidentified() -> Finding {
    Finding::new(
        "GW-LOGIN",
        Module::Gateway,
        Severity::Gray,
        "路由器/光猫内部配置未检测",
    )
    .what("未能识别出可用于登录检测的品牌/型号，或未提供管理凭据。")
    .fix("在选项中填写路由器管理用户名/密码后重试，或手动登录设备自查。")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(brand_text: &str, kind: DeviceKind) -> Device {
        let mut d = Device::new("192.168.1.1".parse().unwrap());
        d.is_gateway = true;
        d.kind = kind;
        d.clues.push(brand_text.to_string());
        d
    }

    #[test]
    fn select_picks_brand() {
        let fp = Fingerprint::from_device(&dev("miwifi xiaomi", DeviceKind::Router), None);
        assert_eq!(select(&fp).map(|(a, _)| a), Some(AdapterId::Xiaomi));
        let fp2 = Fingerprint::from_device(&dev("huawei echolife hg8546", DeviceKind::Ont), None);
        assert_eq!(select(&fp2).map(|(a, _)| a), Some(AdapterId::Huawei));
    }

    #[test]
    fn adapter_hint_login_support() {
        assert_eq!(adapter_hint(Brand::Xiaomi).map(|(_, l)| l), Some(true));
        assert_eq!(adapter_hint(Brand::Huawei).map(|(_, l)| l), Some(false));
        assert_eq!(adapter_hint(Brand::Fiberhome).map(|(_, l)| l), Some(false));
        assert!(adapter_hint(Brand::Other).is_none());
    }

    #[test]
    fn default_password_success_is_rt_pw() {
        let d = dev("tp-link tplogin", DeviceKind::Router);
        let outcome = AuditOutcome {
            logged_in: true,
            config: RouterConfig::default(),
            matched_default: Some("出厂默认 admin / admin".into()),
            all_failed: false,
            tried: 1,
            note: None,
        };
        let f = build_findings(AdapterId::TpLink, &d, &outcome, Some(false));
        assert!(f
            .iter()
            .any(|x| x.rule_id == "RT-PW" && x.severity == Severity::Yellow));
        assert!(f.iter().any(|x| x.rule_id == "GW-LOGIN"));
    }

    #[test]
    fn attempts_user_cred_first_no_default() {
        use crate::context::{Options, RouterCredentials};
        let opts = Options {
            router_credentials: Some(RouterCredentials {
                username: "admin".into(),
                password: Zeroizing::new("secret".into()),
            }),
            ..Default::default()
        };
        let ctx = test_ctx(opts);
        let a = build_attempts(&ctx, Brand::TpLink, false);
        assert_eq!(a.len(), 1);
        assert!(!a[0].is_default);
    }

    #[test]
    fn attempts_include_super_admin_for_ont() {
        use crate::context::Options;
        let opts = Options {
            try_default_router_password: true,
            ..Default::default()
        };
        let ctx = test_ctx(opts);
        let a = build_attempts(&ctx, Brand::Huawei, true);
        assert!(a
            .iter()
            .any(|x| x.label.as_deref().unwrap_or("").contains("超级管理员")));
        assert!(a.iter().all(|x| x.is_default));
    }

    fn test_ctx(opts: crate::context::Options) -> Context {
        use crate::netinfo::LocalNet;
        use crate::scope::Scope;
        let net = LocalNet {
            iface_name: "eth0".into(),
            iface_desc: String::new(),
            v4: Some("192.168.1.10/24".parse().unwrap()),
            v6: vec![],
            mac: None,
            gateway_v4: Some("192.168.1.1".parse().unwrap()),
            gateway_mac: None,
            dns_servers: vec![],
            has_global_ipv6: false,
            wan_ip: None,
            cgnat: None,
            is_wireless_hint: false,
            is_tunnel_hint: false,
        };
        let scope = Scope::new(vec!["192.168.1.10/24".parse().unwrap()], vec![]).unwrap();
        Context::new(net, scope, opts, None)
    }
}
