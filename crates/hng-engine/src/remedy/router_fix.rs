//! 一键修复的路由器部分：判断某品牌是否支持某项写操作，以及登录 → 备份 → 修改 → 还原。
//!
//! 支持矩阵完全由各适配器的 `Adapter::supports_write` 决定。当前（见 docs/router-adapters.md
//! “一键修复”一节）：小米与 TP-Link 适配器所依据的开源实现里**没有**这些设置项的写接口，
//! 因此全部返回“不支持”，界面回退到手动教程；本模块的流程已就绪，并用模拟适配器做了单元测试。

use super::actions::FixKind;
use crate::context::RouterCredentials;
use crate::router::adapter::{Adapter, AdapterError, WriteOp};
use crate::router::model::{RemoteMgmt, RouterConfig};
use crate::router::{fiberhome, huawei, tplink, xiaomi, zte, AdapterId};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// 修改前的路由器配置快照（不含任何口令）。
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RouterBackup {
    pub adapter: String,
    pub config: RouterConfig,
    /// 适配器自定义的、恢复时需要的原始字段。
    #[serde(default)]
    pub raw: serde_json::Value,
}

/// 某个修复种类需要的写操作（含回滚需要的反向操作）。
pub fn write_ops(kind: &FixKind) -> Vec<WriteOp> {
    match kind {
        FixKind::LocalDnsReset { .. } => vec![],
        FixKind::RouterDisableUpnp => vec![WriteOp::SetUpnp],
        FixKind::RouterDisableWps => vec![WriteOp::SetWps],
        FixKind::RouterSetDns { .. } => vec![WriteOp::SetWanDns],
        FixKind::RouterDeletePortForward { .. } => {
            vec![WriteOp::DeletePortForward, WriteOp::AddPortForward]
        }
        FixKind::RouterDisableDmz => vec![WriteOp::SetDmz],
        FixKind::RouterDisableRemoteMgmt => vec![WriteOp::SetRemoteMgmt],
        FixKind::RouterChangeAdminPassword => vec![WriteOp::ChangeAdminPassword],
    }
}

fn supports_login(id: AdapterId) -> bool {
    match id {
        AdapterId::Xiaomi => xiaomi::XiaomiAdapter.supports_login(),
        AdapterId::TpLink => tplink::TpLinkAdapter.supports_login(),
        AdapterId::Zte => zte::ZteAdapter.supports_login(),
        AdapterId::Huawei => huawei::HuaweiAdapter.supports_login(),
        AdapterId::Fiberhome => fiberhome::FiberhomeAdapter.supports_login(),
    }
}

fn supports_write(id: AdapterId, op: WriteOp) -> bool {
    match id {
        AdapterId::Xiaomi => xiaomi::XiaomiAdapter.supports_write(op),
        AdapterId::TpLink => tplink::TpLinkAdapter.supports_write(op),
        AdapterId::Zte => zte::ZteAdapter.supports_write(op),
        AdapterId::Huawei => huawei::HuaweiAdapter.supports_write(op),
        AdapterId::Fiberhome => fiberhome::FiberhomeAdapter.supports_write(op),
    }
}

/// 不支持时给用户看的原因（写明依据的开源实现，便于审计）。
fn unsupported_reason(id: AdapterId) -> String {
    let src = match id {
        AdapterId::Xiaomi => {
            "小米路由器适配器依据的开源实现（hass-miwifi luci.py、pymiwifi api.py）"
        }
        AdapterId::TpLink => {
            "TP-Link 适配器依据的开源实现（tplinkrouterc6u 经典 stok 客户端 xdr.py / r.py）"
        }
        AdapterId::Zte => "中兴光猫适配器依据的开源实现（zte-f6600p-exporter）",
        AdapterId::Huawei | AdapterId::Fiberhome => "",
    };
    if src.is_empty() {
        return format!(
            "{}目前只能识别品牌型号，不能登录，无法自动修复，请按教程手动修改。",
            id.name()
        );
    }
    format!("{src}中没有修改这项设置的接口；为避免臆造协议导致断网，暂不支持自动修复，请按教程手动修改。")
}

/// 判断某品牌是否支持某个修复项。`Err` 为给用户看的原因。
pub fn support(adapter: Option<AdapterId>, kind: &FixKind) -> Result<(), String> {
    let Some(id) = adapter else {
        return Err("未能识别路由器品牌型号，无法自动修复，请按教程手动修改。".into());
    };
    if !supports_login(id) {
        return Err(unsupported_reason(id));
    }
    if write_ops(kind).into_iter().all(|op| supports_write(id, op)) {
        Ok(())
    } else {
        Err(unsupported_reason(id))
    }
}

/// 一次路由器操作。
pub enum Op<'a> {
    Snapshot,
    Read,
    Apply {
        kind: &'a FixKind,
        before: &'a RouterBackup,
        /// 修改管理密码时的新密码。
        new_password: Option<&'a str>,
    },
    Restore {
        kind: &'a FixKind,
        before: &'a RouterBackup,
        /// 回滚管理密码时要恢复成的旧密码（登录用的是当前密码，即 `creds`）。
        old_password: Option<&'a str>,
    },
}

pub enum Outcome {
    Snapshot(RouterBackup),
    Config(RouterConfig),
    Done,
}

fn e2s(e: AdapterError) -> String {
    e.to_string()
}

async fn run_on<A: Adapter>(
    a: &A,
    addr: IpAddr,
    creds: &RouterCredentials,
    op: Op<'_>,
) -> Result<Outcome, String> {
    let session = a
        .login(addr, &creds.username, &creds.password)
        .await
        .map_err(e2s)?;
    let r = run_session(a, addr, &session, creds, op).await;
    a.logout(addr, &session).await;
    r
}

async fn run_session<A: Adapter>(
    a: &A,
    addr: IpAddr,
    s: &A::Session,
    creds: &RouterCredentials,
    op: Op<'_>,
) -> Result<Outcome, String> {
    match op {
        Op::Snapshot => {
            let config = a.read_config(addr, s).await;
            let raw = a.snapshot_raw(addr, s).await;
            Ok(Outcome::Snapshot(RouterBackup {
                adapter: a.name().to_string(),
                config,
                raw,
            }))
        }
        Op::Read => Ok(Outcome::Config(a.read_config(addr, s).await)),
        Op::Apply {
            kind,
            before,
            new_password,
        } => {
            match kind {
                FixKind::LocalDnsReset { .. } => return Err("内部错误：本机修复不走路由器".into()),
                FixKind::RouterDisableUpnp => a.set_upnp(addr, s, false).await,
                FixKind::RouterDisableWps => a.set_wps(addr, s, false).await,
                FixKind::RouterSetDns { servers } => {
                    a.set_wan_dns(addr, s, Some(servers), &before.raw).await
                }
                FixKind::RouterDeletePortForward { rule } => {
                    a.delete_port_forward(addr, s, rule).await
                }
                FixKind::RouterDisableDmz => a.set_dmz(addr, s, None).await,
                FixKind::RouterDisableRemoteMgmt => {
                    let off = RemoteMgmt {
                        web: Some(false),
                        ssh: Some(false),
                        telnet: Some(false),
                    };
                    a.set_remote_mgmt(addr, s, &off).await
                }
                FixKind::RouterChangeAdminPassword => {
                    let new = new_password.ok_or("缺少新密码")?;
                    a.change_admin_password(addr, s, &creds.password, new).await
                }
            }
            .map_err(e2s)?;
            Ok(Outcome::Done)
        }
        Op::Restore {
            kind,
            before,
            old_password,
        } => {
            let c = &before.config;
            match kind {
                FixKind::LocalDnsReset { .. } => return Err("内部错误：本机修复不走路由器".into()),
                FixKind::RouterDisableUpnp => {
                    a.set_upnp(addr, s, c.upnp_enabled.unwrap_or(true)).await
                }
                FixKind::RouterDisableWps => {
                    a.set_wps(addr, s, c.wps_enabled.unwrap_or(true)).await
                }
                FixKind::RouterSetDns { .. } => {
                    a.set_wan_dns(addr, s, c.wan_dns.as_deref(), &before.raw)
                        .await
                }
                FixKind::RouterDeletePortForward { rule } => {
                    a.add_port_forward(addr, s, rule).await
                }
                FixKind::RouterDisableDmz => {
                    a.set_dmz(addr, s, c.dmz_host.clone().flatten().as_deref())
                        .await
                }
                FixKind::RouterDisableRemoteMgmt => {
                    a.set_remote_mgmt(addr, s, &c.remote_mgmt.clone().unwrap_or_default())
                        .await
                }
                FixKind::RouterChangeAdminPassword => {
                    let old = old_password.ok_or("缺少原密码，无法还原管理密码")?;
                    a.change_admin_password(addr, s, &creds.password, old).await
                }
            }
            .map_err(e2s)?;
            Ok(Outcome::Done)
        }
    }
}

/// 对指定品牌的网关执行一次操作（登录 → 操作 → 退出）。调用方负责 `Scope::check`。
pub async fn run(
    id: AdapterId,
    addr: IpAddr,
    creds: &RouterCredentials,
    op: Op<'_>,
) -> Result<Outcome, String> {
    match id {
        AdapterId::Xiaomi => run_on(&xiaomi::XiaomiAdapter, addr, creds, op).await,
        AdapterId::TpLink => run_on(&tplink::TpLinkAdapter, addr, creds, op).await,
        AdapterId::Zte => run_on(&zte::ZteAdapter, addr, creds, op).await,
        AdapterId::Huawei => run_on(&huawei::HuaweiAdapter, addr, creds, op).await,
        AdapterId::Fiberhome => run_on(&fiberhome::FiberhomeAdapter, addr, creds, op).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_brands_support_no_writes() {
        // 参考实现里没有写接口 → 全部不支持（防止有人不加出处就“打开”某个写操作）。
        let kinds = [
            FixKind::RouterDisableUpnp,
            FixKind::RouterDisableWps,
            FixKind::RouterSetDns { servers: vec![] },
            FixKind::RouterDeletePortForward {
                rule: Default::default(),
            },
            FixKind::RouterDisableDmz,
            FixKind::RouterDisableRemoteMgmt,
            FixKind::RouterChangeAdminPassword,
        ];
        for id in [
            AdapterId::Xiaomi,
            AdapterId::TpLink,
            AdapterId::Zte,
            AdapterId::Huawei,
            AdapterId::Fiberhome,
        ] {
            for k in &kinds {
                let r = support(Some(id), k);
                assert!(r.is_err(), "{id:?} {k:?}");
                assert!(r.unwrap_err().contains("教程"));
            }
        }
        assert!(support(None, &FixKind::RouterDisableUpnp).is_err());
    }

    #[test]
    fn port_forward_needs_add_for_rollback() {
        let ops = write_ops(&FixKind::RouterDeletePortForward {
            rule: Default::default(),
        });
        assert!(ops.contains(&WriteOp::AddPortForward));
    }
}
