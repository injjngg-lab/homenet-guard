//! 一键修复的执行：校验 → 修改前自检 → 加密备份 → 逐项修改并自检（失败立即还原该项并停止）
//! → 复查相关检测 → 前后对比；以及从备份一键回滚。
//!
//! 执行流程与具体平台解耦（`FixBackend`），真实环境用 `SystemBackend`，单元测试用模拟后端。

use super::actions::{plan, router_adapter, DnsTarget, FixAction, FixKind};
use super::local::{self, LocalDnsBackup};
use super::router_fix::{self, Op, Outcome, RouterBackup};
use crate::context::{Context, Options, ProgressFn, RouterCredentials};
use crate::model::{Finding, NetLogEntry, Report};
use crate::netinfo::LocalNet;
use crate::router::AdapterId;
use crate::scope::{Scope, ScopeError};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;
use zeroize::Zeroizing;

/// 修改后自检用的固定域名（DNS 解析 + HTTPS 握手）。
pub const VERIFY_DOMAIN: &str = "www.baidu.com";
const BACKUP_PREFIX: &str = "fixbackup-";

#[derive(Debug, Clone, Default)]
pub struct FixOptions {
    /// 允许访问外网：自检时额外做一次固定 HTTPS 站点握手。
    pub allow_internet: bool,
    /// 本地数据目录（备份保存在这里，与设备清单同一把密钥加密）。
    pub store_dir: Option<PathBuf>,
}

/// 修复时用户提供的敏感输入。口令全部 `Zeroizing`，不写盘、不进日志。
#[derive(Default)]
pub struct FixInputs {
    pub router_credentials: Option<RouterCredentials>,
    /// 修改路由器管理密码时用户指定的新密码；不提供则由本软件生成强随机密码。
    pub new_admin_password: Option<Zeroizing<String>>,
}

/// 用户的确认：逐项确认的修复项，以及对“尚未在真机验证”的第二次确认。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Confirmations {
    pub confirmed_ids: Vec<String>,
    #[serde(default)]
    pub unverified_acknowledged: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemStatus {
    /// 已修改并通过自检。
    Applied,
    /// 修改后自检失败，已自动还原。
    RolledBack,
    /// 修改失败（或还原失败）。
    Failed,
    /// 因前一项失败而没有执行。
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemResult {
    pub id: String,
    pub title: String,
    pub status: ItemStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

fn ser_secret<S: serde::Serializer>(
    v: &Option<Zeroizing<String>>,
    s: S,
) -> Result<S::Ok, S::Error> {
    match v {
        Some(p) => s.serialize_some(p.as_str()),
        None => s.serialize_none(),
    }
}

/// 一次修复的结果。
#[derive(Clone, Serialize)]
pub struct ApplyResult {
    /// 备份编号（用于一键回滚）。没有做任何修改时也会保留备份编号。
    pub backup_id: Option<String>,
    pub items: Vec<ItemResult>,
    /// 修复前的相关结论（来自报告）。
    pub before: Vec<Finding>,
    /// 修复后复查得到的相关结论。
    pub after: Vec<Finding>,
    /// 是否因某项失败而提前停止。
    pub stopped: bool,
    pub message: String,
    /// 修复过程中本软件的对外联网（自检用的 HTTPS 握手）。
    pub netlog: Vec<NetLogEntry>,
    /// 新的路由器管理密码：**只在这里出现一次**，请用户保存到密码管理器；不写盘、不进日志。
    #[serde(serialize_with = "ser_secret", skip_serializing_if = "Option::is_none")]
    pub new_admin_password: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ApplyResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApplyResult")
            .field("backup_id", &self.backup_id)
            .field("items", &self.items)
            .field("stopped", &self.stopped)
            .field(
                "new_admin_password",
                &self.new_admin_password.as_ref().map(|_| "<已隐藏>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollbackResult {
    pub backup_id: String,
    pub items: Vec<ItemResult>,
    /// 回滚后网络自检是否通过。
    pub network_ok: bool,
    pub message: String,
}

/// 备份中的一项。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupItem {
    pub action: FixAction,
    /// 当前是否处于“已修改”状态（回滚只还原这些项）。
    pub applied: bool,
}

/// 修复前的加密备份（不含任何口令）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixBackup {
    pub id: String,
    pub created_at: String,
    pub gateway_ip: Option<IpAddr>,
    pub gateway_mac: Option<String>,
    /// 路由器适配器（xiaomi/tplink/…）。
    pub router_adapter: Option<String>,
    pub items: Vec<BackupItem>,
    pub local_dns: Option<LocalDnsBackup>,
    pub router: Option<RouterBackup>,
    #[serde(default)]
    pub rolled_back_at: Option<String>,
}

/// 备份列表中的摘要。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSummary {
    pub id: String,
    pub created_at: String,
    pub applied: Vec<String>,
    pub rolled_back_at: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum FixError {
    #[error("没有选择要修复的项")]
    NothingSelected,
    #[error("修复项 {0} 不在本次修复计划里，已拒绝（只会修改计划中列出的项）")]
    NotInPlan(String),
    #[error("“{0}”暂不支持自动修复：{1}")]
    Unsupported(String, String),
    #[error("修复项“{0}”没有经过你的确认，已拒绝")]
    NotConfirmed(String),
    #[error("所选修复项尚未在真机验证，需要你再确认一次：{0}")]
    UnverifiedNotAcknowledged(String),
    #[error("“{0}”和“{1}”不能同时选择")]
    Conflict(String, String),
    #[error("修复路由器需要提供路由器管理账号和密码")]
    NeedRouterCredentials,
    #[error("当前所在的网络与体检报告不一致（{0}），请重新体检后再修复")]
    NetworkChanged(String),
    #[error(transparent)]
    Scope(#[from] ScopeError),
    #[error("无法读取本机网络：{0}")]
    Net(String),
    #[error("修改前的网络自检没有通过（{0}）。为避免误判，本次没有做任何修改")]
    BaselineFailed(String),
    #[error("备份失败，没有做任何修改：{0}")]
    Backup(String),
    #[error("找不到备份 {0}（可能已被清除）")]
    BackupNotFound(String),
}

/// 校验用户的选择：只允许计划中、支持、逐项确认过的项；未在真机验证的需要第二次确认。
/// 返回按计划顺序排列的修复项（本机在前、路由器在后）。
pub fn validate(
    plan: &[FixAction],
    selected: &[String],
    conf: &Confirmations,
    has_router_creds: bool,
) -> Result<Vec<FixAction>, FixError> {
    if selected.is_empty() {
        return Err(FixError::NothingSelected);
    }
    for id in selected {
        let a = plan
            .iter()
            .find(|a| &a.id == id)
            .ok_or_else(|| FixError::NotInPlan(id.clone()))?;
        if !a.supported {
            return Err(FixError::Unsupported(
                a.title.clone(),
                a.unsupported_reason.clone().unwrap_or_default(),
            ));
        }
        if !conf.confirmed_ids.iter().any(|c| c == id) {
            return Err(FixError::NotConfirmed(a.title.clone()));
        }
    }
    let chosen: Vec<FixAction> = plan
        .iter()
        .filter(|a| selected.iter().any(|s| s == &a.id))
        .cloned()
        .collect();
    let locals: Vec<&FixAction> = chosen.iter().filter(|a| !a.kind.is_router()).collect();
    if locals.len() > 1 {
        return Err(FixError::Conflict(
            locals[0].title.clone(),
            locals[1].title.clone(),
        ));
    }
    if let Some(a) = chosen.iter().find(|a| !a.verified_on_real_device) {
        if !conf.unverified_acknowledged {
            return Err(FixError::UnverifiedNotAcknowledged(
                a.unverified_note().unwrap_or_default().to_string(),
            ));
        }
    }
    if chosen.iter().any(|a| a.kind.is_router()) && !has_router_creds {
        return Err(FixError::NeedRouterCredentials);
    }
    Ok(chosen)
}

/// 执行修复的平台后端。
#[allow(async_fn_in_trait)]
pub trait FixBackend {
    async fn snapshot_local(&mut self) -> Result<LocalDnsBackup, String>;
    async fn apply_local(&mut self, b: &LocalDnsBackup, target: DnsTarget) -> Result<(), String>;
    async fn restore_local(&mut self, b: &LocalDnsBackup) -> Result<(), String>;
    async fn snapshot_router(&mut self) -> Result<RouterBackup, String>;
    async fn apply_router(&mut self, kind: &FixKind, before: &RouterBackup) -> Result<(), String>;
    async fn restore_router(&mut self, kind: &FixKind, before: &RouterBackup)
        -> Result<(), String>;
    /// 网络自检：网关可达、系统 DNS 能解析、（允许外网时）固定 HTTPS 站点能握手。
    async fn verify(&mut self) -> Result<Vec<String>, String>;
    /// 只复查与这些修复项相关的检测。
    async fn recheck(&mut self, actions: &[FixAction]) -> Vec<Finding>;
    fn save_backup(&mut self, b: &FixBackup) -> Result<(), String>;
    fn progress(&self, _stage: &str, _pct: u8) {}
    fn take_new_admin_password(&mut self) -> Option<Zeroizing<String>> {
        None
    }
    fn netlog(&self) -> Vec<NetLogEntry> {
        vec![]
    }
}

async fn apply_one<B: FixBackend>(b: &mut B, a: &FixAction, bk: &FixBackup) -> Result<(), String> {
    match &a.kind {
        FixKind::LocalDnsReset { target } => {
            let l = bk.local_dns.as_ref().ok_or("缺少本机 DNS 备份")?;
            b.apply_local(l, *target).await
        }
        k => {
            let r = bk.router.as_ref().ok_or("缺少路由器配置备份")?;
            b.apply_router(k, r).await
        }
    }
}

async fn restore_one<B: FixBackend>(
    b: &mut B,
    a: &FixAction,
    bk: &FixBackup,
) -> Result<(), String> {
    match &a.kind {
        FixKind::LocalDnsReset { .. } => {
            let l = bk.local_dns.as_ref().ok_or("缺少本机 DNS 备份")?;
            b.restore_local(l).await
        }
        k => {
            let r = bk.router.as_ref().ok_or("缺少路由器配置备份")?;
            b.restore_router(k, r).await
        }
    }
}

/// 修复的核心流程（与平台无关）。
pub async fn run_apply<B: FixBackend>(
    b: &mut B,
    actions: Vec<FixAction>,
    before: Vec<Finding>,
    mut backup: FixBackup,
) -> Result<ApplyResult, FixError> {
    let total = actions.len().max(1);
    // 1. 修改前自检：网络本来就不通时无法判断修改是否导致断网，直接拒绝。
    b.progress("修改前网络自检", 5);
    b.verify().await.map_err(FixError::BaselineFailed)?;

    // 2. 备份（必须在任何修改之前成功落盘）。
    b.progress("备份当前设置", 10);
    if actions.iter().any(|a| !a.kind.is_router()) {
        backup.local_dns = Some(b.snapshot_local().await.map_err(FixError::Backup)?);
    }
    if actions.iter().any(|a| a.kind.is_router()) {
        backup.router = Some(b.snapshot_router().await.map_err(FixError::Backup)?);
    }
    backup.items = actions
        .iter()
        .map(|a| BackupItem {
            action: a.clone(),
            applied: false,
        })
        .collect();
    b.save_backup(&backup).map_err(FixError::Backup)?;

    // 3. 逐项修改，每项之后自检。
    let mut items = vec![];
    let mut stopped = false;
    for (i, a) in actions.iter().enumerate() {
        if stopped {
            items.push(ItemResult {
                id: a.id.clone(),
                title: a.title.clone(),
                status: ItemStatus::Skipped,
                reason: Some("前一项没有成功，为安全起见已停止，未执行这一项".into()),
            });
            continue;
        }
        let pct = (15 + i * 70 / total) as u8;
        b.progress(&format!("正在修复：{}", a.title), pct);
        // 先在备份里标记“可能已修改”，即使进程中途退出也能回滚。
        backup.items[i].applied = true;
        let _ = b.save_backup(&backup);
        match apply_one(b, a, &backup).await {
            Err(e) => {
                // 修改失败：设备可能处于部分修改状态，尽力还原。
                let restored = restore_one(b, a, &backup).await;
                let reason = match &restored {
                    Ok(()) => format!("修改失败：{e}（已还原）"),
                    Err(_) => format!("修改失败：{e}"),
                };
                if restored.is_ok() {
                    backup.items[i].applied = false;
                }
                let _ = b.save_backup(&backup);
                items.push(ItemResult {
                    id: a.id.clone(),
                    title: a.title.clone(),
                    status: ItemStatus::Failed,
                    reason: Some(reason),
                });
                stopped = true;
            }
            Ok(()) => {
                b.progress(&format!("自检网络：{}", a.title), pct + 5);
                match b.verify().await {
                    Ok(_) => items.push(ItemResult {
                        id: a.id.clone(),
                        title: a.title.clone(),
                        status: ItemStatus::Applied,
                        reason: None,
                    }),
                    Err(why) => {
                        b.progress(&format!("自检失败，正在还原：{}", a.title), pct + 5);
                        let r = restore_one(b, a, &backup).await;
                        let (status, reason) = match r {
                            Ok(()) => {
                                backup.items[i].applied = false;
                                (
                                    ItemStatus::RolledBack,
                                    format!("修改后网络自检失败（{why}），已立即还原这一项"),
                                )
                            }
                            Err(re) => (
                                ItemStatus::Failed,
                                format!(
                                    "修改后网络自检失败（{why}），自动还原也失败了（{re}）。请用备份编号 {} 回滚，或按教程手动改回",
                                    backup.id
                                ),
                            ),
                        };
                        let _ = b.save_backup(&backup);
                        items.push(ItemResult {
                            id: a.id.clone(),
                            title: a.title.clone(),
                            status,
                            reason: Some(reason),
                        });
                        stopped = true;
                    }
                }
            }
        }
    }

    // 4. 只复查相关检测。
    let applied: Vec<FixAction> = actions
        .iter()
        .zip(&items)
        .filter(|(_, r)| r.status == ItemStatus::Applied)
        .map(|(a, _)| a.clone())
        .collect();
    let after = if applied.is_empty() {
        vec![]
    } else {
        b.progress("复查相关检测项", 90);
        b.recheck(&applied).await
    };
    b.progress("完成", 100);
    let ok = items
        .iter()
        .filter(|r| r.status == ItemStatus::Applied)
        .count();
    let message = if stopped && ok == 0 {
        "没有成功修复任何一项，设置已保持（或已还原为）修复前的状态。".to_string()
    } else if stopped {
        format!(
            "已完成 {ok} 项；有一项没有成功，已停止。已修改的项可以随时用“撤销修复”还原（备份编号 {}）。",
            backup.id
        )
    } else {
        format!(
            "全部 {ok} 项已修复并通过网络自检。如有问题可用“撤销修复”还原（备份编号 {}）。",
            backup.id
        )
    };
    Ok(ApplyResult {
        backup_id: Some(backup.id.clone()),
        items,
        before,
        after,
        stopped,
        message,
        netlog: b.netlog(),
        new_admin_password: b.take_new_admin_password(),
    })
}

/// 回滚的核心流程：按相反顺序还原所有“已修改”的项，然后自检。
pub async fn run_rollback<B: FixBackend>(b: &mut B, backup: &mut FixBackup) -> RollbackResult {
    let mut items = vec![];
    let n = backup.items.len().max(1);
    for i in (0..backup.items.len()).rev() {
        let a = backup.items[i].action.clone();
        if !backup.items[i].applied {
            continue;
        }
        b.progress(
            &format!("正在还原：{}", a.title),
            (10 + (n - i) * 70 / n) as u8,
        );
        match restore_one(b, &a, backup).await {
            Ok(()) => {
                backup.items[i].applied = false;
                items.push(ItemResult {
                    id: a.id.clone(),
                    title: a.title.clone(),
                    status: ItemStatus::RolledBack,
                    reason: None,
                });
            }
            Err(e) => items.push(ItemResult {
                id: a.id.clone(),
                title: a.title.clone(),
                status: ItemStatus::Failed,
                reason: Some(format!("还原失败：{e}")),
            }),
        }
    }
    b.progress("还原后网络自检", 90);
    let network_ok = b.verify().await.is_ok();
    if backup.items.iter().all(|i| !i.applied) {
        backup.rolled_back_at = Some(crate::util::now_rfc3339());
    }
    let _ = b.save_backup(backup);
    b.progress("完成", 100);
    let failed = items.iter().any(|r| r.status == ItemStatus::Failed);
    let message = if items.is_empty() {
        "这个备份里没有需要还原的修改（可能已经还原过）。".to_string()
    } else if failed {
        "部分项目没能自动还原，请按教程手动改回。".to_string()
    } else if network_ok {
        "已全部还原到修复前的设置，网络自检正常。".to_string()
    } else {
        "已全部还原到修复前的设置，但网络自检没有通过，请检查网络连接。".to_string()
    };
    RollbackResult {
        backup_id: backup.id.clone(),
        items,
        network_ok,
        message,
    }
}

// --------------------------------------------------------------------------- 真实环境后端

fn adapter_key(id: AdapterId) -> &'static str {
    match id {
        AdapterId::Xiaomi => "xiaomi",
        AdapterId::TpLink => "tplink",
        AdapterId::Zte => "zte",
        AdapterId::Huawei => "huawei",
        AdapterId::Fiberhome => "fiberhome",
    }
}

fn adapter_from_key(s: &str) -> Option<AdapterId> {
    Some(match s {
        "xiaomi" => AdapterId::Xiaomi,
        "tplink" => AdapterId::TpLink,
        "zte" => AdapterId::Zte,
        "huawei" => AdapterId::Huawei,
        "fiberhome" => AdapterId::Fiberhome,
        _ => return None,
    })
}

/// 生成强随机管理密码（20 位，去掉易混淆字符）。
pub fn generate_password() -> Zeroizing<String> {
    use rand::Rng;
    const CH: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#%^*-_=+";
    let mut r = rand::thread_rng();
    Zeroizing::new(
        (0..20)
            .map(|_| CH[r.gen_range(0..CH.len())] as char)
            .collect(),
    )
}

struct SystemBackend {
    ctx: Context,
    gw: Ipv4Addr,
    adapter: Option<AdapterId>,
    creds: Option<RouterCredentials>,
    /// 修改管理密码前的旧密码（仅内存，用于自检失败时改回）。
    old_password: Option<Zeroizing<String>>,
    new_password: Option<Zeroizing<String>>,
    reveal_new_password: bool,
    store: Store,
}

impl SystemBackend {
    fn router(&self) -> Result<(AdapterId, &RouterCredentials), String> {
        let id = self.adapter.ok_or("未能识别路由器型号")?;
        let c = self.creds.as_ref().ok_or("缺少路由器管理密码")?;
        self.ctx
            .scope
            .check(IpAddr::V4(self.gw))
            .map_err(|e| e.to_string())?;
        Ok((id, c))
    }
}

impl FixBackend for SystemBackend {
    async fn snapshot_local(&mut self) -> Result<LocalDnsBackup, String> {
        local::snapshot().await
    }
    async fn apply_local(&mut self, b: &LocalDnsBackup, target: DnsTarget) -> Result<(), String> {
        local::apply(b, target).await
    }
    async fn restore_local(&mut self, b: &LocalDnsBackup) -> Result<(), String> {
        local::restore(b).await
    }
    async fn snapshot_router(&mut self) -> Result<RouterBackup, String> {
        let (id, c) = self.router()?;
        match router_fix::run(id, IpAddr::V4(self.gw), c, Op::Snapshot).await? {
            Outcome::Snapshot(s) => Ok(s),
            _ => Err("内部错误".into()),
        }
    }
    async fn apply_router(&mut self, kind: &FixKind, before: &RouterBackup) -> Result<(), String> {
        let (id, c) = self.router()?;
        let c = c.clone();
        if matches!(kind, FixKind::RouterChangeAdminPassword) && self.new_password.is_none() {
            self.new_password = Some(generate_password());
        }
        let new_pw = self.new_password.clone();
        let op = Op::Apply {
            kind,
            before,
            new_password: new_pw.as_ref().map(|p| p.as_str()),
        };
        router_fix::run(id, IpAddr::V4(self.gw), &c, op).await?;
        if matches!(kind, FixKind::RouterChangeAdminPassword) {
            if let Some(p) = new_pw {
                // 之后的登录（自检后的复查/还原）都要用新密码。
                self.old_password = Some(c.password.clone());
                self.creds = Some(RouterCredentials {
                    username: c.username.clone(),
                    password: p,
                });
                self.reveal_new_password = true;
            }
        }
        Ok(())
    }
    async fn restore_router(
        &mut self,
        kind: &FixKind,
        before: &RouterBackup,
    ) -> Result<(), String> {
        let (id, c) = self.router()?;
        let c = c.clone();
        let old = self.old_password.clone();
        if matches!(kind, FixKind::RouterChangeAdminPassword) && old.is_none() {
            return Err(
                "本软件不保存任何密码，无法自动把管理密码改回原来的值，请登录路由器手动修改".into(),
            );
        }
        let op = Op::Restore {
            kind,
            before,
            old_password: old.as_ref().map(|p| p.as_str()),
        };
        router_fix::run(id, IpAddr::V4(self.gw), &c, op).await?;
        if matches!(kind, FixKind::RouterChangeAdminPassword) {
            if let Some(o) = old {
                self.creds = Some(RouterCredentials {
                    username: c.username.clone(),
                    password: o,
                });
                self.old_password = None;
                self.reveal_new_password = false;
            }
        }
        Ok(())
    }
    async fn verify(&mut self) -> Result<Vec<String>, String> {
        verify_network(&self.ctx, self.gw).await
    }
    async fn recheck(&mut self, actions: &[FixAction]) -> Vec<Finding> {
        let rules: Vec<String> = actions.iter().flat_map(|a| a.recheck_rules()).collect();
        let mut out = vec![];
        if actions.iter().any(|a| !a.kind.is_router()) {
            if let Ok(net) = LocalNet::detect() {
                let ctx = Context::new(net, self.ctx.scope.clone(), self.ctx.opts.clone(), None);
                out.extend(crate::dnscheck::run(&ctx).await);
                for e in ctx.take_netlog() {
                    self.ctx
                        .log_net(e.destination, e.purpose, e.bytes_sent, e.bytes_received);
                }
            }
        }
        if actions.iter().any(|a| a.kind.is_router()) {
            if let Ok((id, c)) = self.router() {
                let c = c.clone();
                if let Ok(Outcome::Config(cfg)) =
                    router_fix::run(id, IpAddr::V4(self.gw), &c, Op::Read).await
                {
                    out.extend(crate::router::rules::evaluate(
                        &cfg,
                        Some(IpAddr::V4(self.gw)),
                        None,
                        false,
                    ));
                }
            }
        }
        out.retain(|f| rules.contains(&f.rule_id));
        out
    }
    fn save_backup(&mut self, b: &FixBackup) -> Result<(), String> {
        let json = Zeroizing::new(serde_json::to_vec(b).map_err(|e| e.to_string())?);
        self.store
            .save_blob(&format!("{BACKUP_PREFIX}{}", b.id), &json)
            .map_err(|e| e.to_string())
    }
    fn progress(&self, stage: &str, pct: u8) {
        self.ctx.progress(stage, pct);
    }
    fn take_new_admin_password(&mut self) -> Option<Zeroizing<String>> {
        if self.reveal_new_password {
            self.new_password.take()
        } else {
            None
        }
    }
    fn netlog(&self) -> Vec<NetLogEntry> {
        self.ctx.take_netlog()
    }
}

/// 网络自检：网关可达、系统 DNS 能解析固定域名、（允许外网时）固定 HTTPS 站点能完成握手。
pub async fn verify_network(ctx: &Context, gw: Ipv4Addr) -> Result<Vec<String>, String> {
    // 给系统一点时间让新设置生效（DHCP 续租、DNS 缓存刷新）。
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut details = vec![];

    // 1. 网关：TCP 连到常见端口；连上或被拒绝（RST）都说明网关在线。
    let mut gw_ok = false;
    'outer: for _ in 0..3 {
        for port in [80u16, 443, 53, 22, 8080] {
            let addr = SocketAddr::new(IpAddr::V4(gw), port);
            match tokio::time::timeout(
                Duration::from_millis(1500),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            {
                Ok(Ok(_)) => {
                    gw_ok = true;
                    details.push(format!("网关 {gw} 可达（端口 {port}）"));
                    break 'outer;
                }
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    gw_ok = true;
                    details.push(format!(
                        "网关 {gw} 可达（端口 {port} 拒绝连接，但设备在线）"
                    ));
                    break 'outer;
                }
                _ => {}
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    if !gw_ok {
        return Err(format!("连不上网关 {gw}"));
    }

    // 2. 系统 DNS：用系统解析器解析固定域名（会走本机当前的 DNS 设置）。
    let mut resolved: Option<IpAddr> = None;
    for attempt in 0..4 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if let Ok(Ok(mut it)) = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::lookup_host((VERIFY_DOMAIN, 443)),
        )
        .await
        {
            if let Some(a) = it.find(|a| a.is_ipv4()).or_else(|| it.next()) {
                resolved = Some(a.ip());
                break;
            }
        }
    }
    let Some(ip) = resolved else {
        return Err(format!("系统 DNS 无法解析 {VERIFY_DOMAIN}"));
    };
    details.push(format!("系统 DNS 正常（{VERIFY_DOMAIN} → {ip}）"));

    // 3. HTTPS 握手（只在允许访问外网时）。
    if ctx.opts.allow_internet {
        let req = crate::http::Request {
            addr: SocketAddr::new(ip, 443),
            host: VERIFY_DOMAIN,
            method: "HEAD",
            path: "/",
            headers: vec![],
            body: None,
            tls: crate::http::Tls::VerifyWebpki,
            timeout: Duration::from_secs(8),
            max_bytes: 8 * 1024,
        };
        match crate::http::send(req).await {
            Ok(r) => {
                ctx.log_net(
                    format!("{VERIFY_DOMAIN}:443"),
                    "一键修复后的网络自检（HTTPS 握手）",
                    r.bytes_sent,
                    r.bytes_received,
                );
                details.push(format!("HTTPS 正常（{VERIFY_DOMAIN}）"));
            }
            Err(e) => {
                ctx.log_net(
                    format!("{VERIFY_DOMAIN}:443"),
                    "一键修复后的网络自检（HTTPS 握手）",
                    0,
                    0,
                );
                return Err(format!("无法与 {VERIFY_DOMAIN} 建立 HTTPS 连接（{e}）"));
            }
        }
    }
    Ok(details)
}

struct Env {
    ctx: Context,
    gw: Ipv4Addr,
    store: Store,
}

fn env(
    opts: &FixOptions,
    expect_gw: Option<IpAddr>,
    expect_mac: Option<&str>,
    progress: Option<ProgressFn>,
) -> Result<Env, FixError> {
    let net = LocalNet::detect().map_err(|e| FixError::Net(e.to_string()))?;
    if net.is_tunnel_hint {
        return Err(FixError::Net(format!(
            "当前默认网络是 VPN/隧道（{}），请先断开 VPN 再修复",
            net.iface_name
        )));
    }
    let v4 = net.v4.ok_or(FixError::Net("本机没有 IPv4 地址".into()))?;
    let gw = net
        .gateway_v4
        .ok_or(FixError::Net("找不到默认网关".into()))?;
    if expect_gw.is_some() && expect_gw != Some(IpAddr::V4(gw)) {
        return Err(FixError::NetworkChanged(format!(
            "报告中的网关是 {}，当前网关是 {gw}",
            expect_gw.map(|g| g.to_string()).unwrap_or_default()
        )));
    }
    if let (Some(a), Some(b)) = (expect_mac, net.gateway_mac.as_deref()) {
        if a != b {
            return Err(FixError::NetworkChanged(format!(
                "网关 MAC 由 {a} 变为 {b}"
            )));
        }
    }
    let scope = Scope::new(vec![v4], net.v6.clone())?;
    // 只操作用户自己的网关。
    scope.check(IpAddr::V4(gw))?;
    let store = Store::open(opts.store_dir.clone().unwrap_or_else(Store::default_dir))
        .map_err(|e| FixError::Backup(e.to_string()))?;
    let o = Options {
        allow_internet: opts.allow_internet,
        confirmed_own_network: true,
        ..Default::default()
    };
    Ok(Env {
        ctx: Context::new(net, scope, o, progress),
        gw,
        store,
    })
}

fn new_backup_id() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{secs}-{}", crate::util::random_label(6))
}

/// 按用户选择执行修复。`report` 是最近一次体检报告，只会修改由它推导出的修复计划中的项。
pub async fn apply(
    report: &Report,
    selected: &[String],
    inputs: FixInputs,
    conf: &Confirmations,
    opts: &FixOptions,
    progress: Option<ProgressFn>,
) -> Result<ApplyResult, FixError> {
    let plan = plan(report);
    let actions = validate(&plan, selected, conf, inputs.router_credentials.is_some())?;
    let e = env(
        opts,
        report.network.gateway_ip,
        report.network.gateway_mac.as_deref(),
        progress,
    )?;
    let adapter = router_adapter(report);
    let rules: Vec<String> = actions.iter().flat_map(|a| a.recheck_rules()).collect();
    let before: Vec<Finding> = report
        .findings
        .iter()
        .filter(|f| rules.contains(&f.rule_id))
        .cloned()
        .map(|mut f| {
            f.fix_action = None;
            f
        })
        .collect();
    let backup = FixBackup {
        id: new_backup_id(),
        created_at: crate::util::now_rfc3339(),
        gateway_ip: Some(IpAddr::V4(e.gw)),
        gateway_mac: e.ctx.net.gateway_mac.clone(),
        router_adapter: adapter.map(|a| adapter_key(a).to_string()),
        items: vec![],
        local_dns: None,
        router: None,
        rolled_back_at: None,
    };
    let mut b = SystemBackend {
        ctx: e.ctx,
        gw: e.gw,
        adapter,
        creds: inputs.router_credentials,
        old_password: None,
        new_password: inputs.new_admin_password,
        reveal_new_password: false,
        store: e.store,
    };
    run_apply(&mut b, actions, before, backup).await
}

fn load_backup(store: &Store, id: &str) -> Result<FixBackup, FixError> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(FixError::BackupNotFound(id.into()));
    }
    let plain = store
        .load_blob(&format!("{BACKUP_PREFIX}{id}"))
        .ok_or_else(|| FixError::BackupNotFound(id.into()))?;
    serde_json::from_slice(&plain).map_err(|_| FixError::BackupNotFound(id.into()))
}

/// 从备份一键回滚。只在与备份时相同的网络（同一网关）上执行。
pub async fn rollback(
    backup_id: &str,
    creds: Option<RouterCredentials>,
    opts: &FixOptions,
    progress: Option<ProgressFn>,
) -> Result<RollbackResult, FixError> {
    let store = Store::open(opts.store_dir.clone().unwrap_or_else(Store::default_dir))
        .map_err(|e| FixError::Backup(e.to_string()))?;
    let mut backup = load_backup(&store, backup_id)?;
    let needs_router = backup
        .items
        .iter()
        .any(|i| i.applied && i.action.kind.is_router());
    if needs_router && creds.is_none() {
        return Err(FixError::NeedRouterCredentials);
    }
    let e = env(
        opts,
        backup.gateway_ip,
        backup.gateway_mac.as_deref(),
        progress,
    )?;
    let mut b = SystemBackend {
        ctx: e.ctx,
        gw: e.gw,
        adapter: backup.router_adapter.as_deref().and_then(adapter_from_key),
        creds,
        old_password: None,
        new_password: None,
        reveal_new_password: false,
        store: e.store,
    };
    Ok(run_rollback(&mut b, &mut backup).await)
}

/// 列出本机保存的修复备份（新的在前）。
pub fn list_backups(opts: &FixOptions) -> Vec<BackupSummary> {
    let Ok(store) = Store::open(opts.store_dir.clone().unwrap_or_else(Store::default_dir)) else {
        return vec![];
    };
    let mut v: Vec<BackupSummary> = store
        .list_blobs(BACKUP_PREFIX)
        .into_iter()
        .filter_map(|n| {
            let id = n.strip_prefix(BACKUP_PREFIX)?.to_string();
            let b = load_backup(&store, &id).ok()?;
            Some(BackupSummary {
                id,
                created_at: b.created_at,
                applied: b
                    .items
                    .iter()
                    .filter(|i| i.applied)
                    .map(|i| i.action.title.clone())
                    .collect(),
                rolled_back_at: b.rolled_back_at,
            })
        })
        .collect();
    v.reverse();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remedy::actions::{Requirement, TRUSTED_DNS};
    use crate::remedy::local::Platform;
    use crate::router::model::RouterConfig;

    fn act(id: &str, kind: FixKind, supported: bool, verified: bool) -> FixAction {
        FixAction {
            id: id.into(),
            title: format!("标题-{id}"),
            requires: if kind.is_router() {
                Requirement::RouterLogin
            } else {
                Requirement::Admin
            },
            kind,
            changes: vec![],
            side_effects: vec![],
            verified_on_real_device: verified,
            supported,
            unsupported_reason: (!supported).then(|| "参考实现没有接口，请按教程".into()),
            rule_ids: vec![format!("R-{id}")],
        }
    }

    fn conf(ids: &[&str], ack: bool) -> Confirmations {
        Confirmations {
            confirmed_ids: ids.iter().map(|s| s.to_string()).collect(),
            unverified_acknowledged: ack,
        }
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    // ---- 模拟后端：保存“设备状态”，可注入故障 ----
    #[derive(Default)]
    struct Mock {
        dns: Vec<IpAddr>,
        dns_auto: bool,
        router: RouterConfig,
        /// 修改这一项后网络就“断了”（自检失败），还原后恢复。
        break_after: Option<String>,
        broken: bool,
        fail_apply: Option<String>,
        baseline_broken: bool,
        backups: Vec<String>,
        log: Vec<String>,
        current: Option<String>,
    }

    impl FixBackend for Mock {
        async fn snapshot_local(&mut self) -> Result<LocalDnsBackup, String> {
            Ok(LocalDnsBackup {
                platform: Platform::LinuxResolved,
                iface: "eth0".into(),
                handle: "eth0".into(),
                automatic: Some(self.dns_auto),
                servers: self.dns.clone(),
                nm_ignore_auto: None,
            })
        }
        async fn apply_local(&mut self, _b: &LocalDnsBackup, t: DnsTarget) -> Result<(), String> {
            self.log.push(format!("apply_local {t:?}"));
            match t {
                DnsTarget::Automatic => {
                    self.dns = vec![ip("192.168.1.1")];
                    self.dns_auto = true;
                }
                DnsTarget::Trusted => {
                    self.dns = TRUSTED_DNS.iter().map(|s| ip(s)).collect();
                    self.dns_auto = false;
                }
            }
            if self.break_after.as_deref() == Some("local") {
                self.broken = true;
            }
            Ok(())
        }
        async fn restore_local(&mut self, b: &LocalDnsBackup) -> Result<(), String> {
            self.log.push("restore_local".into());
            self.dns = b.servers.clone();
            self.dns_auto = b.automatic == Some(true);
            if self.break_after.as_deref() == Some("local") {
                self.broken = false;
            }
            Ok(())
        }
        async fn snapshot_router(&mut self) -> Result<RouterBackup, String> {
            Ok(RouterBackup {
                adapter: "mock".into(),
                config: self.router.clone(),
                raw: serde_json::Value::Null,
            })
        }
        async fn apply_router(&mut self, k: &FixKind, _b: &RouterBackup) -> Result<(), String> {
            let key = format!("{k:?}");
            self.log.push(format!("apply_router {key}"));
            if self.fail_apply.as_deref().is_some_and(|f| key.contains(f)) {
                return Err("设备返回错误".into());
            }
            match k {
                FixKind::RouterDisableUpnp => self.router.upnp_enabled = Some(false),
                FixKind::RouterDisableWps => self.router.wps_enabled = Some(false),
                FixKind::RouterSetDns { servers } => self.router.wan_dns = Some(servers.clone()),
                FixKind::RouterDisableDmz => self.router.dmz_host = Some(None),
                _ => return Err("mock 不支持".into()),
            }
            self.current = Some(key.clone());
            if self.break_after.as_deref().is_some_and(|f| key.contains(f)) {
                self.broken = true;
            }
            Ok(())
        }
        async fn restore_router(&mut self, k: &FixKind, b: &RouterBackup) -> Result<(), String> {
            self.log.push(format!("restore_router {k:?}"));
            let c = &b.config;
            match k {
                FixKind::RouterDisableUpnp => self.router.upnp_enabled = c.upnp_enabled,
                FixKind::RouterDisableWps => self.router.wps_enabled = c.wps_enabled,
                FixKind::RouterSetDns { .. } => self.router.wan_dns = c.wan_dns.clone(),
                FixKind::RouterDisableDmz => self.router.dmz_host = c.dmz_host.clone(),
                _ => {}
            }
            let key = format!("{k:?}");
            if self.break_after.as_deref().is_some_and(|f| key.contains(f)) {
                self.broken = false;
            }
            Ok(())
        }
        async fn verify(&mut self) -> Result<Vec<String>, String> {
            if self.baseline_broken || self.broken {
                Err("系统 DNS 无法解析".into())
            } else {
                Ok(vec!["ok".into()])
            }
        }
        async fn recheck(&mut self, actions: &[FixAction]) -> Vec<Finding> {
            actions
                .iter()
                .map(|a| {
                    Finding::new(
                        &a.rule_ids[0],
                        crate::model::Module::Gateway,
                        crate::model::Severity::Green,
                        "已修复",
                    )
                })
                .collect()
        }
        fn save_backup(&mut self, b: &FixBackup) -> Result<(), String> {
            self.backups.push(serde_json::to_string(b).unwrap());
            Ok(())
        }
    }

    fn dirty_mock() -> Mock {
        Mock {
            dns: vec![ip("192.168.1.53")],
            dns_auto: false,
            router: RouterConfig {
                upnp_enabled: Some(true),
                wps_enabled: Some(true),
                wan_dns: Some(vec![ip("45.77.0.1")]),
                dmz_host: Some(Some("192.168.1.20".into())),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn backup() -> FixBackup {
        FixBackup {
            id: "1-abc".into(),
            created_at: String::new(),
            gateway_ip: Some(ip("192.168.1.1")),
            gateway_mac: None,
            router_adapter: Some("mock".into()),
            items: vec![],
            local_dns: None,
            router: None,
            rolled_back_at: None,
        }
    }

    fn actions() -> Vec<FixAction> {
        vec![
            act(
                "local-dns-auto",
                FixKind::LocalDnsReset {
                    target: DnsTarget::Automatic,
                },
                true,
                false,
            ),
            act("router-upnp-off", FixKind::RouterDisableUpnp, true, false),
            act(
                "router-dns",
                FixKind::RouterSetDns {
                    servers: vec![ip("223.5.5.5")],
                },
                true,
                false,
            ),
            act("router-wps-off", FixKind::RouterDisableWps, true, false),
        ]
    }

    #[test]
    fn validate_rules() {
        let mut plan = actions();
        plan.push(act(
            "router-dmz-off",
            FixKind::RouterDisableDmz,
            false,
            false,
        ));
        plan.push(act(
            "local-dns-trusted",
            FixKind::LocalDnsReset {
                target: DnsTarget::Trusted,
            },
            true,
            true,
        ));
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert!(matches!(
            validate(&plan, &[], &conf(&[], true), true),
            Err(FixError::NothingSelected)
        ));
        assert!(matches!(
            validate(&plan, &s(&["rm-rf"]), &conf(&["rm-rf"], true), true),
            Err(FixError::NotInPlan(_))
        ));
        assert!(matches!(
            validate(
                &plan,
                &s(&["router-dmz-off"]),
                &conf(&["router-dmz-off"], true),
                true
            ),
            Err(FixError::Unsupported(..))
        ));
        assert!(matches!(
            validate(&plan, &s(&["router-upnp-off"]), &conf(&[], true), true),
            Err(FixError::NotConfirmed(_))
        ));
        let e = validate(
            &plan,
            &s(&["router-upnp-off"]),
            &conf(&["router-upnp-off"], false),
            true,
        )
        .unwrap_err();
        assert!(e.to_string().contains("尚未在真机验证"), "{e}");
        assert!(matches!(
            validate(
                &plan,
                &s(&["router-upnp-off"]),
                &conf(&["router-upnp-off"], true),
                false
            ),
            Err(FixError::NeedRouterCredentials)
        ));
        assert!(matches!(
            validate(
                &plan,
                &s(&["local-dns-auto", "local-dns-trusted"]),
                &conf(&["local-dns-auto", "local-dns-trusted"], true),
                false
            ),
            Err(FixError::Conflict(..))
        ));
        // 已验证的本机项不需要第二次确认；顺序按计划（本机在前）。
        let ok = validate(
            &plan,
            &s(&["local-dns-trusted"]),
            &conf(&["local-dns-trusted"], false),
            false,
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
        let ok = validate(
            &plan,
            &s(&["router-wps-off", "local-dns-auto"]),
            &conf(&["router-wps-off", "local-dns-auto"], true),
            true,
        )
        .unwrap();
        assert_eq!(ok[0].id, "local-dns-auto");
        assert_eq!(ok[1].id, "router-wps-off");
    }

    #[tokio::test]
    async fn applies_all_and_backs_up_first() {
        let mut m = dirty_mock();
        let r = run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap();
        assert!(!r.stopped);
        assert!(r.items.iter().all(|i| i.status == ItemStatus::Applied));
        assert_eq!(m.router.upnp_enabled, Some(false));
        assert_eq!(m.router.wps_enabled, Some(false));
        assert_eq!(m.router.wan_dns, Some(vec![ip("223.5.5.5")]));
        assert_eq!(m.dns, vec![ip("192.168.1.1")]);
        assert_eq!(r.after.len(), 4);
        // 第一次保存的备份就包含修改前的配置，且早于任何修改。
        let first: FixBackup = serde_json::from_str(&m.backups[0]).unwrap();
        assert_eq!(first.router.unwrap().config.upnp_enabled, Some(true));
        assert_eq!(first.local_dns.unwrap().servers, vec![ip("192.168.1.53")]);
        assert!(first.items.iter().all(|i| !i.applied));
        let last: FixBackup = serde_json::from_str(m.backups.last().unwrap()).unwrap();
        assert!(last.items.iter().all(|i| i.applied));
    }

    #[tokio::test]
    async fn failure_injection_rolls_back_that_item_and_stops() {
        let mut m = dirty_mock();
        m.break_after = Some("RouterSetDns".into());
        let r = run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap();
        assert!(r.stopped);
        let st: Vec<ItemStatus> = r.items.iter().map(|i| i.status).collect();
        assert_eq!(
            st,
            vec![
                ItemStatus::Applied,
                ItemStatus::Applied,
                ItemStatus::RolledBack,
                ItemStatus::Skipped
            ]
        );
        assert!(r.items[2].reason.as_deref().unwrap().contains("已立即还原"));
        // DNS 恢复原值、WPS 没有被碰；之前通过自检的项保留。
        assert_eq!(m.router.wan_dns, Some(vec![ip("45.77.0.1")]));
        assert_eq!(m.router.wps_enabled, Some(true));
        assert_eq!(m.router.upnp_enabled, Some(false));
        assert!(!m.log.iter().any(|l| l.contains("RouterDisableWps")));
        let last: FixBackup = serde_json::from_str(m.backups.last().unwrap()).unwrap();
        let applied: Vec<bool> = last.items.iter().map(|i| i.applied).collect();
        assert_eq!(applied, vec![true, true, false, false]);
        // 复查只包含真正生效的项
        assert_eq!(r.after.len(), 2);
    }

    #[tokio::test]
    async fn local_failure_rolls_back() {
        let mut m = dirty_mock();
        m.break_after = Some("local".into());
        let r = run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap();
        assert_eq!(r.items[0].status, ItemStatus::RolledBack);
        assert!(r.items[1..].iter().all(|i| i.status == ItemStatus::Skipped));
        assert_eq!(m.dns, vec![ip("192.168.1.53")]);
        assert!(!m.dns_auto);
        assert_eq!(m.router.upnp_enabled, Some(true));
    }

    #[tokio::test]
    async fn apply_error_marks_failed_and_stops() {
        let mut m = dirty_mock();
        m.fail_apply = Some("RouterDisableUpnp".into());
        let r = run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap();
        assert_eq!(r.items[1].status, ItemStatus::Failed);
        assert_eq!(r.items[2].status, ItemStatus::Skipped);
        assert_eq!(m.router.wan_dns, Some(vec![ip("45.77.0.1")]));
    }

    #[tokio::test]
    async fn baseline_failure_changes_nothing() {
        let mut m = dirty_mock();
        m.baseline_broken = true;
        let e = run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap_err();
        assert!(matches!(e, FixError::BaselineFailed(_)));
        assert!(m.log.is_empty());
        assert!(m.backups.is_empty());
    }

    #[tokio::test]
    async fn rollback_restores_original_config() {
        let mut m = dirty_mock();
        let original_router = m.router.clone();
        let original_dns = m.dns.clone();
        run_apply(&mut m, actions(), vec![], backup())
            .await
            .unwrap();
        assert_ne!(m.router, original_router);
        let mut bk: FixBackup = serde_json::from_str(m.backups.last().unwrap()).unwrap();
        let r = run_rollback(&mut m, &mut bk).await;
        assert!(r.network_ok);
        assert_eq!(r.items.len(), 4);
        assert!(r.items.iter().all(|i| i.status == ItemStatus::RolledBack));
        // 逆序还原
        assert!(r.items[0].id == "router-wps-off" && r.items[3].id == "local-dns-auto");
        assert_eq!(m.router, original_router);
        assert_eq!(m.dns, original_dns);
        assert!(bk.rolled_back_at.is_some());
        // 再回滚一次：没有需要还原的
        let r2 = run_rollback(&mut m, &mut bk).await;
        assert!(r2.items.is_empty());
    }

    /// 桌面端在 tauri::async_runtime::spawn 里运行修复/回滚，future 必须是 Send。
    #[allow(dead_code)]
    fn futures_are_send(r: &Report) {
        fn is_send<T: Send>(_: &T) {}
        let o = FixOptions::default();
        let c = Confirmations::default();
        let f = apply(r, &[], FixInputs::default(), &c, &o, None);
        is_send(&f);
        let g = rollback("x", None, &o, None);
        is_send(&g);
    }

    #[test]
    fn backup_and_result_never_contain_passwords() {
        let b = FixBackup {
            router: Some(RouterBackup::default()),
            ..backup()
        };
        let j = serde_json::to_string(&b).unwrap();
        assert!(!j.to_lowercase().contains("password"));
        let r = ApplyResult {
            backup_id: None,
            items: vec![],
            before: vec![],
            after: vec![],
            stopped: false,
            message: String::new(),
            netlog: vec![],
            new_admin_password: Some(Zeroizing::new("S3cret!".into())),
        };
        assert!(!format!("{r:?}").contains("S3cret"));
        // 只在序列化给界面时出现一次
        assert!(serde_json::to_string(&r).unwrap().contains("S3cret"));
        let p = generate_password();
        assert_eq!(p.chars().count(), 20);
    }
}
