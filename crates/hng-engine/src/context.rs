//! 一次体检的运行上下文：安全边界、网络信息、选项、本软件联网记录、进度回调。

use crate::model::{NetLogEntry, NetworkSummary};
use crate::netinfo::LocalNet;
use crate::scope::Scope;
use std::sync::{Arc, Mutex};

/// 进度回调：(阶段名称, 0–100 百分比)。
pub type ProgressFn = Arc<dyn Fn(&str, u8) + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Options {
    /// 深度体检：全端口扫描（约 15 分钟）。
    pub deep: bool,
    /// 允许访问外部服务（DoH、TLS 站点、HTTP 探针）。关闭后只做局域网内检测，对应的项标灰。
    pub allow_internet: bool,
    /// 用户在体检前确认“这是我自己的网络”。未确认时引擎拒绝主动扫描。
    pub confirmed_own_network: bool,
    /// 用户输入的 WiFi 密码（只在内存中评估强度，用后清零）。
    pub wifi_password: Option<zeroize::Zeroizing<String>>,
    /// 每台设备的并发连接上限（保护低端 IoT 设备）。
    pub per_host_concurrency: usize,
    /// 全局并发上限。
    pub global_concurrency: usize,
    /// 用户提供的路由器/光猫管理凭据（用于登录检测；用后清零）。
    pub router_credentials: Option<RouterCredentials>,
    /// 是否尝试少量“公开出厂默认口令”登录（默认关闭；会在路由器日志留下登录记录）。
    pub try_default_router_password: bool,
}

/// 用户提供的路由器/光猫管理凭据。口令用 `Zeroizing` 包裹，`Debug` 时不打印明文。
#[derive(Clone)]
pub struct RouterCredentials {
    pub username: String,
    pub password: zeroize::Zeroizing<String>,
}

impl std::fmt::Debug for RouterCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouterCredentials")
            .field("username", &self.username)
            .field("password", &"<已隐藏>")
            .finish()
    }
}

impl Default for Options {
    fn default() -> Self {
        Options {
            deep: false,
            allow_internet: true,
            confirmed_own_network: false,
            wifi_password: None,
            per_host_concurrency: 32,
            global_concurrency: 384,
            router_credentials: None,
            try_default_router_password: false,
        }
    }
}

#[derive(Clone)]
pub struct Context {
    pub scope: Scope,
    pub net: LocalNet,
    pub opts: Options,
    netlog: Arc<Mutex<Vec<NetLogEntry>>>,
    progress: Option<ProgressFn>,
}

impl Context {
    pub fn new(net: LocalNet, scope: Scope, opts: Options, progress: Option<ProgressFn>) -> Self {
        Context {
            scope,
            net,
            opts,
            netlog: Arc::new(Mutex::new(vec![])),
            progress,
        }
    }

    pub fn progress(&self, stage: &str, pct: u8) {
        if let Some(p) = &self.progress {
            p(stage, pct.min(100));
        }
    }

    /// 记录本软件的每一次对外（局域网以外）联网，供用户审查。
    pub fn log_net(
        &self,
        destination: impl Into<String>,
        purpose: impl Into<String>,
        sent: u64,
        recv: u64,
    ) {
        let e = NetLogEntry {
            time: crate::util::now_rfc3339(),
            destination: destination.into(),
            purpose: purpose.into(),
            bytes_sent: sent,
            bytes_received: recv,
        };
        if let Ok(mut v) = self.netlog.lock() {
            v.push(e);
        }
    }

    pub fn take_netlog(&self) -> Vec<NetLogEntry> {
        self.netlog.lock().map(|v| v.clone()).unwrap_or_default()
    }

    pub fn summary(&self) -> NetworkSummary {
        self.net.summary()
    }
}
