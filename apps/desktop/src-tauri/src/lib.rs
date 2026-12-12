//! HomeNet Guard 家网卫士 桌面版：用 Tauri 2 包装 `hng-engine` 检测引擎。
//!
//! 安全约定：
//! - WiFi 密码一进入后端就包进 `Zeroizing`，从不记录日志、从不写盘，用完即清零；
//! - 报告文件由 Rust 写入，前端只能通过系统“另存为”对话框选择位置；
//! - 本程序不监听任何网络端口（页面通过 Tauri 自定义协议加载，不启动本地服务器）；
//! - 一键修复：路由器管理密码同样立即 `Zeroizing`；只修复用户逐项确认的项，引擎会再次校验。
#![forbid(unsafe_code)]

use hng_engine::context::{Options, ProgressFn};
use hng_engine::model::Report;
use hng_engine::remedy::{
    ApplyResult, Confirmations, FixAction, FixInputs, FixOptions, RollbackResult,
};
use hng_engine::store::Store;
use serde::Serialize;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

/// 应用状态：同一时间只允许一次体检或一次修复；保留最近一次报告用于导出和一键修复。
#[derive(Default)]
pub struct AppState {
    scanning: Arc<AtomicBool>,
    fixing: Arc<AtomicBool>,
    last_report: Mutex<Option<Report>>,
}

/// 发给前端的进度事件 `scan-progress`。
#[derive(Clone, Serialize)]
struct ProgressPayload {
    stage: String,
    pct: u8,
}

/// 体检结束（无论成功、失败还是 panic）时释放“正在体检”标记。
struct ScanGuard(Arc<AtomicBool>);

impl Drop for ScanGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// 一键体检。`wifi_password` 可选，只在内存中评估强度；`router_*` 为可选的登录检测参数。
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    deep: bool,
    allow_internet: bool,
    confirmed: bool,
    wifi_password: Option<String>,
    router_user: Option<String>,
    router_password: Option<String>,
    try_default_router_password: Option<bool>,
) -> Result<Report, String> {
    // 立即包进 Zeroizing：无论后面走哪条分支返回，这块内存都会被清零。
    let wifi_password: Option<Zeroizing<String>> = wifi_password.map(Zeroizing::new);
    let wifi_password = wifi_password.filter(|p| !p.is_empty());
    // 路由器管理密码同样立即包进 Zeroizing。
    let router_password: Option<Zeroizing<String>> = router_password
        .map(Zeroizing::new)
        .filter(|p| !p.is_empty());
    let router_credentials =
        router_password.map(|password| hng_engine::context::RouterCredentials {
            username: router_user
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "admin".into()),
            password,
        });
    let try_default_router_password = try_default_router_password.unwrap_or(false);

    if !confirmed {
        return Err("请先勾选“这是我自己的网络”。本软件只检测你自己的家庭网络。".into());
    }
    if state
        .scanning
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有一次体检正在进行，请等待完成。".into());
    }
    let _guard = ScanGuard(state.scanning.clone());

    let opts = Options {
        deep,
        allow_internet,
        confirmed_own_network: confirmed,
        wifi_password,
        router_credentials,
        try_default_router_password,
        ..Default::default()
    };

    let emitter = app.clone();
    let progress: ProgressFn = Arc::new(move |stage: &str, pct: u8| {
        let _ = emitter.emit(
            "scan-progress",
            ProgressPayload {
                stage: stage.to_string(),
                pct: pct.min(100),
            },
        );
    });

    // 在独立任务中运行引擎，避免引擎内部 panic 直接打断命令处理。
    let handle = tauri::async_runtime::spawn(async move {
        hng_engine::scan::run(opts, Some(progress), None).await
    });
    let report = match handle.await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => return Err("体检过程中出现内部错误，请重试。".into()),
    };

    if let Ok(mut last) = state.last_report.lock() {
        *last = Some(report.clone());
    }
    Ok(report)
}

/// 把可选的路由器凭据包装起来：口令一进入后端就放进 `Zeroizing`。
fn router_creds(
    user: Option<String>,
    password: Option<String>,
) -> Option<hng_engine::context::RouterCredentials> {
    let password: Option<Zeroizing<String>> =
        password.map(Zeroizing::new).filter(|p| !p.is_empty());
    password.map(|password| hng_engine::context::RouterCredentials {
        username: user
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "admin".into()),
        password,
    })
}

fn fix_progress(app: &AppHandle) -> ProgressFn {
    let emitter = app.clone();
    Arc::new(move |stage: &str, pct: u8| {
        let _ = emitter.emit(
            "fix-progress",
            ProgressPayload {
                stage: stage.to_string(),
                pct: pct.min(100),
            },
        );
    })
}

/// 一键修复：由最近一次报告推导修复计划（含不支持的项及原因）。
#[tauri::command]
fn plan_fixes(state: State<'_, AppState>) -> Result<Vec<FixAction>, String> {
    let last = state
        .last_report
        .lock()
        .map_err(|_| "内部状态错误".to_string())?;
    let r = last.as_ref().ok_or("还没有体检报告，请先完成一次体检。")?;
    Ok(hng_engine::remedy::plan(r))
}

/// 一键修复：只修复用户在确认对话框里逐项勾选的项（`ids` 与 `confirmed_ids` 必须一致），
/// 未在真机验证的项还需要 `unverified_acknowledged`。引擎会再次校验这些条件。
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn apply_fixes(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    confirmed_ids: Vec<String>,
    unverified_acknowledged: bool,
    allow_internet: bool,
    router_user: Option<String>,
    router_password: Option<String>,
) -> Result<ApplyResult, String> {
    let router_credentials = router_creds(router_user, router_password);
    if state.scanning.load(Ordering::SeqCst) {
        return Err("体检进行中，请等体检结束后再修复。".into());
    }
    if state
        .fixing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有一次修复正在进行，请等待完成。".into());
    }
    let _guard = ScanGuard(state.fixing.clone());
    let report = {
        let last = state
            .last_report
            .lock()
            .map_err(|_| "内部状态错误".to_string())?;
        last.clone().ok_or("还没有体检报告，请先完成一次体检。")?
    };
    let conf = Confirmations {
        confirmed_ids,
        unverified_acknowledged,
    };
    let opts = FixOptions {
        allow_internet,
        store_dir: None,
    };
    let inputs = FixInputs {
        router_credentials,
        new_admin_password: None,
    };
    let progress = fix_progress(&app);
    let handle = tauri::async_runtime::spawn(async move {
        hng_engine::remedy::apply(&report, &ids, inputs, &conf, &opts, Some(progress)).await
    });
    match handle.await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("修复过程中出现内部错误。已修改的项可在“设置”中用备份回滚。".into()),
    }
}

/// 撤销修复：从加密备份一键回滚。
#[tauri::command]
async fn rollback_fixes(
    app: AppHandle,
    state: State<'_, AppState>,
    backup_id: String,
    allow_internet: bool,
    router_user: Option<String>,
    router_password: Option<String>,
) -> Result<RollbackResult, String> {
    let creds = router_creds(router_user, router_password);
    if state
        .fixing
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("已有一次修复正在进行，请等待完成。".into());
    }
    let _guard = ScanGuard(state.fixing.clone());
    let opts = FixOptions {
        allow_internet,
        store_dir: None,
    };
    let progress = fix_progress(&app);
    let handle = tauri::async_runtime::spawn(async move {
        hng_engine::remedy::rollback(&backup_id, creds, &opts, Some(progress)).await
    });
    match handle.await {
        Ok(Ok(r)) => Ok(r),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("撤销过程中出现内部错误，请重试。".into()),
    }
}

/// 导出最近一次报告。弹出系统“另存为”对话框，由 Rust 写文件。
/// 返回保存路径；用户取消时返回 `None`。
#[tauri::command]
async fn export_report(
    app: AppHandle,
    state: State<'_, AppState>,
    format: String,
) -> Result<Option<String>, String> {
    let (ext, filter_name) = match format.as_str() {
        "html" => ("html", "HTML 报告"),
        "json" => ("json", "JSON 数据"),
        _ => return Err("不支持的导出格式".into()),
    };
    let content = {
        let last = state
            .last_report
            .lock()
            .map_err(|_| "内部状态错误".to_string())?;
        let r = last.as_ref().ok_or("还没有体检报告，请先完成一次体检。")?;
        if ext == "html" {
            hng_engine::report::to_html(r)
        } else {
            hng_engine::report::to_json(r)
        }
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("导出体检报告")
        .set_file_name(format!("家庭网络体检报告.{ext}"))
        .add_filter(filter_name, &[ext])
        .save_file(move |p| {
            let _ = tx.send(p);
        });
    let Some(picked) = rx.await.map_err(|_| "对话框已关闭".to_string())? else {
        return Ok(None);
    };
    let mut path = picked
        .into_path()
        .map_err(|_| "无法使用所选位置，请选择本机上的文件夹。".to_string())?;
    if path.extension().is_none() {
        path.set_extension(ext);
    }
    let shown = path.display().to_string();
    tauri::async_runtime::spawn_blocking(move || std::fs::write(&path, content))
        .await
        .map_err(|_| "写入文件失败".to_string())?
        .map_err(|e| format!("写入文件失败：{e}"))?;
    Ok(Some(shown))
}

/// 清除本机数据：删除引擎保存的加密设备清单（先删密钥），并丢弃内存中的报告。
#[tauri::command]
fn wipe_data(state: State<'_, AppState>) -> Result<(), String> {
    if state.scanning.load(Ordering::SeqCst) || state.fixing.load(Ordering::SeqCst) {
        return Err("体检或修复进行中，请等结束后再清除数据。".into());
    }
    let store = Store::open(Store::default_dir()).map_err(|e| format!("清除失败：{e}"))?;
    store.wipe().map_err(|e| format!("清除失败：{e}"))?;
    if let Ok(mut last) = state.last_report.lock() {
        *last = None;
    }
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            start_scan,
            export_report,
            wipe_data,
            plan_fixes,
            apply_fixes,
            rollback_fixes
        ])
        .run(tauri::generate_context!())
        .expect("启动 HomeNet Guard 失败");
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 前端测试用的样例报告必须与引擎的数据模型保持一致。
    #[test]
    fn sample_fixture_matches_engine_model() {
        let r: Report = serde_json::from_str(include_str!("../../tests/sample-report.json"))
            .expect("tests/sample-report.json 与 hng_engine::model::Report 不一致");
        assert_eq!(r.findings.len(), 4);
        let html = hng_engine::report::to_html(&r);
        assert!(
            !html.contains("<script>alert"),
            "导出的 HTML 必须转义设备内容"
        );
    }
}
