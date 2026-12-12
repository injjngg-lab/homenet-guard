fn main() {
    // 显式声明应用命令清单：只有在 capabilities 中授权的命令才能被前端调用。
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "start_scan",
            "export_report",
            "wipe_data",
            "plan_fixes",
            "apply_fixes",
            "rollback_fixes",
        ]),
    ))
    .expect("failed to run tauri-build");
}
