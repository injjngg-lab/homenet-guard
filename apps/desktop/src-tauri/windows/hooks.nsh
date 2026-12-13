; 家网卫士 NSIS 安装器钩子（tauri.conf.json → bundle.windows.nsis.installerHooks）。
;
; Tauri 自带的“删除应用程序数据”复选框只删除 %APPDATA% / %LOCALAPPDATA% 下以应用标识
; （org.homenetguard.app）命名的目录（WebView2 缓存等）。检测引擎的加密设备清单、密钥和
; 修复备份保存在 %LOCALAPPDATA%\HomeNetGuard（见 crates/hng-engine/src/store.rs 的
; Store::default_dir），这里一并删除。
;
; 只有用户勾选了复选框（或命令行带 /DELETEAPPDATA）且不是升级时才删除：升级时保留数据。
; 用户自己导出到别处的报告文件不在这里，卸载程序不会去动。

!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    SetShellVarContext current
    RmDir /r "$LOCALAPPDATA\HomeNetGuard"
    ; 系统没有 LOCALAPPDATA 时引擎会退回临时目录。
    RmDir /r "$TEMP\HomeNetGuard"
  ${EndIf}
!macroend
