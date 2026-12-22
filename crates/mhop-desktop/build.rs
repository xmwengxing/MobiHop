//! Tauri v2 构建脚本（生成平台上下文与 ACL 权限）。

fn main() {
    // 控制台页面是远程 URL（http://127.0.0.1:19900），Tauri 会把它的 IPC
    // 当作 remote origin 处理：没有显式 app ACL 时，自定义命令一律返回
    // “Command ... not allowed by ACL”，表现就是两个「切换控制台」按钮点了没反应。
    //
    // 这里让 tauri-build 为下列 8 个桌面壳命令生成 allow/deny 权限文件，再由
    // capabilities/default.json 显式授予本地控制台页面。
    let attributes =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "mh_open_quick_panel",
            "mh_open_full_console",
            "mh_open_full_console_at",
            "mh_open_plugin_window",
            "mh_open_rd_window",
            "mh_close_rd_window",
            "mh_open_viewer_in_browser",
            "mh_open_webui_in_browser",
            "mh_open_url_window",
            "mh_set_locale",
        ]));
    tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
