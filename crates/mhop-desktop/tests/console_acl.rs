//! 远程控制台页面的自定义命令 ACL 回归。
//!
//! /gui 与 / 通过 http://127.0.0.1:19900 加载，Tauri 会把它们当作 remote
//! origin：自定义命令没有显式 allow 权限时会被拒绝为
//! "Command ... not allowed by ACL"，前端表现就是“切换控制台”按钮点了没反应。
//! 这个测试守住两件事：capability 授权了命令，生成的 app ACL 也确实包含命令。

use serde_json::Value;

const CAPABILITIES: &str = include_str!("../capabilities/default.json");
const ACL_MANIFESTS: &str = include_str!("../gen/schemas/acl-manifests.json");

fn permission_ids() -> Vec<String> {
    let capabilities: Value = serde_json::from_str(CAPABILITIES).expect("valid capabilities JSON");
    capabilities["permissions"]
        .as_array()
        .expect("permissions array")
        .iter()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

#[test]
fn remote_console_can_open_both_surfaces() {
    let permissions = permission_ids();
    for id in [
        "allow-mh-open-quick-panel",
        "allow-mh-open-full-console",
        "allow-mh-open-full-console-at",
        "allow-mh-open-plugin-window",
        "allow-mh-open-rd-window",
        "allow-mh-close-rd-window",
        "allow-mh-open-viewer-in-browser",
        "allow-mh-open-webui-in-browser",
        "allow-mh-open-url-window",
        "allow-mh-set-locale",
    ] {
        assert!(
            permissions.iter().any(|granted| granted == id),
            "capabilities/default.json 缺少 {id}；远程控制台调用会被 ACL 拒绝"
        );
    }

    let capabilities: Value = serde_json::from_str(CAPABILITIES).expect("valid capabilities JSON");
    let urls = capabilities["remote"]["urls"]
        .as_array()
        .expect("remote urls");
    assert!(
        urls.iter()
            .any(|url| url.as_str() == Some("http://127.0.0.1:19900/*")),
        "本地控制台 URL 必须在 remote capability 中"
    );

    // 插件独立宿主窗用 `plugin-*` glob 纳入同一 capability：窗内页同样是本地
    // 控制台 origin，需要开窗/关窗与原有控制台命令权限；漏掉会表现为独立窗里
    // 按钮点了没反应。
    let windows = capabilities["windows"].as_array().expect("windows array");
    assert!(
        windows.iter().any(|w| w.as_str() == Some("plugin-*")),
        "capabilities/default.json 的 windows 必须包含 plugin-* glob"
    );
    // RD21.1：远程桌面查看器窗（rd-<sessionId>）加载 companion 回环任意端口页面，
    // 必须纳入同一 capability：不在表内的远端 URL 窗口会被 Tauri 拒载成白屏。
    assert!(
        windows.iter().any(|w| w.as_str() == Some("rd-*")),
        "capabilities/default.json 的 windows 必须包含 rd-* glob"
    );
    assert!(
        urls.iter()
            .any(|u| u.as_str() == Some("http://127.0.0.1:*")),
        "capabilities remote urls 必须包含回环任意端口（查看器页）"
    );
}

#[test]
fn generated_app_acl_allows_the_commands() {
    let acl: Value = serde_json::from_str(ACL_MANIFESTS).expect("valid ACL manifests");
    let permissions = acl["__app-acl__"]["permissions"]
        .as_object()
        .expect("app ACL permissions");

    for (permission, command) in [
        ("allow-mh-open-quick-panel", "mh_open_quick_panel"),
        ("allow-mh-open-full-console", "mh_open_full_console"),
        ("allow-mh-open-full-console-at", "mh_open_full_console_at"),
        ("allow-mh-open-plugin-window", "mh_open_plugin_window"),
        ("allow-mh-open-rd-window", "mh_open_rd_window"),
        ("allow-mh-close-rd-window", "mh_close_rd_window"),
        (
            "allow-mh-open-viewer-in-browser",
            "mh_open_viewer_in_browser",
        ),
        ("allow-mh-open-webui-in-browser", "mh_open_webui_in_browser"),
        ("allow-mh-open-url-window", "mh_open_url_window"),
        ("allow-mh-set-locale", "mh_set_locale"),
    ] {
        let allowed = permissions[permission]["commands"]["allow"]
            .as_array()
            .unwrap_or_else(|| panic!("{permission} 缺少 commands.allow"));
        assert!(
            allowed.iter().any(|value| value.as_str() == Some(command)),
            "{permission} 没有允许 {command}；检查 build.rs 的 AppManifest 命令列表"
        );
    }
}
