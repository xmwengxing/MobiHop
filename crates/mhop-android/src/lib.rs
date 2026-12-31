//! MobiHop Android 移动端薄 JNI 桥（`libmhop_android.so`）。
//!
//! 重构后手机端直接嵌入桌面同一个 `mobihop-node` + `mhop-rpc` 控制面，
//! 不再维护第二套数据面/打洞/中继装配。本 crate 只负责：
//! - 托管节点启停（`nativeStartNode` / `nativeStopNode`）；
//! - 回环控制 API 端点与令牌查询（`nativeControlEndpoint`）；
//! - `VpnService` TUN fd 挂载与热替换（`nativeAttachTun` / `nativeDetachTun`）；
//! - `VpnService.protect(fd)` 回调接线与 `ConnectivityManager` 平台事实推送。
//!
//! JNI 契约：所有 `native*` 方法返回 JSON 字符串（`{"ok":true,...}` 或
//! `{"ok":false,"error":"..."}`），Rust 侧 `catch_unwind` 兜住 panic 转为错误 JSON。

pub mod facts;
pub mod quic;
pub mod runtime;

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};

mod jni_bridge {
    use super::*;
    use jni::objects::{JClass, JObject, JString, JValue};
    use jni::sys::{jint, jlong, jstring};
    use jni::JNIEnv;

    fn respond(env: &mut JNIEnv, body: impl FnOnce() -> Value) -> jstring {
        let payload = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
            Ok(value) => value.to_string(),
            Err(panic_payload) => {
                let detail = panic_payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| panic_payload.downcast_ref::<String>().map(|s| s.as_str()))
                    .unwrap_or("未知原生 panic");
                json!({"ok": false, "error": format!("原生层 panic: {detail}")}).to_string()
            }
        };
        match env.new_string(payload) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    fn read_string(env: &mut JNIEnv, value: &JString) -> Result<String, String> {
        env.get_string(value)
            .map(|s| s.to_string_lossy().into_owned())
            .map_err(|e| format!("读取 Java 字符串失败: {e}"))
    }

    fn read_optional_string(env: &mut JNIEnv, value: &JString) -> Result<Option<String>, String> {
        if value.is_null() {
            return Ok(None);
        }
        let s = read_string(env, value)?;
        if s.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(s))
        }
    }

    fn install_socket_protector(env: &mut JNIEnv, vpn_service: &JObject) -> Result<(), String> {
        if vpn_service.is_null() {
            mobihop_transport::clear_android_socket_protector();
            return Ok(());
        }
        let jvm = env
            .get_java_vm()
            .map_err(|e| format!("获取 JavaVM 失败: {e}"))?;
        let global = env
            .new_global_ref(vpn_service)
            .map_err(|e| format!("持有 VpnService GlobalRef 失败: {e}"))?;
        mobihop_transport::set_android_socket_protector(Arc::new(move |fd| {
            let Ok(mut thread_env) = jvm.attach_current_thread() else {
                return false;
            };
            thread_env
                .call_method(global.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)])
                .and_then(|v| v.z())
                .unwrap_or(false)
        }));
        Ok(())
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeVersion<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
    ) -> jstring {
        respond(&mut env, || {
            json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "abi": std::env::consts::ARCH,
                "os": std::env::consts::OS,
            })
        })
    }

    /// 启动失败（含 panic 展开）时清空全局 socket protector，成功时 `keep = true` 交还成功路径。
    struct ProtectorGuard {
        keep: bool,
    }

    impl Drop for ProtectorGuard {
        fn drop(&mut self) {
            if !self.keep {
                mobihop_transport::clear_android_socket_protector();
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeStartNode<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        data_dir: JString<'local>,
        legacy_dir: JString<'local>,
        facts_json: JString<'local>,
        vpn_service: JObject<'local>,
    ) -> jstring {
        let data_dir = read_string(&mut env, &data_dir);
        let legacy_dir = read_optional_string(&mut env, &legacy_dir);
        let facts_json = read_optional_string(&mut env, &facts_json);
        // 先校验字符串参数再安装 protector：参数读取失败不应替换/清掉现有回调。
        let (data_dir, legacy_dir, facts_json) = match (data_dir, legacy_dir, facts_json) {
            (Ok(d), Ok(l), Ok(f)) => (d, l, f),
            (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
                return respond(&mut env, || json!({"ok": false, "error": e}));
            }
        };
        let protector_res = install_socket_protector(&mut env, &vpn_service);

        respond(&mut env, || {
            if let Err(err) = protector_res {
                return json!({"ok": false, "error": err});
            }
            let mut guard = ProtectorGuard { keep: false };
            let legacy_path = legacy_dir.as_deref().map(Path::new);
            match runtime::start_node(Path::new(&data_dir), legacy_path, facts_json.as_deref()) {
                Ok(node) => match node.endpoint_json() {
                    Ok(v) => {
                        guard.keep = true;
                        v
                    }
                    Err(e) => {
                        let _ = runtime::stop_node(node.handle);
                        json!({"ok": false, "error": e})
                    }
                },
                Err(err) => json!({"ok": false, "error": err}),
            }
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeControlEndpoint<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) -> jstring {
        respond(&mut env, || {
            if handle <= 0 {
                return json!({"ok": false, "error": "无效节点句柄"});
            }
            match runtime::get_node(handle as u64) {
                Some(node) => match node.endpoint_json() {
                    Ok(v) => v,
                    Err(e) => json!({"ok": false, "error": e}),
                },
                None => json!({"ok": false, "error": "节点未运行"}),
            }
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeAttachTun<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        handle: jlong,
        fd: jint,
        name: JString<'local>,
        mtu: jint,
    ) -> jstring {
        let name = read_optional_string(&mut env, &name);
        respond(&mut env, || {
            #[cfg(unix)]
            {
                let name = match name {
                    Ok(v) => v.unwrap_or_else(|| "tun0".to_string()),
                    Err(err) => return json!({"ok": false, "error": err}),
                };
                let mtu = u16::try_from(mtu).unwrap_or(1400);
                // SAFETY: 契约见 runtime::attach_tun —— Java 侧 detachFd 移交所有权。
                match unsafe { runtime::attach_tun(handle.max(0) as u64, fd, &name, mtu) } {
                    Ok(()) => json!({"ok": true, "attached": true}),
                    Err(err) => json!({"ok": false, "error": err}),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = (handle, fd, name, mtu);
                json!({"ok": false, "error": "TUN 挂载仅在 Android/Unix 上可用"})
            }
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeDetachTun<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) -> jstring {
        respond(&mut env, || {
            match runtime::detach_tun(handle.max(0) as u64) {
                Ok(()) => json!({"ok": true, "attached": false}),
                Err(err) => json!({"ok": false, "error": err}),
            }
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeUpdatePlatformFacts<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        handle: jlong,
        facts_json: JString<'local>,
    ) -> jstring {
        let raw = read_string(&mut env, &facts_json);
        respond(&mut env, || match raw {
            Err(err) => json!({"ok": false, "error": err}),
            Ok(raw) => match runtime::update_platform_facts(handle.max(0) as u64, &raw) {
                Ok((ifaces, subnets)) => json!({
                    "ok": true,
                    "interfaces": ifaces,
                    "subnets": subnets,
                }),
                Err(err) => json!({"ok": false, "error": err}),
            },
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_mobihop_android_core_NativeCore_nativeStopNode<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        handle: jlong,
    ) -> jstring {
        respond(&mut env, || {
            match runtime::stop_node(handle.max(0) as u64) {
                Ok(()) => {
                    // 仅在确实停掉节点、且没有其它托管节点时清空 protector；
                    // 无效句柄 / 停止失败不得误伤仍在运行的节点。
                    if !runtime::has_running_nodes() {
                        mobihop_transport::clear_android_socket_protector();
                    }
                    json!({"ok": true, "stopped": true})
                }
                Err(err) => json!({"ok": false, "error": err}),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let leaf = format!(
            "mhop-android-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let mut candidates: Vec<PathBuf> = vec![std::env::temp_dir()];
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("target").join("mhop-android-test-tmp"));
        }
        if let Ok(dir) = std::env::var("CARGO_TARGET_TMPDIR") {
            candidates.push(PathBuf::from(dir));
        }
        for root in candidates {
            let dir = root.join(&leaf);
            if std::fs::create_dir_all(&dir).is_ok() {
                return dir;
            }
        }
        panic!("无法创建测试临时目录");
    }

    #[test]
    fn legacy_keys_are_migrated_without_overwriting_existing_or_corrupt_files() {
        let root = temp_dir("migrate");
        let legacy = root.join("core");
        let target = root.join("node");
        std::fs::create_dir_all(&legacy).unwrap();

        let id_bytes = [0x11u8; 32];
        let tun_bytes = [0x22u8; 32];
        std::fs::write(legacy.join("node-identity.key"), id_bytes).unwrap();
        std::fs::write(legacy.join("node-tunnel.key"), tun_bytes).unwrap();

        runtime::migrate_legacy_keys(&target, Some(&legacy)).unwrap();
        assert_eq!(
            std::fs::read(target.join("node-identity.key")).unwrap(),
            id_bytes
        );
        assert_eq!(
            std::fs::read(target.join("node-tunnel.key")).unwrap(),
            tun_bytes
        );

        // 修改 legacy 再次迁移：绝不覆盖已有密钥（保持 NodeId 不变）。
        std::fs::write(legacy.join("node-identity.key"), [0x99u8; 32]).unwrap();
        runtime::migrate_legacy_keys(&target, Some(&legacy)).unwrap();
        assert_eq!(
            std::fs::read(target.join("node-identity.key")).unwrap(),
            id_bytes
        );

        // 损坏长度的旧密钥被安全跳过。
        let target2 = root.join("node2");
        std::fs::write(legacy.join("node-identity.key"), b"bad-len").unwrap();
        runtime::migrate_legacy_keys(&target2, Some(&legacy)).unwrap();
        assert!(!target2.join("node-identity.key").exists());

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn ensure_node_config_creates_valid_idle_config_and_enforces_loopback_api() {
        let dir = temp_dir("cfg");
        let (cfg, path) = runtime::ensure_node_config(&dir).unwrap();
        assert!(path.exists());
        assert!(!cfg.is_network_configured());
        assert_eq!(cfg.mtu, mobihop_dataplane::MAX_PLAINTEXT as u16);
        assert!(cfg.local_api_listen.unwrap().ip().is_loopback());

        // 已有配置文件即使缺少/改坏 local_api_listen，也会强制收口回回环端口。
        std::fs::write(
            &path,
            "network_name = \"home\"\npsk = \"secret-123456\"\nlisten = \"[::]:52018\"\nvirtual_ipv4 = \"10.66.1.1/24\"\n",
        )
        .unwrap();
        let (cfg2, _) = runtime::ensure_node_config(&dir).unwrap();
        assert_eq!(cfg2.network_name, "home");
        assert_eq!(cfg2.listen.port(), 52018);
        assert!(cfg2.local_api_listen.unwrap().ip().is_loopback());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn ensure_node_config_discovers_extracted_bundled_plugins_dir() {
        let dir = temp_dir("bundled-plugins");
        let bundled = dir.join("bundled-plugins");
        std::fs::create_dir_all(&bundled).unwrap();
        // 没有 catalog.json 时不自动挂载，避免把半成品目录当成内置目录。
        let (cfg_before, _) = runtime::ensure_node_config(&dir).unwrap();
        assert!(cfg_before.bundled_plugins_dir.is_none());
        std::fs::write(bundled.join("catalog.json"), "{}").unwrap();
        let (cfg, _) = runtime::ensure_node_config(&dir).unwrap();
        assert_eq!(cfg.bundled_plugins_dir.as_deref(), Some(bundled.as_path()));

        // 配置里已显式指定目录时不被自动发现覆盖。
        std::fs::write(
            dir.join("node.toml"),
            "network_name = \"\"\npsk = \"\"\nlisten = \"[::]:0\"\nvirtual_ipv4 = \"10.77.0.1/24\"\nbundled_plugins_dir = \"/explicit/plugins\"\n",
        )
        .unwrap();
        let (cfg_explicit, _) = runtime::ensure_node_config(&dir).unwrap();
        assert_eq!(
            cfg_explicit.bundled_plugins_dir.as_deref(),
            Some(std::path::Path::new("/explicit/plugins"))
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn default_config_escapes_quotes_in_data_dir() {
        let root = temp_dir("cfg-quote");
        // 单引号在 TOML 字面量字符串里无法用 `''` 转义：旧实现会写出损坏的 node.toml。
        let dir = root.join("data'quoted");
        let (cfg, path) = runtime::ensure_node_config(&dir).unwrap();
        assert!(path.exists());
        assert_eq!(cfg.data_dir, dir);
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains("data_dir = \""));
        assert!(!raw.contains("data_dir = '"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn stop_node_rejects_unknown_handle_without_side_effects() {
        assert!(runtime::stop_node(0).is_err());
        assert!(runtime::stop_node(u64::MAX).is_err());
    }

    #[test]
    fn start_node_exposes_authenticated_control_api_and_stops_cleanly() {
        let dir = temp_dir("lifecycle");
        assert!(!runtime::has_running_nodes());
        let node = runtime::start_node(
            &dir,
            None,
            Some(
                r#"{"interfaces":[{"name":"wlan0","up":true,"addresses":["192.168.77.180/24"]}]}"#,
            ),
        )
        .unwrap();
        let endpoint = node.endpoint_json().unwrap();
        assert_eq!(endpoint["ok"], json!(true));
        assert_eq!(endpoint["tun_attached"], json!(false));

        let api_addr = node.api_addr;
        let expected_node_id = node.node_id.clone();
        let token = node.token().unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let client = reqwest::Client::new();
            let status_resp = client
                .get(format!("http://{api_addr}/api/v1/status"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert!(status_resp.status().is_success());
            let body: Value = status_resp.json().await.unwrap();
            assert_eq!(body["nodeId"], json!(expected_node_id));
            assert_eq!(body["networkEnabled"], json!(false));
            // 跨端路径层级 / STUN 刷新 / 多跳回落修复必须出现在 Android 原生库的状态契约中。
            assert!(body.get("pathTier").is_some(), "status 缺少 pathTier");
            assert!(body.get("stunProbe").is_some(), "status 缺少 stunProbe");
            assert!(body.get("edgeRoom").is_some(), "status 缺少 edgeRoom");

            // 档案接口能看到注入的物理网段（192.168.77.0/24），不会误用系统命令行。
            let profiles_resp = client
                .get(format!("http://{api_addr}/api/v1/node/profiles"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap();
            assert!(profiles_resp.status().is_success());
            let catalog: Value = profiles_resp.json().await.unwrap();
            let occupied = catalog["occupied"].as_array().unwrap();
            assert!(occupied
                .iter()
                .any(|o| o["cidr"] == "192.168.77.0/24" && o["source"] == "host"));

            // Android 原生库必须暴露路由、节点运行时、能力与日志级别控制面（供 WebView 与原生面板共用）。
            for path in [
                "/api/v1/node/config",
                "/api/v1/routes",
                "/api/v1/node/runtime",
                "/api/v1/capabilities",
                "/api/v1/logs/level",
            ] {
                let resp = client
                    .get(format!("http://{api_addr}{path}"))
                    .bearer_auth(&token)
                    .send()
                    .await
                    .unwrap();
                assert!(resp.status().is_success(), "{path} 应返回 200");
            }
            let routes: Value = client
                .get(format!("http://{api_addr}/api/v1/routes"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(routes["routes"].is_array());
            assert!(routes["warnings"].is_array());
            let caps: Value = client
                .get(format!("http://{api_addr}/api/v1/capabilities"))
                .bearer_auth(&token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(caps["schemaVersion"], json!(1));
            assert!(caps["features"]["routing.diagnostics"].is_object());
            assert!(caps["features"]["tunnel.read"].is_object());

            // Android 端创建档案后生成邀请链接：必须能通过注入的物理网卡快照确定本机可达 IPv4。
            let created: Value = client
                .post(format!("http://{api_addr}/api/v1/node/profiles"))
                .bearer_auth(&token)
                .json(&json!({
                    "confirm": true,
                    "name": "android-invite-test",
                    "networkName": "android-invite-net",
                    "psk": "0123456789abcdef0123456789abcdef",
                    "virtualIpv4": "10.88.77.1/24"
                }))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let profile_id = created["id"]
                .as_str()
                .expect("创建档案应返回 id")
                .to_string();
            let activate = client
                .post(format!(
                    "http://{api_addr}/api/v1/node/profiles/{profile_id}/activate"
                ))
                .bearer_auth(&token)
                .json(&json!({ "confirm": true }))
                .send()
                .await
                .unwrap();
            assert!(activate.status().is_success(), "激活档案应成功");
            let invite = client
                .post(format!("http://{api_addr}/api/v1/node/invite"))
                .bearer_auth(&token)
                .json(&json!({ "confirm": true }))
                .send()
                .await
                .unwrap();
            assert!(invite.status().is_success(), "Android 端邀请生成应成功");
            let invite: Value = invite.json().await.unwrap();
            let uri = invite["uri"].as_str().expect("邀请应返回 uri");
            assert!(
                uri.starts_with("mobihop://join/v1/"),
                "邀请链接格式异常: {uri}"
            );
        });

        runtime::stop_node(node.handle).unwrap();
        assert!(runtime::get_node(node.handle).is_none());
        assert!(!runtime::has_running_nodes());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn attach_tun_rejects_negative_fd_and_closes_fd_on_unknown_handle() {
        use std::os::unix::io::IntoRawFd;
        use std::os::unix::net::UnixDatagram;

        assert!(unsafe { runtime::attach_tun(999_999, -1, "tun0", 1400) }.is_err());

        let (_peer, sock) = UnixDatagram::pair().unwrap();
        let fd = sock.into_raw_fd();
        assert!(unsafe { runtime::attach_tun(999_999, fd, "tun0", 1400) }.is_err());
        // fd 已被 attach_tun 的失败路径关闭：再次 close 应得到 EBADF。
        let rc = unsafe { libc::close(fd) };
        assert_eq!(rc, -1);
    }
}
