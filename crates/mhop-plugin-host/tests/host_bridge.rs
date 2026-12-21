//! 桥接层（`host-bridge` feature）的行为回归。
//!
//! 这一层是插件 Host Function 与 `mobihop-host` 真实运行时之间的唯一通道。
//! 这里验证两件容易出错、且会直接表现为“插件用不了”的事：
//! 1. 事件订阅必须成功——宿主在加载阶段就会自动订阅 Manifest 声明的主题，
//!    后端一旦报错，声明了 `events_subscribe` 的插件会直接加载失败；
//! 2. 未实现的能力必须声明为 unsupported，而不是假成功或含糊的 backend error。

#![cfg(all(feature = "plugin-wasm", feature = "host-bridge"))]

use std::sync::Arc;

use mhop_plugin::Permissions;
use mhop_plugin_host::{
    HostCapability, HostCapabilitySupport, HostPolicy, HostServices, MobiHopHostServices,
    HOST_STATUS_OK, HOST_STATUS_UNSUPPORTED,
};
use mobihop_host::{HostConfig as MobihopHostConfig, HostRuntime};

#[test]
fn bridge_declares_capabilities_and_subscribes_events() {
    let dir = std::env::temp_dir().join(format!("mhop-bridge-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let runtime =
        Arc::new(HostRuntime::new(MobihopHostConfig::new("inst-bridge-test", &dir)).unwrap());
    let tokio_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let handle = tokio_runtime.handle().clone();
    let bridge = Arc::new(MobiHopHostServices::new(runtime, handle));
    let _ = &tokio_runtime;

    // 能力声明：Phase 7 三个域实现；UDP 旁路与节点元数据未实现。
    assert_eq!(
        bridge.host_capability_support(HostCapability::HostSessions),
        HostCapabilitySupport::Supported
    );
    assert_eq!(
        bridge.host_capability_support(HostCapability::HostTerminal),
        HostCapabilitySupport::Supported
    );
    assert_eq!(
        bridge.host_capability_support(HostCapability::HostWebproxy),
        HostCapabilitySupport::Supported
    );
    assert_eq!(
        bridge.host_capability_support(HostCapability::RegisterUdpHook),
        HostCapabilitySupport::Unsupported
    );
    assert_eq!(
        bridge.host_capability_support(HostCapability::UpdateNodeMeta),
        HostCapabilitySupport::Unsupported
    );

    let policy = HostPolicy::new(
        "com.example.bridge-test",
        Permissions {
            network_udp_hook_ports: vec![25565],
            events_subscribe: vec!["session.output".into()],
            gossip_meta_keys: vec!["region".into()],
            ..Permissions::default()
        },
        bridge.clone(),
    );

    // 事件订阅必须成功：否则宿主加载阶段的自动订阅会让插件直接加载失败。
    assert_eq!(policy.subscribe_event("session.output"), HOST_STATUS_OK);
    assert_eq!(policy.unsubscribe_event("session.output"), HOST_STATUS_OK);

    // 未实现的能力返回明确的 unsupported，不是假成功。
    assert_eq!(policy.register_udp_hook(25565), HOST_STATUS_UNSUPPORTED);
    assert_eq!(
        policy.update_node_meta("region", "eu"),
        HOST_STATUS_UNSUPPORTED
    );

    drop(tokio_runtime);
    let _ = std::fs::remove_dir_all(&dir);
}
