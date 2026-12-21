//! P2.7：`ip -o monitor` 事件订阅的确定性单测。
//!
//! 覆盖：monitor 行解析（addr add/del、link up/down）、事件去重（同一事件不重复
//! 触发重探测）、订阅失败 / 进程退出自动回退到既有 2s 轮询。
//! 解析器与去重都是纯逻辑；不依赖真实 netns / `ip` 命令（除「启动失败」用不存在的程序）。

use std::collections::{BTreeMap, BTreeSet};

use mobihop_node::network::{parse_linux_monitor_line, OsNetworkMonitor};
use mobihop_node::path::{NetworkEvent, NetworkMonitor};

fn event(s: &str) -> Option<NetworkEvent> {
    parse_linux_monitor_line(s)
}

// ---------------------------------------------------------------------------
// 1. monitor 行解析
// ---------------------------------------------------------------------------

const ADDR_ADD: &str = "3: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global wlan0\\       valid_lft forever preferred_lft forever";
const ADDR_DEL: &str =
    "Deleted 3: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global wlan0";
const ADDR_V6: &str =
    "2: eth0    inet6 2001:db8::5/64 scope global \\       valid_lft forever preferred_lft forever";
const LINK_UP: &str = "3: wlan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group default qlen 1000";
const LINK_DOWN: &str =
    "3: wlan0: <BROADCAST,MULTICAST> mtu 1500 qdisc mq state DOWN mode DEFAULT group default";

#[test]
fn parses_address_add_and_delete() {
    assert_eq!(
        event(ADDR_ADD),
        Some(NetworkEvent::AddressChanged {
            interface: "wlan0".into()
        })
    );
    assert_eq!(
        event(ADDR_DEL),
        Some(NetworkEvent::AddressChanged {
            interface: "wlan0".into()
        }),
        "Deleted 前缀也应归一为 AddressChanged"
    );
    assert_eq!(
        event(ADDR_V6),
        Some(NetworkEvent::AddressChanged {
            interface: "eth0".into()
        })
    );
}

#[test]
fn parses_link_up_and_down() {
    assert_eq!(
        event(LINK_UP),
        Some(NetworkEvent::InterfaceUp {
            interface: "wlan0".into()
        })
    );
    assert_eq!(
        event(LINK_DOWN),
        Some(NetworkEvent::InterfaceDown {
            interface: "wlan0".into()
        })
    );
}

/// 真机 `ip -o monitor` 原始行回归（pq-* netns，2026-11-12）。
///
/// 链路 up 的过渡帧会出现 `<NO-CARRIER,...,UP,LOWER_UP> ... state DOWN`：
/// flags 仍含 UP，但内核明确报 state DOWN。显式 state 必须优先，否则会产出
/// 虚假的 InterfaceUp（真机实测发现的解析缺陷，已修）。
#[test]
fn real_monitor_lines_explicit_state_wins_over_flags() {
    const DOWN: &str = r"245: pq-va@if244: <BROADCAST,MULTICAST> mtu 1500 qdisc noqueue state DOWN group default \    link/ether 6a:20:2d:b6:82:5d brd ff:ff:ff:ff:ff:ff link-netns pq-b";
    const DEL: &str = r"Deleted 245: pq-va    inet6 fe80::6820:2dff:feb6:825d/64 scope link \       valid_lft forever preferred_lft forever";
    const TRANSIENT: &str = r"245: pq-va@if244: <NO-CARRIER,BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state DOWN group default \    link/ether 6a:20:2d:b6:82:5d brd ff:ff:ff:ff:ff:ff link-netns pq-b";
    const UP: &str = r"245: pq-va@if244: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP group default \    link/ether 6a:20:2d:b6:82:5d brd ff:ff:ff:ff:ff:ff link-netns pq-b";

    assert_eq!(
        event(DOWN),
        Some(NetworkEvent::InterfaceDown {
            interface: "pq-va@if244".into()
        })
    );
    assert_eq!(
        event(DEL),
        Some(NetworkEvent::AddressChanged {
            interface: "pq-va".into()
        })
    );
    assert_eq!(
        event(TRANSIENT),
        Some(NetworkEvent::InterfaceDown {
            interface: "pq-va@if244".into()
        }),
        "显式 state DOWN 必须优先于 flags 里的 UP"
    );
    assert_eq!(
        event(UP),
        Some(NetworkEvent::InterfaceUp {
            interface: "pq-va@if244".into()
        })
    );
}

#[test]
fn unrecognised_lines_produce_no_fake_events() {
    for garbage in [
        "",
        "   ",
        "garbage",
        "something without index",
        "1: lo    inet 127.0.0.1/8 scope host lo", // 合法但会被解析为 AddressChanged(lo)
    ] {
        // 只断言「不 panic」；空/垃圾行不得产出事件由下面单独核对。
        let _ = event(garbage);
    }
    assert_eq!(event(""), None);
    assert_eq!(event("   "), None);
    assert_eq!(event("garbage"), None);
    assert_eq!(event("something without index"), None);
    // 既非 addr 行、又无 UP/DOWN 标志的 link 行 → 不误报。
    assert_eq!(event("4: eth9: <BROADCAST> mtu 1500 qdisc noqueue"), None);
}

// ---------------------------------------------------------------------------
// 2. 事件去重
// ---------------------------------------------------------------------------

#[test]
fn duplicate_events_in_one_period_trigger_once() {
    let monitor = OsNetworkMonitor::default();
    monitor.push_event(NetworkEvent::AddressChanged {
        interface: "eth0".into(),
    });
    monitor.push_event(NetworkEvent::AddressChanged {
        interface: "eth0".into(),
    }); // 完全重复
    monitor.push_event(NetworkEvent::InterfaceDown {
        interface: "eth0".into(),
    });
    monitor.push_event(NetworkEvent::InterfaceUp {
        interface: "wlan0".into(),
    });

    let drained = monitor.drain_events();
    assert_eq!(drained.len(), 3, "相同事件只保留一次：{drained:?}");
    assert_eq!(
        drained[0],
        NetworkEvent::AddressChanged {
            interface: "eth0".into()
        }
    );
    assert_eq!(
        drained[1],
        NetworkEvent::InterfaceDown {
            interface: "eth0".into()
        }
    );
    assert_eq!(
        drained[2],
        NetworkEvent::InterfaceUp {
            interface: "wlan0".into()
        }
    );
    assert!(monitor.drain_events().is_empty(), "已消费的事件不重复投递");
}

#[test]
fn dedup_window_resets_each_poll_period() {
    let monitor = OsNetworkMonitor::default();
    let ev = NetworkEvent::InterfaceDown {
        interface: "eth0".into(),
    };
    monitor.push_event(ev.clone());
    assert_eq!(monitor.drain_events(), vec![ev.clone()]);

    // 下一个 poll 周期：同一事件可再次触发（不是永久抑制）。
    monitor.push_event(ev.clone());
    assert_eq!(monitor.drain_events(), vec![ev]);
}

#[test]
fn poll_in_event_mode_drains_without_os_sampling() {
    let monitor = OsNetworkMonitor::default();
    monitor.set_subscription_mode(true);
    monitor.push_event(NetworkEvent::InterfaceUp {
        interface: "eth0".into(),
    });
    // 事件模式下 poll() 只取内核事件，不跑 `ip addr/link show` 快照。
    let events = monitor.poll();
    assert_eq!(
        events,
        vec![NetworkEvent::InterfaceUp {
            interface: "eth0".into()
        }]
    );
    assert!(monitor.poll().is_empty());
}

// ---------------------------------------------------------------------------
// 3. 订阅失败 / 回退路径
// ---------------------------------------------------------------------------

#[tokio::test]
async fn subscription_start_failure_falls_back_to_polling() {
    let monitor = OsNetworkMonitor::default();
    assert!(!monitor.is_subscribed(), "默认即轮询回退态");
    // 不存在的程序 → spawn 失败 → 自动回退。
    monitor
        .subscribe_with("pq-no-such-network-monitor-binary", &[])
        .await;
    assert!(!monitor.is_subscribed(), "订阅启动失败后必须回退到 2s 轮询");
}

/// 进程立刻退出（stdout EOF）→ 回退轮询，且退出前输出的一行仍被解析投递。
#[tokio::test]
async fn subscription_process_exit_falls_back_to_polling() {
    #[cfg(target_os = "windows")]
    let (program, args): (&str, &[&str]) = (
        "cmd",
        &[
            "/C",
            "echo 3: wlan0    inet 192.168.1.7/24 scope global wlan0",
        ],
    );
    #[cfg(not(target_os = "windows"))]
    let (program, args): (&str, &[&str]) = (
        "sh",
        &[
            "-c",
            "echo '3: wlan0    inet 192.168.1.7/24 scope global wlan0'",
        ],
    );

    let monitor = OsNetworkMonitor::default();
    monitor.subscribe_with(program, args).await;
    assert!(
        !monitor.is_subscribed(),
        "子进程退出（EOF）后必须回退轮询：避免事件源静默消失"
    );
    let events = monitor.drain_events();
    assert_eq!(events.len(), 1, "退出前的一行仍应解析投递：{events:?}");
    assert_eq!(
        events[0],
        NetworkEvent::AddressChanged {
            interface: "wlan0".into()
        }
    );
}

/// 回退后 `poll()` 仍走既有轮询式快照 diff（确定性注入，不依赖真实 OS 命令）。
#[test]
fn fallback_still_uses_snapshot_diff_polling() {
    fn snap(addrs: &[(&str, &[&str])], up: &[&str]) -> mobihop_node::network::NetworkSnapshot {
        mobihop_node::network::NetworkSnapshot {
            addresses: addrs
                .iter()
                .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
                .collect::<BTreeMap<_, _>>(),
            up: up.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
        }
    }

    let baseline = snap(&[("eth0", &["10.0.0.5/24"])], &["eth0", "wlan0"]);
    let monitor = OsNetworkMonitor::with_snapshot(baseline);

    // 模拟「订阅中 → 订阅失败/进程退出」。
    monitor.set_subscription_mode(true);
    monitor.push_event(NetworkEvent::AddressChanged {
        interface: "eth0".into(),
    });
    monitor.fallback_to_polling();
    assert!(!monitor.is_subscribed());

    // 轮询路径：与上次快照对比产出 InterfaceDown。
    let changed = snap(&[("eth0", &["10.0.0.5/24"])], &["eth0"]);
    let events = monitor.poll_with(changed);
    assert!(
        events.contains(&NetworkEvent::InterfaceDown {
            interface: "wlan0".into()
        }),
        "回退后轮询路径仍应产出事件：{events:?}"
    );
    // 事件队列里的事件没被轮询路径误消费（回退不丢已捕获事件）。
    assert_eq!(
        monitor.drain_events(),
        vec![NetworkEvent::AddressChanged {
            interface: "eth0".into()
        }]
    );
}

// ---------------------------------------------------------------------------
// 3. P2.9：**只对跃迁产生事件**（吸收 `ip monitor` 启动快照与 carrier 抖动）
// ---------------------------------------------------------------------------

/// 同接口重复 `state UP` 只产生**一次** `InterfaceUp`。
///
/// 真机背景：NAT/桥接拓扑里 `ip monitor` 会周期性重复输出 `state UP`（实测每 16–36 s），
/// 旧实现每行都当事件 ⇒ PathManager 反复重探测 ⇒ 路由表抖动 ⇒ 握手帧 `NoRoute`。
#[test]
fn repeated_link_up_lines_produce_one_event() {
    let monitor = OsNetworkMonitor::default();
    let line = "5: x-in@if4: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP qlen 1000";

    monitor.feed_monitor_line(line);
    assert_eq!(
        monitor.drain_events(),
        vec![NetworkEvent::InterfaceUp {
            interface: "x-in@if4".into()
        }],
        "首次 state UP 应产生 InterfaceUp"
    );

    // 再来两次同样的 line（抖动/重复快照）⇒ 无事件。
    monitor.feed_monitor_line(line);
    monitor.feed_monitor_line(line);
    assert!(
        monitor.drain_events().is_empty(),
        "已在 UP 的接口重复 state UP 不得再产生事件"
    );
}

/// UP → DOWN → DOWN：只产生一次 `InterfaceDown`（重复 DOWN 不再报）。
#[test]
fn repeated_link_down_lines_produce_one_event() {
    let monitor = OsNetworkMonitor::default();
    monitor.feed_monitor_line("5: eth0: <UP,LOWER_UP> state UP");
    assert_eq!(
        monitor.drain_events(),
        vec![NetworkEvent::InterfaceUp {
            interface: "eth0".into()
        }]
    );

    monitor.feed_monitor_line("5: eth0: <BROADCAST,MULTICAST> state DOWN");
    assert_eq!(
        monitor.drain_events(),
        vec![NetworkEvent::InterfaceDown {
            interface: "eth0".into()
        }]
    );

    monitor.feed_monitor_line("5: eth0: <BROADCAST,MULTICAST> state DOWN");
    assert!(
        monitor.drain_events().is_empty(),
        "已 DOWN 的接口重复 state DOWN 不得再产生事件"
    );
}

/// 播种「已知 UP」后，`ip monitor` 的启动快照（重复 UP 行）**不会**产生事件。
#[test]
fn seeded_known_up_absorbs_startup_snapshot() {
    let monitor = OsNetworkMonitor::default();
    let mut seed = std::collections::BTreeSet::new();
    seed.insert("eth0".to_string());
    seed.insert("x-in@if4".to_string());
    monitor.seed_known_up(seed);

    monitor.feed_monitor_line("2: eth0: <UP,LOWER_UP> state UP");
    monitor.feed_monitor_line("5: x-in@if4: <UP,LOWER_UP> state UP");
    assert!(
        monitor.drain_events().is_empty(),
        "订阅启动快照里的 UP 接口不应被误报为刚上线"
    );

    // 之后真实下线仍要报。
    monitor.feed_monitor_line("5: x-in@if4: <BROADCAST,MULTICAST> state DOWN");
    assert_eq!(
        monitor.drain_events(),
        vec![NetworkEvent::InterfaceDown {
            interface: "x-in@if4".into()
        }]
    );
}

/// 地址增删**总是**产生事件（不受跃迁去重影响）。
#[test]
fn address_lines_always_emit() {
    let monitor = OsNetworkMonitor::default();
    monitor.feed_monitor_line("3: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global");
    monitor.feed_monitor_line("3: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global");
    let drained = monitor.drain_events();
    // 同一 poll 周期内 EventQueue 会按 key 去重 ⇒ 只剩 1 条；关键是「不因跃迁逻辑被吞」。
    assert_eq!(
        drained.len(),
        1,
        "同周期同接口地址变化被周期去重，但必须至少产生一条：{drained:?}"
    );
    assert!(matches!(drained[0], NetworkEvent::AddressChanged { .. }));
}
