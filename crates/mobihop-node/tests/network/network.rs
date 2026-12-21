//! M6 OS 网络监听：真实 `ip` / `netsh` 输出解析与变化事件推导。
//!
//! 解析器与 diff 都是纯函数，用固定样例文本做确定性单测；
//! `poll_with` 可注入快照，避免测试依赖真实 OS 命令。

use std::collections::{BTreeMap, BTreeSet};

use mobihop_node::network::{
    diff, is_public, parse_linux_addrs, parse_linux_links, parse_windows_links, NetworkSnapshot,
    OsNetworkMonitor,
};
use mobihop_node::path::{NetworkEvent, NetworkMonitor};

const LINUX_ADDR: &str = "\
1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host \\       valid_lft forever preferred_lft forever
2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever preferred_lft forever
2: eth0    inet6 2001:db8::5/64 scope global \\       valid_lft forever preferred_lft forever
3: wlan0    inet 192.168.1.7/24 brd 192.168.1.255 scope global wlan0\\       valid_lft forever preferred_lft forever";

const LINUX_LINK: &str = "\
1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\\    link/loopback 00:00:00:00:00:00
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\\    link/ether aa:bb:cc:dd:ee:ff
3: wlan0: <BROADCAST,MULTICAST> mtu 1500 state DOWN\\    link/ether 11:22:33:44:55:66";

const WIN_LINKS: &str = "\
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Ethernet
Enabled        Disconnected   Dedicated        Wi-Fi
Disabled       Disconnected   Dedicated        Ethernet 2";

const WIN_LINKS_ZH: &str = "\
管理状态       状态           类型             接口名称
-------------------------------------------------------------------------
已启用         已连接         专用             以太网
已启用         已断开         专用             WLAN";

fn snapshot(addrs: &[(&str, &[&str])], up: &[&str]) -> NetworkSnapshot {
    NetworkSnapshot {
        addresses: addrs
            .iter()
            .map(|(k, v)| (k.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect::<BTreeMap<_, _>>(),
        up: up.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>(),
    }
}

#[test]
fn parse_linux_addrs_extracts_interface_addresses() {
    let parsed = parse_linux_addrs(LINUX_ADDR);
    assert_eq!(parsed["lo"], vec!["127.0.0.1/8", "::1/128"]);
    assert_eq!(parsed["eth0"], vec!["10.0.0.5/24", "2001:db8::5/64"]);
    assert_eq!(parsed["wlan0"], vec!["192.168.1.7/24"]);
    assert!(parse_linux_addrs("garbage\n").is_empty());
}

#[test]
fn parse_linux_links_detects_up_interfaces() {
    let up = parse_linux_links(LINUX_LINK);
    assert!(up.contains("lo"));
    assert!(up.contains("eth0"));
    assert!(!up.contains("wlan0"), "state DOWN 的接口不应为 UP");
    assert!(parse_linux_links("").is_empty());
}

#[test]
fn parse_windows_links_handles_english_and_chinese() {
    let en = parse_windows_links(WIN_LINKS);
    assert_eq!(en.len(), 1);
    assert!(en.contains("Ethernet"));
    assert!(!en.contains("Wi-Fi"));

    let zh = parse_windows_links(WIN_LINKS_ZH);
    assert_eq!(zh.len(), 1);
    assert!(zh.contains("以太网"));
}

#[test]
fn parse_windows_links_keeps_multiword_interface_names() {
    let text = "Enabled        Connected      Dedicated        Ethernet 2\n";
    assert!(parse_windows_links(text).contains("Ethernet 2"));
}

#[test]
fn public_address_classification() {
    assert!(!is_public("127.0.0.1/8"));
    assert!(!is_public("10.0.0.5/24"));
    assert!(!is_public("192.168.1.7/24"));
    assert!(!is_public("172.20.1.1/16"));
    assert!(!is_public("169.254.3.4/16"));
    assert!(!is_public("::1/128"));
    assert!(!is_public("fe80::1/64"));
    assert!(!is_public("fd00::1/64"));
    assert!(is_public("8.8.8.8/24"));
    assert!(is_public("8.8.8.8/32"));
    assert!(is_public("2001:db8::5/64"));
}

#[test]
fn diff_detects_interface_down_and_up() {
    let a = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0", "wlan0"]);
    let b = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0"]);
    let events = diff(&a, &b);
    assert!(events.contains(&NetworkEvent::InterfaceDown {
        interface: "wlan0".into()
    }));
    assert!(!events
        .iter()
        .any(|e| matches!(e, NetworkEvent::InterfaceUp { .. })));

    let events_up = diff(&b, &a);
    assert!(events_up.contains(&NetworkEvent::InterfaceUp {
        interface: "wlan0".into()
    }));
}

#[test]
fn diff_detects_address_change_and_public_ip_change() {
    let a = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0"]);
    let b = snapshot(&[("eth0", &["10.0.0.6/24"])], &["eth0"]);
    let events = diff(&a, &b);
    assert!(events.contains(&NetworkEvent::AddressChanged {
        interface: "eth0".into()
    }));
    assert!(!events.contains(&NetworkEvent::PublicIpChanged));

    let c = snapshot(&[("eth0", &["8.8.8.8/24"])], &["eth0"]);
    let public = diff(&b, &c);
    assert!(public.contains(&NetworkEvent::PublicIpChanged));
}

#[test]
fn diff_is_empty_for_identical_snapshots() {
    let a = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0"]);
    assert!(diff(&a, &a).is_empty());
}

#[test]
fn os_monitor_first_poll_establishes_baseline_without_events() {
    let monitor = OsNetworkMonitor::new();
    let s = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0"]);
    assert!(
        monitor.poll_with(s.clone()).is_empty(),
        "首次 poll 只建基线"
    );
    assert!(monitor.poll_with(s).is_empty(), "相同快照不产生事件");
}

#[test]
fn os_monitor_poll_with_emits_change_events() {
    let initial = snapshot(&[("eth0", &["10.0.0.5/24"])], &["eth0", "wlan0"]);
    let monitor = OsNetworkMonitor::with_snapshot(initial);
    let changed = snapshot(&[("eth0", &["10.0.0.6/24"])], &["eth0"]);
    let events = monitor.poll_with(changed);
    assert!(events.contains(&NetworkEvent::AddressChanged {
        interface: "eth0".into()
    }));
    assert!(events.contains(&NetworkEvent::InterfaceDown {
        interface: "wlan0".into()
    }));
    // 再次以相同快照 poll 不应重复报事件。
    let same = snapshot(&[("eth0", &["10.0.0.6/24"])], &["eth0"]);
    assert!(monitor.poll_with(same).is_empty());
}

#[test]
fn os_monitor_implements_network_monitor_trait() {
    let monitor = OsNetworkMonitor::with_snapshot(NetworkSnapshot::default());
    // trait object 可用；真实采样结果不应 panic（不同 OS 输出宽松解析）。
    let dyn_monitor: &dyn NetworkMonitor = &monitor;
    let _ = dyn_monitor.poll();
}

#[test]
fn snapshot_from_linux_combines_parsers() {
    let s = OsNetworkMonitor::snapshot_from_linux(LINUX_ADDR, LINUX_LINK);
    assert_eq!(s.addresses.len(), 3);
    assert!(s.up.contains("eth0"));
    assert!(!s.up.contains("wlan0"));
}
