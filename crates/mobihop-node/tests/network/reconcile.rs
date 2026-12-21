//! M5 reconcile 状态落盘与清理 plan 测试。
//!
//! 用 Cargo 为集成测试提供的 `CARGO_TARGET_TMPDIR` 放临时文件，避免依赖系统 %TEMP%。
//! `plan()` 为纯逻辑；测试**不执行** `execute()` 的 OS 命令路径（除空状态 no-op）。

use std::path::PathBuf;

use mobihop_node::reconcile::{self, CleanupAction, ReconcileState};

fn tmp_dir(name: &str) -> PathBuf {
    let base = std::env::var_os("CARGO_TARGET_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("mobihop-reconcile-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_state() -> ReconcileState {
    ReconcileState {
        interface: "mobihop0".into(),
        extra_routes: vec!["10.9.0.0/16".into(), "192.168.50.0/24".into()],
        advertised_subnets: vec!["192.168.50.0/24".into()],
        gateway_mode: Some("user-nat".into()),
        nft_table: None,
        ip_forward_original: None,
        exit_redirect_interface: None,
        user_nat_table: None,
        user_nat_nat_ips: Vec::new(),
        proxy_arp_iface: None,
        proxy_arp_original: None,
        pid: std::process::id(),
    }
}

#[test]
fn save_load_roundtrip() {
    let dir = tmp_dir("roundtrip");
    let state = sample_state();
    reconcile::save(&dir, &state).unwrap();
    assert_eq!(reconcile::load(&dir), state);
    reconcile::clear(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_missing_or_corrupt_returns_default() {
    let dir = tmp_dir("missing");
    assert_eq!(reconcile::load(&dir), ReconcileState::default());

    std::fs::write(reconcile::state_path(&dir), "this is not toml {{{").unwrap();
    assert_eq!(
        reconcile::load(&dir),
        ReconcileState::default(),
        "损坏的状态文件不得阻断启动"
    );
    reconcile::clear(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clear_removes_state_file() {
    let dir = tmp_dir("clear");
    reconcile::save(&dir, &sample_state()).unwrap();
    assert!(reconcile::state_path(&dir).exists());
    reconcile::clear(&dir).unwrap();
    assert!(!reconcile::state_path(&dir).exists());
    // 幂等：重复 clear 不报错。
    reconcile::clear(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn save_is_atomic_and_replaces_previous() {
    let dir = tmp_dir("replace");
    let mut a = sample_state();
    a.interface = "first".into();
    reconcile::save(&dir, &a).unwrap();
    let mut b = sample_state();
    b.interface = "second".into();
    reconcile::save(&dir, &b).unwrap();
    assert_eq!(reconcile::load(&dir).interface, "second");
    assert!(!reconcile::state_path(&dir)
        .with_extension("toml.tmp")
        .exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_is_empty_for_default_state() {
    assert!(reconcile::plan(&ReconcileState::default()).is_empty());
}

#[test]
fn plan_for_user_nat_only_unconfigures() {
    let actions = reconcile::plan(&sample_state());
    assert_eq!(
        actions,
        vec![CleanupAction::Unconfigure {
            interface: "mobihop0".into(),
            routes: vec!["10.9.0.0/16".into(), "192.168.50.0/24".into()],
        }]
    );
}

#[test]
fn plan_for_kernel_nat_includes_nft_and_ip_forward_restore() {
    let mut state = sample_state();
    state.gateway_mode = Some("kernel-nat".into());
    state.nft_table = Some("mobihop".into());
    state.ip_forward_original = Some("0".into());
    let actions = reconcile::plan(&state);
    assert_eq!(actions.len(), 3);
    assert_eq!(
        actions[1],
        CleanupAction::DisableKernelNat {
            table: "mobihop".into()
        }
    );
    assert_eq!(
        actions[2],
        CleanupAction::RestoreIpForward { enabled: false }
    );
}

#[test]
fn plan_for_user_nat_tears_down_lan_egress_and_restores_ip_forward() {
    // P2.5：user-nat 也启用 ip_forward 与 LAN 侧出口；kill -9 后必须全部清理。
    let mut state = sample_state();
    state.ip_forward_original = Some("0".into());
    state.user_nat_table = Some(51820);
    state.user_nat_nat_ips = vec!["192.168.50.254".into()];
    state.proxy_arp_iface = Some("eth1".into());
    state.proxy_arp_original = Some("0".into());
    let actions = reconcile::plan(&state);
    assert_eq!(
        actions.len(),
        3,
        "unconfigure + ip_forward 恢复 + user-nat 拆除"
    );
    assert!(actions.contains(&CleanupAction::RestoreIpForward { enabled: false }));
    assert!(actions.contains(&CleanupAction::TeardownUserNat {
        table: 51820,
        nat_ips: vec!["192.168.50.254".into()],
        proxy_arp_iface: Some("eth1".into()),
        proxy_arp_original: Some("0".into()),
    }));
}

#[test]
fn user_nat_state_roundtrips_through_toml() {
    let dir = tmp_dir("user-nat-roundtrip");
    let mut state = sample_state();
    state.ip_forward_original = Some("1".into());
    state.user_nat_table = Some(51820);
    state.user_nat_nat_ips = vec!["192.168.50.254".into()];
    state.proxy_arp_iface = Some("eth1".into());
    state.proxy_arp_original = Some("1".into());
    reconcile::save(&dir, &state).unwrap();
    assert_eq!(reconcile::load(&dir), state);
    reconcile::clear(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_disables_exit_redirect_before_unconfiguring_interface() {
    // 出口代理模式（PROXY）：`mobihop-exit` 规则集与 `mobihop` NAT 是两套独立规则，
    // 停机必须单独清理，否则下一个进程/重启后流量会被 redirect 到不存在的代理。
    let mut state = sample_state();
    state.exit_redirect_interface = Some("mobihop0".into());
    let actions = reconcile::plan(&state);
    assert_eq!(
        actions.first(),
        Some(&CleanupAction::DisableExitRedirect {
            interface: "mobihop0".into()
        }),
        "重定向规则要先删，再拆接口"
    );
    assert!(matches!(
        actions.get(1),
        Some(CleanupAction::Unconfigure { .. })
    ));
}

#[test]
fn exit_redirect_state_roundtrips_through_toml() {
    let dir = tmp_dir("exit-redirect-roundtrip");
    let mut state = sample_state();
    state.exit_redirect_interface = Some("mobihop0".into());
    reconcile::save(&dir, &state).unwrap();
    assert_eq!(reconcile::load(&dir), state);
    reconcile::clear(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn plan_restores_ip_forward_true_when_original_was_one() {
    let mut state = sample_state();
    state.gateway_mode = Some("kernel-nat".into());
    state.ip_forward_original = Some("1".into());
    let actions = reconcile::plan(&state);
    assert!(actions.contains(&CleanupAction::RestoreIpForward { enabled: true }));
}

#[test]
fn execute_on_empty_state_is_noop() {
    let report = reconcile::execute(&ReconcileState::default());
    assert!(report.actions.is_empty());
    assert!(report.errors.is_empty());
    assert!(report.is_clean());
}
