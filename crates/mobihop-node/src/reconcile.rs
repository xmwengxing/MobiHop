//! M5 reconcile：`kill -9` / 崩溃后的路由、网卡、NAT 规则残留清理。
//!
//! 问题：停机清理依赖进程内的临时状态；`kill -9` 后内存状态丢失，重启时无从得知
//! 上次下发了哪些路由 / nft 规则 / sysctl 值。故在**下发前**把平台状态落盘到
//! `data_dir/reconcile.toml`，节点启动时先读取并清理**上一次**状态，再下发本次配置，
//! 停机时清理本次状态并删除文件。
//!
//! [`plan`] 是纯逻辑（可确定性单测、不触发 OS 命令）；[`execute`] 才调用
//! [`mobihop_dataplane::platform`] 的命令式下发，全部为 best-effort。

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use ipnet::IpNet;
use mobihop_dataplane::{platform, GatewayMode};
use serde::{Deserialize, Serialize};

const STATE_FILE: &str = "reconcile.toml";

/// 上次（或本次）下发的平台状态，落盘以便崩溃后清理。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileState {
    /// TUN 接口名（空串表示无状态）。
    #[serde(default)]
    pub interface: String,
    /// 额外导入 TUN 的路由（IpNet 字符串）。
    #[serde(default)]
    pub extra_routes: Vec<String>,
    /// 宣告的代理子网（观测/审计）。
    #[serde(default)]
    pub advertised_subnets: Vec<String>,
    /// 网关模式（"kernel-nat" / "user-nat"）。
    #[serde(default)]
    pub gateway_mode: Option<String>,
    /// 内核 NAT 的 nft 表名。
    #[serde(default)]
    pub nft_table: Option<String>,
    /// 启用内核 NAT 前的 `net.ipv4.ip_forward` 原值（停机恢复）。
    #[serde(default)]
    pub ip_forward_original: Option<String>,
    /// 出口代理模式重定向规则所在的 mesh 接口（`Some` = 需要清理 `mobihop-exit` 规则集）。
    ///
    /// 只存接口名用于诊断：规则本身按注释标签删除，不依赖接口是否仍存在。
    #[serde(default)]
    pub exit_redirect_interface: Option<String>,
    /// P2.5：user-nat 物理 LAN 出口的策略路由表 id（`Some` = 有需要清理的 ip rule/路由）。
    #[serde(default)]
    pub user_nat_table: Option<u32>,
    /// P2.5：user-nat 的 NAT 源地址（`<ip>/32 dev lan_tun` 主表路由需清理）。
    #[serde(default)]
    pub user_nat_nat_ips: Vec<String>,
    /// P2.5：启用 `proxy_arp` 的物理 LAN 接口。
    #[serde(default)]
    pub proxy_arp_iface: Option<String>,
    /// P2.5：启用 `proxy_arp` 前的原值（停机/崩溃后恢复）。
    #[serde(default)]
    pub proxy_arp_original: Option<String>,
    /// 写入时的进程号（诊断用）。
    #[serde(default)]
    pub pid: u32,
}

/// 一条待执行的清理动作（纯数据，供测试与执行共用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CleanupAction {
    Unconfigure {
        interface: String,
        routes: Vec<String>,
    },
    DisableKernelNat {
        table: String,
    },
    /// 出口代理模式的内核 REDIRECT 规则（nft 表 / iptables `mobihop:<table>` 注释）。
    DisableExitRedirect {
        interface: String,
    },
    RestoreIpForward {
        enabled: bool,
    },
    /// P2.5：拆除 user-nat 物理 LAN 出口（ip rule / 策略路由表 / NAT 地址路由 / proxy_arp）。
    TeardownUserNat {
        table: u32,
        nat_ips: Vec<String>,
        proxy_arp_iface: Option<String>,
        proxy_arp_original: Option<String>,
    },
}

/// 清理结果（best-effort：失败只记录，不阻断生命周期）。
#[derive(Clone, Debug, Default)]
pub struct CleanupReport {
    pub actions: Vec<String>,
    pub errors: Vec<String>,
}

impl CleanupReport {
    pub fn is_clean(&self) -> bool {
        self.errors.is_empty()
    }
}

/// 状态文件路径。
pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join(STATE_FILE)
}

/// 读取状态；文件不存在或损坏一律返回默认（空）状态，保证启动不被残留文件卡死。
pub fn load(data_dir: &Path) -> ReconcileState {
    let path = state_path(data_dir);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return ReconcileState::default();
    };
    toml::from_str(&text).unwrap_or_default()
}

/// 原子写入状态（先写 .tmp 再 rename，避免半写文件）。
pub fn save(data_dir: &Path, state: &ReconcileState) -> Result<()> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("create data_dir {}", data_dir.display()))?;
    let path = state_path(data_dir);
    let tmp = path.with_extension("toml.tmp");
    let text = toml::to_string(state).context("serialize reconcile state")?;
    std::fs::write(&tmp, text).with_context(|| format!("write {}", tmp.display()))?;
    std::fs::rename(&tmp, &path).with_context(|| format!("rename -> {}", path.display()))?;
    Ok(())
}

/// 删除状态文件（正常停机后调用）。
pub fn clear(data_dir: &Path) -> Result<()> {
    let path = state_path(data_dir);
    if path.exists() {
        std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    }
    Ok(())
}

/// 纯逻辑：由状态推导应执行的清理动作，不触发任何 OS 命令。
pub fn plan(state: &ReconcileState) -> Vec<CleanupAction> {
    if state.interface.is_empty() {
        return Vec::new();
    }
    // 出口重定向规则必须在 `unconfigure` 之前删：`unconfigure` 会移除接口地址，
    // 之后 `iptables -D` 的规则影像仍可匹配，但先删更直观也更快失败可见。
    let mut actions = Vec::new();
    if let Some(interface) = &state.exit_redirect_interface {
        actions.push(CleanupAction::DisableExitRedirect {
            interface: interface.clone(),
        });
    }
    actions.push(CleanupAction::Unconfigure {
        interface: state.interface.clone(),
        routes: state.extra_routes.clone(),
    });
    if state.gateway_mode.as_deref() == Some(GatewayMode::KernelNat.as_str()) {
        if let Some(table) = &state.nft_table {
            actions.push(CleanupAction::DisableKernelNat {
                table: table.clone(),
            });
        }
    }
    // 两种网关模式都启用过 ip_forward（user-nat 也需要内核转发），按记录的原值恢复。
    if let Some(original) = &state.ip_forward_original {
        actions.push(CleanupAction::RestoreIpForward {
            enabled: original.trim() == "1",
        });
    }
    // P2.5：user-nat 的 LAN 侧出口（ip rule / 策略路由 / NAT 地址路由 / proxy_arp）。
    if let Some(table) = state.user_nat_table {
        actions.push(CleanupAction::TeardownUserNat {
            table,
            nat_ips: state.user_nat_nat_ips.clone(),
            proxy_arp_iface: state.proxy_arp_iface.clone(),
            proxy_arp_original: state.proxy_arp_original.clone(),
        });
    }
    actions
}

/// 执行清理：调用平台命令，全部 best-effort，返回动作与错误日志。
pub fn execute(state: &ReconcileState) -> CleanupReport {
    let mut report = CleanupReport::default();
    for action in plan(state) {
        match action {
            CleanupAction::Unconfigure { interface, routes } => {
                let parsed: Vec<IpNet> = routes.iter().filter_map(|s| s.parse().ok()).collect();
                match platform::unconfigure(&interface, &parsed) {
                    Ok(()) => report.actions.push(format!(
                        "unconfigure {interface}（{} 条路由）",
                        parsed.len()
                    )),
                    Err(e) => report.errors.push(format!("unconfigure {interface}: {e}")),
                }
            }
            CleanupAction::DisableExitRedirect { interface } => {
                match platform::disable_exit_redirect() {
                    Ok(()) => report
                        .actions
                        .push(format!("删除出口重定向规则（{interface}）")),
                    Err(e) => report
                        .errors
                        .push(format!("删除出口重定向规则（{interface}）: {e}")),
                }
            }
            CleanupAction::DisableKernelNat { table } => {
                // 后端可能是 nft（删表）或 iptables（按 `mobihop:<table>` 注释删规则）。
                match platform::disable_kernel_nat(&table) {
                    Ok(()) => report.actions.push(format!("删除内核 NAT 规则集 {table}")),
                    Err(e) => report
                        .errors
                        .push(format!("删除内核 NAT 规则集 {table}: {e}")),
                }
            }
            CleanupAction::RestoreIpForward { enabled } => {
                match platform::set_ip_forward(enabled) {
                    Ok(()) => report
                        .actions
                        .push(format!("恢复 net.ipv4.ip_forward={}", u8::from(enabled))),
                    Err(e) => report.errors.push(format!("恢复 ip_forward: {e}")),
                }
            }
            CleanupAction::TeardownUserNat {
                table,
                nat_ips,
                proxy_arp_iface,
                proxy_arp_original,
            } => {
                let parsed: Vec<Ipv4Addr> = nat_ips.iter().filter_map(|s| s.parse().ok()).collect();
                match platform::disable_user_nat_lan(
                    &parsed,
                    proxy_arp_iface.as_deref(),
                    proxy_arp_original.as_deref(),
                ) {
                    Ok(()) => report.actions.push(format!(
                        "清理 user-nat LAN 出口（策略表 {table} / {} 个 NAT 地址 / proxy_arp 恢复）",
                        parsed.len()
                    )),
                    Err(e) => report
                        .errors
                        .push(format!("清理 user-nat LAN 出口（表 {table}）: {e}")),
                }
            }
        }
    }
    report
}
