//! Phase C：传输策略快照与受控调参（`/api/v1/transport/policy`）。
//!
//! 纪律（外部归档《MobiHop 功能全景与演进规划》Phase C）：
//!
//! - **只描述实测**：每个邻居的档位与切换原因来自节点真实降级控制器，
//!   丢包 / RTT / 样本数来自 P2.7 的实测窗口；没有样本就是 `null`，不补 0。
//! - **阈值为默认值，不是承诺**：快照里带 `defaults` 与 `note`，调参后必须
//!   如实标为“已自定义”，并把生效代次 (`generation`) 带出去，便于事后对账。
//! - **调参必须有护栏**：区间校验（好阈值必须严格优于差阈值、窗口数下界、
//!   冷却下界）+ 变更后强制冷却，避免用户把自己切进抖动环。

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// 观测节奏（毫秒）：降级控制器固定 1s 一次观测，探针也按同一节奏发出。
pub const OBSERVE_INTERVAL_MS: u64 = 1000;

/// 口径声明（原样出现在 API 响应里，避免前端自行发挥）。
pub const POLICY_NOTE: &str =
    "阈值为默认值，不是承诺；按本机实测采样判定，样本不足时不切换，切换后进入冷却。";

/// 每个邻居保留的切换记录条数（最新在前，供面板解释“刚才为什么切”）。
pub const SWITCH_HISTORY_LIMIT: usize = 8;
/// 本机保留的路径层切换记录条数（直连 ⇄ 中继）。
pub const PATH_DECISION_LIMIT: usize = 32;

/// 降级 / 回切判据（全部可按节点调参，见 [`validate`]）。
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportThresholds {
    /// 差判据：窗口丢包率 > 该值即“差”。
    pub loss_bad: f64,
    /// 差判据：RTT > 该值即“差”（毫秒）。
    pub rtt_bad_ms: u32,
    /// 好判据：窗口丢包率 < 该值（回切用）。
    pub loss_good: f64,
    /// 好判据：RTT ≤ 该值（回切用，毫秒）。
    pub rtt_good_ms: u32,
    /// 连续多少个“差”窗口才降级。
    pub consecutive_bad: u32,
    /// 连续多少个“好”窗口才回切。
    pub consecutive_good: u32,
    /// 切换后冷却观测数（1 tick = 1s）。
    pub cooldown_ticks: u32,
}

impl TransportThresholds {
    /// 默认阈值的 `const` 形式（节点侧常量与默认值共享同一来源）。
    pub const DEFAULT: Self = Self {
        loss_bad: 0.20,
        rtt_bad_ms: 300,
        loss_good: 0.05,
        rtt_good_ms: 150,
        consecutive_bad: 3,
        consecutive_good: 3,
        cooldown_ticks: 10,
    };
}

impl Default for TransportThresholds {
    fn default() -> Self {
        Self {
            loss_bad: 0.20,
            rtt_bad_ms: 300,
            loss_good: 0.05,
            rtt_good_ms: 150,
            consecutive_bad: 3,
            consecutive_good: 3,
            cooldown_ticks: 10,
        }
    }
}

impl TransportThresholds {
    /// 区间校验。错误信息直接返回给调用方（`400`），不吞掉原因。
    pub fn validate(&self) -> Result<(), String> {
        if !(0.0..=1.0).contains(&self.loss_bad) || self.loss_bad <= 0.0 {
            return Err("lossBad 必须在 (0, 1] 区间".into());
        }
        if !(0.0..=1.0).contains(&self.loss_good) {
            return Err("lossGood 必须在 [0, 1] 区间".into());
        }
        if self.loss_good >= self.loss_bad {
            return Err("lossGood 必须小于 lossBad（滞回区间不能为空，否则会抖动）".into());
        }
        if !(20..=10_000).contains(&self.rtt_bad_ms) {
            return Err("rttBadMs 必须在 20..=10000".into());
        }
        if !(5..=self.rtt_bad_ms).contains(&self.rtt_good_ms) {
            return Err("rttGoodMs 必须在 5..=rttBadMs".into());
        }
        if !(2..=10).contains(&self.consecutive_bad) {
            return Err("consecutiveBad 必须在 2..=10".into());
        }
        if !(2..=10).contains(&self.consecutive_good) {
            return Err("consecutiveGood 必须在 2..=10".into());
        }
        if !(3..=120).contains(&self.cooldown_ticks) {
            return Err("cooldownTicks 必须在 3..=120".into());
        }
        Ok(())
    }
}

/// 单个邻居的传输档位快照。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeerTransport {
    pub peer: String,
    /// `udp` / `wss`（当前降级控制器给出的档位）。
    pub transport: String,
    /// 最近一次切换原因；从未切换为 `null`。
    #[serde(default)]
    pub reason: Option<String>,
    /// 当前档位生效时刻（毫秒时间戳）；未知为 `null`。
    #[serde(default)]
    pub since_ms: Option<u64>,
    /// 实测丢包率（UDP 档位取数据面窗口，WSS 档位取 UDP 探针窗口）。
    #[serde(default)]
    pub loss: Option<f64>,
    /// 该口径下的样本数。
    #[serde(default)]
    pub samples: u32,
    /// 实测 RTT（毫秒）；无样本为 `null`。
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    /// 连续“差”窗口计数（降级进度）。
    #[serde(default)]
    pub bad_windows: u32,
    /// 连续“好”窗口计数（回切进度）。
    #[serde(default)]
    pub good_windows: u32,
    /// 剩余冷却观测数；>0 时不会切换。
    #[serde(default)]
    pub cooldown_ticks: u32,
    /// 链路当前是否缺失（控制器正在重建；`transport` 是最后一次生效档位）。
    #[serde(default)]
    pub link_missing: bool,
    /// 最近一次成功切换的结构化记录；从未切换为 `null`。
    #[serde(default)]
    pub last_switch: Option<TransportSwitch>,
    /// 最近若干次成功切换（最新在前，最多 [`SWITCH_HISTORY_LIMIT`] 条）。
    #[serde(default)]
    pub switch_history: Vec<TransportSwitch>,
    /// 最近一次切换**失败**的原因（保留，避免界面继续展示旧原因而误以为没切）。
    #[serde(default)]
    pub last_error: Option<String>,
    /// 最近一次切换失败的时刻（Unix 毫秒）。
    #[serde(default)]
    pub last_error_at_ms: Option<u64>,
}

/// `GET /api/v1/transport/policy` 响应。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportPolicySnapshot {
    pub thresholds: TransportThresholds,
    /// `true` = 全部为默认值；`false` = 用户在本机调过参。
    pub defaults: bool,
    /// 生效代次：每次调参 +1；节点按代次强制冷却。
    pub generation: u64,
    pub observe_interval_ms: u64,
    pub note: String,
    /// 每个声明了 WSS 端点的邻居的档位（按 peer id 排序，稳定输出）。
    pub peers: Vec<PeerTransport>,
    /// 最近的路径层切换（直连 ⇄ 中继，最新在前，最多 [`PATH_DECISION_LIMIT`] 条）。
    #[serde(default)]
    pub path_decisions: Vec<PathDecision>,
}

/// `PUT /api/v1/transport/policy` 请求。
///
/// 只接受整体替换（`thresholds`）或恢复默认（`reset: true`）；不接受未知字段，
/// 以免前端悄悄塞入未实现的开关。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TransportPolicyUpdate {
    #[serde(default)]
    pub thresholds: Option<TransportThresholds>,
    #[serde(default)]
    pub reset: bool,
}

/// 一次传输档位切换的结构化证据（P2-4）。
///
/// 与 `reason` 的关系：`detail` 就是当时的人话原因；其余字段是**切换当刻**的
/// 实测值与生效阈值，供界面逐项对账。链路层重建（缺失 / 采纳）没有质量样本，
/// 此时 `loss` / `rtt_ms` 为 `None`、`samples=0`，不补 0、不借用上一轮数据。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransportSwitch {
    /// 切换完成的 Unix 毫秒时间戳。
    pub at_ms: u64,
    /// 切换前档位：`udp` / `wss`。
    pub from: String,
    /// 切换后档位：`udp` / `wss`。
    pub to: String,
    /// 稳定机器码：`policy_degrade` / `policy_recover` / `link_rebuild` /
    /// `link_initial` / `wss_adopted` / `udp_restored`。
    pub code: String,
    /// 人话原因；通常与 `PeerTransport::reason` 一致，链路层记录可能更具体。
    pub detail: String,
    /// 切换当刻的窗口丢包率；无样本为 `None`。
    #[serde(default)]
    pub loss: Option<f64>,
    /// 切换当刻的样本数；链路层切换为 0。
    #[serde(default)]
    pub samples: u32,
    /// 切换当刻的实测 RTT（毫秒）；无样本为 `None`。
    #[serde(default)]
    pub rtt_ms: Option<u32>,
    /// 切换当刻的连续“差”窗口数（不是切换后的清零值）。
    #[serde(default)]
    pub bad_windows: u32,
    /// 切换当刻的连续“好”窗口数。
    #[serde(default)]
    pub good_windows: u32,
    /// 切换当刻的冷却余量（判定前读取；切换后控制器会重新进入冷却）。
    #[serde(default)]
    pub cooldown_ticks: u32,
    /// 切换时生效的策略代次。
    pub generation: u64,
    /// 切换时生效的完整阈值（用于事后对账，不随之后的调参变化）。
    pub thresholds: TransportThresholds,
    /// 切换动作耗时（毫秒）；链路层重建未计时为 `None`。
    #[serde(default)]
    pub elapsed_ms: Option<u64>,
}

/// 路径层切换的附加证据。只放连接事实，不放中继 Token / 凭据。
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathEvidence {
    /// 实际使用的中继地址（`host:port` 或 socket 地址）。
    #[serde(default)]
    pub relay: Option<String>,
    /// 被摘除 / 安装的链路地址。
    #[serde(default)]
    pub addr: Option<String>,
    /// 打洞确认的直连候选地址。
    #[serde(default)]
    pub candidate: Option<String>,
    /// 是否保留了双入口链路（直连静默时出口回落中继）。
    #[serde(default)]
    pub dual_entry: Option<bool>,
    /// 建中继腿时是否已有对端描述符。
    #[serde(default)]
    pub has_descriptor: Option<bool>,
    /// 该对端是否在配置里显式声明（seed / relay）。
    #[serde(default)]
    pub configured_peer: Option<bool>,
}

/// 一次路径档位切换（直连 ⇄ 中继 / 对端中继）。
///
/// 与 `TransportSwitch` 分开：传输档位回答“UDP 还是 WSS”，路径档位回答
/// “直连还是中继”，两者可以独立变化（WSS 也可以是直连）。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PathDecision {
    /// 观测到切换的 Unix 毫秒时间戳。
    pub at_ms: u64,
    /// 对端 NodeId。
    pub peer: String,
    /// `direct` / `relay`。
    pub from: String,
    /// `direct` / `relay`。
    pub to: String,
    /// 稳定机器码：`direct_link_lost` / `direct_egress_fallback` / `punch_upgrade`。
    pub code: String,
    /// 人话原因。
    pub detail: String,
    /// 当刻的连接事实。
    #[serde(default)]
    pub evidence: PathEvidence,
}

/// 共享策略状态：阈值 + 邻居档位快照。节点每 tick 写，控制 API 随时读。
#[derive(Debug)]
pub struct PolicyState {
    thresholds: Mutex<(TransportThresholds, bool)>,
    peers: Mutex<BTreeMap<String, PeerTransport>>,
    /// 路径层切换记录（最新在前）。与邻居档位分开加锁：控制 API 快照一次取两份。
    path_decisions: Mutex<VecDeque<PathDecision>>,
    generation: AtomicU64,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            thresholds: Mutex::new((TransportThresholds::default(), true)),
            peers: Mutex::new(BTreeMap::new()),
            path_decisions: Mutex::new(VecDeque::new()),
            generation: AtomicU64::new(0),
        }
    }
}

impl PolicyState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn thresholds(&self) -> TransportThresholds {
        self.thresholds.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    pub fn is_custom(&self) -> bool {
        !self.thresholds.lock().unwrap_or_else(|e| e.into_inner()).1
    }

    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// 应用调参（校验通过才写入）；代次自增，节点侧据此强制冷却。
    pub fn update(&self, next: Option<TransportThresholds>, reset: bool) -> Result<(), String> {
        let next = if reset {
            TransportThresholds::default()
        } else {
            match next {
                Some(t) => t,
                None => return Err("缺少 thresholds（或置 reset=true 恢复默认）".into()),
            }
        };
        next.validate()?;
        {
            let mut guard = self.thresholds.lock().unwrap_or_else(|e| e.into_inner());
            *guard = (next, reset);
        }
        self.generation.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// 节点写入一个邻居的当前档位（覆盖旧值）。
    pub fn record_peer(&self, peer: PeerTransport) {
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(peer.peer.clone(), peer);
    }

    /// 记录一次路径层切换（直连 ⇄ 中继）。由链路清理回调与打洞升级点调用。
    ///
    /// 只保留最近 [`PATH_DECISION_LIMIT`] 条；超出后丢弃最旧记录。
    pub fn record_path_decision(&self, decision: PathDecision) {
        let mut log = self
            .path_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        log.push_front(decision);
        log.truncate(PATH_DECISION_LIMIT);
    }

    /// 路径层切换记录快照（最新在前）。
    pub fn path_decisions(&self) -> Vec<PathDecision> {
        self.path_decisions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    /// 邻居已不再声明 WSS 端点 / 已移除时清理。
    pub fn forget_peer(&self, peer: &str) {
        self.peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(peer);
    }

    pub fn snapshot(&self) -> TransportPolicySnapshot {
        let (thresholds, defaults) = *self.thresholds.lock().unwrap_or_else(|e| e.into_inner());
        let peers: Vec<PeerTransport> = self
            .peers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let path_decisions = self.path_decisions();
        TransportPolicySnapshot {
            thresholds,
            defaults,
            generation: self.generation(),
            observe_interval_ms: OBSERVE_INTERVAL_MS,
            note: POLICY_NOTE.to_string(),
            peers,
            path_decisions,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        TransportThresholds::default().validate().unwrap();
    }

    #[test]
    fn invalid_hysteresis_is_rejected() {
        let mut t = TransportThresholds::default();
        t.loss_good = t.loss_bad;
        assert!(t.validate().unwrap_err().contains("lossGood"));
        t.loss_good = 0.05;
        t.cooldown_ticks = 1;
        assert!(t.validate().unwrap_err().contains("cooldownTicks"));
        t.cooldown_ticks = 10;
        t.consecutive_bad = 1;
        assert!(t.validate().unwrap_err().contains("consecutiveBad"));
    }

    #[test]
    fn update_bumps_generation_and_reset_restores_defaults() {
        let state = PolicyState::new();
        assert!(!state.is_custom());
        assert_eq!(state.generation(), 0);
        let t = TransportThresholds {
            loss_bad: 0.4,
            ..Default::default()
        };
        state.update(Some(t), false).unwrap();
        assert_eq!(state.generation(), 1);
        assert!(state.is_custom());
        assert!((state.thresholds().loss_bad - 0.4).abs() < 1e-9);
        state.update(None, true).unwrap();
        assert_eq!(state.generation(), 2);
        assert!(!state.is_custom());
        assert_eq!(state.thresholds(), TransportThresholds::default());
    }

    #[test]
    fn snapshot_reports_peers_sorted_and_without_fabricated_samples() {
        let state = PolicyState::new();
        state.record_peer(PeerTransport {
            peer: "bb".into(),
            transport: "wss".into(),
            reason: Some("UDP 连续窗口丢包 > 20%".into()),
            ..Default::default()
        });
        state.record_peer(PeerTransport {
            peer: "aa".into(),
            transport: "udp".into(),
            ..Default::default()
        });
        let snap = state.snapshot();
        assert_eq!(
            snap.peers
                .iter()
                .map(|p| p.peer.as_str())
                .collect::<Vec<_>>(),
            vec!["aa", "bb"]
        );
        assert!(snap.peers[0].loss.is_none(), "无样本不得补 0");
        assert_eq!(snap.observe_interval_ms, OBSERVE_INTERVAL_MS);
        assert!(snap.defaults);
    }

    fn switch(at_ms: u64, from: &str, to: &str, detail: &str) -> TransportSwitch {
        TransportSwitch {
            at_ms,
            from: from.into(),
            to: to.into(),
            code: "policy_degrade".into(),
            detail: detail.into(),
            loss: Some(0.31),
            samples: 20,
            rtt_ms: Some(48),
            bad_windows: 3,
            good_windows: 0,
            cooldown_ticks: 10,
            generation: 2,
            thresholds: TransportThresholds::default(),
            elapsed_ms: Some(7),
        }
    }

    #[test]
    fn switch_history_is_exposed_verbatim_and_newest_first() {
        let state = PolicyState::new();
        let latest = switch(
            1_700_000_002_000,
            "udp",
            "wss",
            "UDP 连续 3 窗判差（末窗丢包 31.0% > 20%）",
        );
        let older = switch(1_700_000_001_000, "wss", "udp", "UDP 探针连续 3 窗良好");
        state.record_peer(PeerTransport {
            peer: "peer-a".into(),
            transport: "wss".into(),
            reason: Some(latest.detail.clone()),
            last_switch: Some(latest.clone()),
            switch_history: vec![latest.clone(), older.clone()],
            ..Default::default()
        });
        let snap = state.snapshot();
        let peer = &snap.peers[0];
        assert_eq!(peer.last_switch.as_ref(), Some(&latest));
        assert_eq!(peer.switch_history.len(), 2);
        assert_eq!(peer.switch_history[0].at_ms, latest.at_ms);
        assert_eq!(peer.switch_history[1].at_ms, older.at_ms);
        assert_eq!(peer.last_switch.as_ref().unwrap().samples, 20);
        assert!(
            peer.last_switch
                .as_ref()
                .unwrap()
                .thresholds
                .consecutive_bad
                == 3
        );
        let json = serde_json::to_value(peer).unwrap();
        assert_eq!(json["lastSwitch"]["atMs"], 1_700_000_002_000u64);
        assert_eq!(json["lastSwitch"]["badWindows"], 3);
        assert_eq!(json["switchHistory"][0]["code"], "policy_degrade");
        assert_eq!(json["linkMissing"], false);
    }

    #[test]
    fn path_decisions_are_bounded_and_newest_first() {
        let state = PolicyState::new();
        for i in 0..40u64 {
            state.record_path_decision(PathDecision {
                at_ms: i,
                peer: "peer-a".into(),
                from: "direct".into(),
                to: "relay".into(),
                code: "direct_link_lost".into(),
                detail: format!("第 {i} 次回退"),
                evidence: PathEvidence {
                    relay: Some("203.0.113.7:41651".into()),
                    has_descriptor: Some(true),
                    configured_peer: Some(false),
                    ..Default::default()
                },
            });
        }
        assert_eq!(state.path_decisions().len(), PATH_DECISION_LIMIT);
        let snap = state.snapshot();
        assert_eq!(snap.path_decisions.len(), PATH_DECISION_LIMIT);
        assert_eq!(snap.path_decisions[0].at_ms, 39);
        assert_eq!(
            snap.path_decisions.last().unwrap().at_ms,
            39 - (PATH_DECISION_LIMIT as u64 - 1)
        );
        let json = serde_json::to_value(&snap.path_decisions[0]).unwrap();
        assert_eq!(json["atMs"], 39);
        assert_eq!(json["evidence"]["relay"], "203.0.113.7:41651");
        assert!(json.get("evidence").is_some());
    }
}
