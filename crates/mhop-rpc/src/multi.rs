//! 多网络实例（D8 产品化）的状态与热增删契约。
//!
//! 状态视图不包含 PSK、Token、私钥或配置全文；状态由 `mobihop-node` 的
//! supervisor 写入本地 JSON。写操作只改清单并启停单个实例，不接收凭据。

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

/// 多网络状态文件结构版本。
pub const MULTI_STATUS_SCHEMA: u32 = 1;

/// supervisor 进程整体状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiManagerState {
    /// 清单已加载，实例正在启动或运行。
    Running,
    /// 所有实例已按信号或正常流程停止。
    Stopped,
    /// 旧 `-c` 静态入口有实例失败并已整组退出。
    ///
    /// `--manifest` 动态 supervisor 对单个实例失败做隔离，只把该实例标为
    /// [`MultiInstanceState::Failed`]，manager 保持 `Running`；两类入口不要混读。
    Failed,
}

/// 单个实例的状态。
///
/// `Running` 只表示 supervisor 已进入该实例的节点启动链，**不**代表数据面已证明可通；
/// UI 必须结合节点自己的状态页/日志判断。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultiInstanceState {
    Starting,
    Running,
    Stopping,
    Stopped,
    Failed,
    /// 清单中显式 `enabled = false`，本次没有启动。
    Disabled,
}

/// 一个实例的只读状态（不含凭据）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiInstanceStatus {
    pub id: String,
    pub label: String,
    /// 清单中记录的配置文件路径（已按清单目录解析；本机信息，不含凭据）。
    pub config_path: String,
    /// 已加载配置的网络名；实例未启动/配置无法读取时为空。
    pub network_name: String,
    /// 本实例虚拟 IPv4（CIDR）；未启动时为空。
    pub virtual_ipv4: Option<String>,
    pub state: MultiInstanceState,
    pub pid: Option<u32>,
    pub error: Option<String>,
    pub started_at_ms: Option<u64>,
    pub stopped_at_ms: Option<u64>,
}

/// `multi-status.json` 与 `GET /api/v1/multi/instances` 的共同响应。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiStatus {
    pub schema: u32,
    /// 清单绝对路径（本机信息）。
    pub manifest: String,
    pub manager_pid: u32,
    pub manager_state: MultiManagerState,
    pub started_at_ms: u64,
    pub updated_at_ms: u64,
    pub instances: Vec<MultiInstanceStatus>,
    /// 最近一次清单热加载失败的原因（成功加载后清空）。
    ///
    /// D8-P4：外部编辑清单不经过控制 API，非法内容不能让 supervisor 崩溃或
    /// 停掉旧实例；错误在这里可见。旧状态文件没有该字段时按 `None` 读取。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_error: Option<String>,
}

/// 控制 API 的多网络只读视图。
///
/// 未以清单启动多网络时，`ApiState` 不注入该视图，端点返回 503；
/// 不以空列表伪造“多网络已启用”。
pub trait MultiView: Send + Sync {
    fn snapshot(&self) -> Option<MultiStatus>;
}

/// 添加实例请求。
///
/// `config` 是**本机配置文件路径**（绝对路径，或相对清单目录）；不接收也不回显
/// PSK/Token。写操作必须显式 `confirm = true`。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiAddRequest {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub config: String,
    #[serde(default)]
    pub confirm: bool,
}

/// 移除实例请求。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiRemoveRequest {
    #[serde(default)]
    pub confirm: bool,
}

/// 可用于启用/扩展多网并发的网络配置档案（不含 PSK 等凭据）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSetupProfile {
    pub id: String,
    pub name: String,
    pub network_name: String,
    pub virtual_ipv4: String,
    pub virtual_ipv4_auto: bool,
    /// 是否满足作为并发实例接入的条件；`false` 时看 `note`。
    pub selectable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// `GET /api/v1/multi/setup`：单网卡节点启用多网并发前需要知道的配置事实。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSetupView {
    /// 是否处于控制台创建并管理的多网并发模式（由 `multi-mode.json` 标记）。
    pub managed: bool,
    /// 当前启动配置文件路径（本机信息，不含凭据）。
    pub config_path: String,
    /// 受控清单路径（启用后会写入这里）。
    pub manifest_path: String,
    pub current_network_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_virtual_ipv4: Option<String>,
    pub current_virtual_ipv4_auto: bool,
    /// 当前主配置阻塞多网并发的项；非空时不能启用。
    pub blockers: Vec<String>,
    /// 可作为第二个并发网络的档案列表（已排除当前主网络）。
    pub profiles: Vec<MultiSetupProfile>,
}

/// 启用多网并发：选择一份档案作为第二个并发网络。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSetupRequest {
    pub profile_id: String,
    #[serde(default)]
    pub confirm: bool,
}

/// 退出控制台管理的多网并发、恢复单网卡主网络。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiDisableRequest {
    #[serde(default)]
    pub confirm: bool,
}

/// 启用/退出多网并发的写操作结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSetupResult {
    pub enabled: bool,
    /// 磁盘已准备好，需要重启节点才会切换到新启动模式。
    pub restart_required: bool,
    pub manifest_path: String,
    pub instance_ids: Vec<String>,
    pub message: String,
}

/// 多网络写操作的失败类别；API 据此映射 400/404/409/503/500。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultiControlError {
    /// 请求字段或配置校验失败。
    Invalid(String),
    /// 实例 id 不存在。
    NotFound(String),
    /// 与当前状态冲突（控制 API 所在实例、最少实例数等）。
    Conflict(String),
    /// supervisor/控制通道不可用。
    Unavailable(String),
    /// 写清单或状态时发生内部错误。
    Internal(String),
}

impl std::fmt::Display for MultiControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message)
            | Self::NotFound(message)
            | Self::Conflict(message)
            | Self::Unavailable(message)
            | Self::Internal(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for MultiControlError {}

/// 控制 API 的多网络写视图。
///
/// `add_instance` 成功表示**清单已原子写入且实例已进入启动链**，不保证 TUN/数据面
/// 已就绪；调用方应继续轮询 `GET /api/v1/multi/instances` 的 `running`/`failed`。
/// `remove_instance` 在实例干净退出后才返回。
#[async_trait]
pub trait MultiControl: MultiView {
    // 说明：单网卡模式下 `ApiState` 不注入 `MultiControl`，因此启用前的配置
    // 能力放在 `NodeConfigStore`（`multi_setup` / `enable_multi_mode` /
    // `disable_multi_mode`），而不是这个运行时 trait。
    async fn add_instance(
        &self,
        request: MultiAddRequest,
    ) -> Result<MultiStatus, MultiControlError>;

    /// 移除一个实例。
    ///
    /// `caller_instance` 是**正在服务本次请求的实例 id**（由控制 API 从自己的
    /// `InstanceScope` 注入，不读取请求体，客户端无法伪造）。supervisor 用它拒绝
    /// 「移除承载当前连接的控制 API 实例」；单节点 / 旧调用方传 `None` 时按保守
    /// 规则拒绝移除任何承载控制 API 的实例。
    async fn remove_instance(
        &self,
        id: &str,
        request: MultiRemoveRequest,
        caller_instance: Option<&str>,
    ) -> Result<MultiStatus, MultiControlError>;
}
