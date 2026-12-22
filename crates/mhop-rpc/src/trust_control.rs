//! Phase 2：三档组网信任模式设置（`GET/PUT /api/v1/trust`）。
//!
//! 只暴露稳定的字符串契约，避免控制 API 反向依赖智能体核心 crate。

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustModeOption {
    pub id: String,
    pub label: String,
    pub description: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustView {
    pub mode: String,
    pub label: String,
    pub description: String,
    pub modes: Vec<TrustModeOption>,
    pub trusted_devices: Vec<String>,
    pub explicit_allowlist: Vec<String>,
    pub migrated_from_legacy: bool,
    pub has_control_anchor: bool,
    pub editable: bool,
    pub note: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustUpdateRequest {
    pub mode: String,
    #[serde(default)]
    pub trusted_devices: Option<Vec<String>>,
    #[serde(default)]
    pub explicit_allowlist: Option<Vec<String>>,
}

#[async_trait]
pub trait TrustControl: Send + Sync {
    fn view(&self) -> TrustView;
    async fn update(&self, req: TrustUpdateRequest) -> Result<TrustView, String>;
}

pub fn default_mode_options() -> Vec<TrustModeOption> {
    vec![
        TrustModeOption {
            id: "personal_mutual".into(),
            label: "个人同网互信".into(),
            description: "已加密且未吊销的同网设备可直接访问显式共享的 Harness 与沙箱内只读工具；写入/命令执行默认仍受审批或沙箱保护。".into(),
        },
        TrustModeOption {
            id: "team_governed".into(),
            label: "团队受控共享".into(),
            description: "仅可信设备名单内的设备可访问；会话创建与写入/命令执行首次需要审批，可授予 15 分钟/30 分钟/本次会话时效租约。".into(),
        },
        TrustModeOption {
            id: "strict_zero_trust".into(),
            label: "严格零信任".into(),
            description: "仅显式白名单设备可访问；新建会话与写入/命令执行逐次强制审批。".into(),
        },
    ]
}
