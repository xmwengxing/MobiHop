//! 一键配置（配方）契约。
//!
//! 配方目录是**服务端真源**：GUI 与 WebUI 都读取同一份目录，前端不能自己把
//! “计划中”的配方变成可应用。只有 `supported` 配方允许预览和应用；`guided`
//! 表示已有独立入口（例如「创建或加入网络」入网），`planned` 必须置灰。
//!
//! 预览只返回字段差异，绝不返回配置内容或 PSK。应用由节点侧的
//! [`crate::config::NodeConfigStore`] 完成快照、原子写入和回滚准备；本模块
//! 不直接读写磁盘。

use serde::{Deserialize, Serialize};

/// 配方状态。
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PresetStatus {
    /// 有真实实现，可预览和应用。
    Supported,
    /// 已有独立入口，但不在配方引擎里重复应用。
    Guided,
    /// 尚未实现，必须置灰。
    Planned,
}

/// 服务端配方目录条目。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PresetCatalogItem {
    pub id: String,
    pub name: String,
    pub tagline: String,
    pub scenario: String,
    pub minutes: String,
    pub difficulty: String,
    /// 前端图标键；只是展示提示，不参与授权。
    pub icon: String,
    pub requires: Vec<String>,
    pub warnings: Vec<String>,
    pub status: PresetStatus,
    /// 不可应用时的原因；`supported` 时为空。
    pub reason: Option<String>,
    /// 应用后是否需要重启才能加载配置。
    pub requires_restart: bool,
    pub phase: String,
}

/// `GET /api/v1/node/presets` 响应。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct NodePresetCatalog {
    pub presets: Vec<PresetCatalogItem>,
}

/// 单条字段差异。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PresetChange {
    /// TOML 字段路径，例如 `acl_require_default_deny`。
    pub field: String,
    /// 面向用户的字段名。
    pub label: String,
    /// 当前值；`None` = 当前配置未显式设置。
    pub from: Option<String>,
    /// 应用后的值。
    pub to: String,
}

/// `POST /api/v1/node/presets/preview` 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodePresetRequest {
    pub preset_id: String,
}

/// 配方预览结果。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PresetPreview {
    pub preset_id: String,
    pub name: String,
    /// 候选配置是否通过静态校验。
    pub valid: bool,
    /// 校验失败原因；不包含配置秘密或 TOML 源行。
    pub errors: Vec<String>,
    pub changes: Vec<PresetChange>,
    pub warnings: Vec<String>,
    pub requires_restart: bool,
    /// 预览所基于的当前配置 revision。
    pub revision: String,
    /// 预览生成时间（epoch 毫秒）；仅用于 UI 展示。
    pub generated_at_ms: u64,
}

/// `POST /api/v1/node/presets/apply` 请求。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NodePresetApplyRequest {
    pub preset_id: String,
    /// 必须显式确认；缺省或 false 都会被拒绝。
    #[serde(default)]
    pub confirm: bool,
}

/// 应用结果。`snapshot` 是安全视图；不包含 PSK 或 TOML 原文。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PresetApplyResult {
    pub preset_id: String,
    pub name: String,
    pub snapshot: crate::config::NodeConfigSnapshot,
    pub changes: Vec<PresetChange>,
    pub warnings: Vec<String>,
    pub requires_restart: bool,
    /// 应用前已保存上一版快照，通常为 true；回滚仍受 revision 保护。
    pub rollback_available: bool,
}

/// 配方目录。**唯一允许的应用列表**；前端不得自行扩展。
pub fn catalog() -> Vec<PresetCatalogItem> {
    vec![
        item(
            "quick-join",
            "邀请链接入网",
            "已有邀请时，去「创建或加入网络」粘贴链接",
            "在「网络管理 → 创建或加入网络」粘贴 mobihop://join/v1 邀请；网络名、凭据和虚拟地址由系统解析/生成，配方页不再重复填写。",
            "约 1 分钟",
            "简单",
            "temporary",
            &["有效的 mobihop://join/v1 邀请链接", "节点已安装并启动"],
            &[
                "邀请链接包含网络 PSK，只通过安全渠道传递",
                "新的临时协助邀请默认 2 小时；断开与撤销在「邀请设备」里操作",
                "CF 边缘低速兜底是专业项，只在完整 WebUI 的网络设置里填写",
            ],
            PresetStatus::Guided,
            Some("入网已有唯一写入口「创建或加入网络」；本项只做入口指引，不创建第二套凭据写入表单"),
            false,
            "N4",
        ),
        item(
            "safe-hardening",
            "安全加固",
            "收紧 ACL 与智能体权限，降低被横向利用的风险",
            "适合准备长期在线的生产节点；可能阻断现有跨设备访问，应用前请先预览。",
            "约 2 分钟",
            "中等",
            "shield",
            &["已了解现有 ACL /智能体访问关系", "准备在维护窗口重启节点"],
            &[
                "会要求 ACL 默认拒绝，并禁止 Any Allow",
                "会清空远端智能体调用白名单与目录；现有自动化可能失败",
                "配置写入后需重启节点才会生效，不会自动重启",
            ],
            PresetStatus::Supported,
            None,
            true,
            "迭代 2",
        ),
        item(
            "weak-network",
            "弱网 MTU 兼容",
            "把隧道 MTU 降到 1380，减少大包丢包和偶发断连",
            "适合移动网络、PPPoE 或经过多层隧道的链路；不改变路由、中继或 NAT 策略。",
            "约 1 分钟",
            "简单",
            "temporary",
            &["准备重启节点", "确认业务能接受更小的单包载荷"],
            &[
                "MTU 降低可能略微降低大文件吞吐",
                "不能保证穿透严格 NAT，也不会替代网络体检",
            ],
            PresetStatus::Supported,
            None,
            true,
            "迭代 2",
        ),
        item(
            "home-remote",
            "家庭远程访问",
            "在外面访问家里的电脑和 NAS",
            "需要子网代理、允许中继、DNS 与 ACL 的组合配置。",
            "约 3 分钟",
            "简单",
            "home",
            &["家庭网关节点", "规划好的家庭子网", "ACL 默认拒绝策略"],
            &["宣告家庭子网会扩大可达范围", "对称 NAT 下可能只能走中继"],
            PresetStatus::Planned,
            Some("需要子网代理、DNS 与 ACL 的组合写入；当前配方引擎只开放低风险字段"),
            true,
            "迭代 2",
        ),
        item(
            "office-branch",
            "办公室异地组网",
            "把办公室、仓库和家里连成一张网",
            "需要稳定网关、地址规划与跨地点 ACL。",
            "约 10 分钟",
            "中等",
            "office",
            &["每个地点一台常在线网关", "规划好互不冲突的子网"],
            &["地址冲突会导致路由异常", "子网代理会扩大可达范围"],
            PresetStatus::Planned,
            Some("需要控制面入网、ACL 与多地点路由编排；当前未开放"),
            true,
            "迭代 2",
        ),
        item(
            "server-gateway",
            "服务器 / 分支网关",
            "让云主机或软路由代理整个子网",
            "宣告子网、启用网关模式并配置开机自启。",
            "约 8 分钟",
            "中等",
            "cloud",
            &["root / 管理员权限", "明确的 LAN 子网与出口接口"],
            &[
                "可能造成路由冲突",
                "网关模式需要平台支持，配置错误会中断转发",
            ],
            PresetStatus::Planned,
            Some("子网宣告、网关模式与端口映射尚未接入配方写入，需先在真机完成路由冲突检查"),
            true,
            "迭代 2",
        ),
        item(
            "game-lan",
            "游戏联机加速",
            "和朋友像在同一个局域网里开黑",
            "需要延迟优先路径策略与稳定的 UDP 通道。",
            "约 2 分钟",
            "简单",
            "game",
            &["所有玩家已安装客户端", "稳定的 UDP 出站"],
            &["对称 NAT 下延迟可能升高", "临时网络结束后应更换凭据"],
            PresetStatus::Planned,
            Some("延迟优先路径策略尚未实现；只改 MTU 无法兑现该配方的承诺"),
            true,
            "迭代 2",
        ),
        item(
            "nas-private-cloud",
            "NAS / 私有云",
            "不暴露公网端口，也能访问家里的文件",
            "需要 NAS 入网、虚拟 IP 与按端口限制的访问策略。",
            "约 5 分钟",
            "简单",
            "nas",
            &["NAS 可安装客户端或通过网关代理", "已规划虚拟 IP"],
            &[
                "不要把 NAS 管理端口直接暴露到公网",
                "共享账号应使用独立凭据",
            ],
            PresetStatus::Planned,
            Some("需要端口级 ACL 与服务发现；当前配方引擎没有安全的端口策略输入"),
            true,
            "迭代 2",
        ),
        item(
            "dev-lab",
            "开发测试环境",
            "把笔记本、测试机和 CI 节点放进同一网段",
            "需要临时网络、子网路由与测试凭据隔离。",
            "约 4 分钟",
            "中等",
            "code",
            &["测试机与开发机可安装客户端", "了解测试环境网段"],
            &["测试网络不要复用生产凭据", "调试结束后清理临时路由"],
            PresetStatus::Planned,
            Some("需要临时网络生命周期与路由清理；尚未接入配方引擎"),
            true,
            "迭代 2",
        ),
        item(
            "iot-edge",
            "边缘设备 / IoT",
            "让分散在各地的小设备保持可观测",
            "需要设备命名、最小权限策略和健康巡检。",
            "约 15 分钟",
            "中等",
            "iot",
            &[
                "设备能运行轻量客户端",
                "有稳定的出站网络",
                "规划设备命名规则",
            ],
            &["弱口令设备会成为网络短板", "掉线时要区分网络问题与设备故障"],
            PresetStatus::Planned,
            Some("需要智能体策略、巡检与告警的组合；当前未开放"),
            true,
            "迭代 2",
        ),
        item(
            "multi-region",
            "多地域服务器互联",
            "把云上多地域节点连成内网",
            "需要虚拟地址规划、子网路由和故障切换。",
            "约 20 分钟",
            "中等",
            "cloud",
            &["各云主机可出站 UDP", "规划各 VPC 网段", "明确互访服务"],
            &["云安全组可能拦截 UDP", "跨地域流量可能计费"],
            PresetStatus::Planned,
            Some("需要多地点路由编排与成本/连通性预检；当前未开放"),
            true,
            "迭代 2",
        ),
        item(
            "ops-jump",
            "安全运维 / 跳板",
            "用私有网络替代暴露在公网的跳板机",
            "需要控制面 Token、授权设备清单、审计与回滚流程。",
            "约 8 分钟",
            "中等",
            "shield",
            &["已启用控制面 Token", "明确人员与设备清单", "具备审计流程"],
            &["高权限操作必须留痕", "不要与个人设备混在同一信任域"],
            PresetStatus::Planned,
            Some("需要控制面身份、审批和审计联动；当前未开放"),
            true,
            "迭代 2",
        ),
        item(
            "temp-demo",
            "临时演示 / 展会",
            "几分钟内搭好一张可展示的网络",
            "需要临时网络名、快速入网和演示结束后的清理。",
            "约 2 分钟",
            "简单",
            "temporary",
            &["所有演示设备已安装客户端", "准备可回收的临时网络名"],
            &["临时凭据不要长期保留", "展会网络可能不稳定"],
            PresetStatus::Planned,
            Some("需要临时网络生命周期与凭据回收；当前未开放"),
            true,
            "迭代 2",
        ),
    ]
}

/// 按 ID 查找目录项。未知 ID 返回 `None`，调用方不得猜测为 supported。
pub fn catalog_item(id: &str) -> Option<PresetCatalogItem> {
    catalog().into_iter().find(|item| item.id == id)
}

#[allow(clippy::too_many_arguments)]
fn item(
    id: &str,
    name: &str,
    tagline: &str,
    scenario: &str,
    minutes: &str,
    difficulty: &str,
    icon: &str,
    requires: &[&str],
    warnings: &[&str],
    status: PresetStatus,
    reason: Option<&str>,
    requires_restart: bool,
    phase: &str,
) -> PresetCatalogItem {
    PresetCatalogItem {
        id: id.into(),
        name: name.into(),
        tagline: tagline.into(),
        scenario: scenario.into(),
        minutes: minutes.into(),
        difficulty: difficulty.into(),
        icon: icon.into(),
        requires: requires.iter().map(|v| (*v).to_string()).collect(),
        warnings: warnings.iter().map(|v| (*v).to_string()).collect(),
        status,
        reason: reason.map(str::to_string),
        requires_restart,
        phase: phase.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quick_join_guides_to_the_single_network_entry() {
        let item = catalog_item("quick-join").expect("quick-join 必须保留目录项");
        assert_eq!(item.status, PresetStatus::Guided);
        assert!(!item.requires_restart);
        assert!(item.tagline.contains("创建或加入网络"));
        assert!(item.scenario.contains("创建或加入网络"));
        assert!(item
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("唯一写入口")));
    }
}
