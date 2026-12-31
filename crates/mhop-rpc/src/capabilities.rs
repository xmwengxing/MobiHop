//! 本地 WebUI 能力状态目录（`GET /api/v1/capabilities`）。
//!
//! 迭代 0 的纪律：
//! - 能力状态是前端置灰 / 展示的唯一真源，不能让前端根据版本号猜测；
//! - `writable = false` 的能力，前端**不得**渲染可点击的写操作；
//! - 未在目录中出现的能力视为“未宣告”，前端按 `verify`（需验证）保守处理；
//! - 本目录只描述控制 API 能力边界，不读取 / 泄露任何节点私钥或配置秘密。

use std::collections::BTreeMap;

use crate::model::{CapabilityFeature, CapabilitySnapshot, CapabilityStatus};

/// 构造单条能力描述。
fn cap(
    label: &str,
    status: CapabilityStatus,
    summary: &str,
    reason: Option<&str>,
    phase: Option<&str>,
    writable: bool,
) -> CapabilityFeature {
    CapabilityFeature {
        label: label.to_string(),
        status,
        summary: summary.to_string(),
        reason: reason.map(str::to_string),
        phase: phase.map(str::to_string),
        writable,
        // 默认归属完整 WebUI；只有明确加入 `gui` 的精简能力才出现在快速面板。
        surfaces: vec!["webui".to_string()],
    }
}

/// 返回控制面所属平台标识（与 `ui/` 能力提示约定的平台名一致）。
pub fn current_platform() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else {
        std::env::consts::OS
    }
}

/// 返回当前控制 API 的能力快照。
///
/// 注意：这里刻意使用静态目录而不是根据运行时探测结果推断。能力是否“已支持”
/// 必须由实现者显式维护，避免把“端点存在”误报成“功能完整”。
pub fn snapshot() -> CapabilitySnapshot {
    snapshot_for_platform(current_platform())
}

/// 按指定平台返回能力快照（便于宿主机单测覆盖 `android` 平台差异）。
pub(crate) fn snapshot_for_platform(platform: &str) -> CapabilitySnapshot {
    let mut features = BTreeMap::new();

    features.insert(
        "overview.read".into(),
        cap(
            "概览",
            CapabilityStatus::Supported,
            "展示节点摘要、实时吞吐、能力状态与最近一次网络体检评分。",
            Some("体检详情仍需在「诊断与日志」查看；概览不重复实现探测逻辑。"),
            Some("迭代 3"),
            false,
        ),
    );
    features.insert(
        "node.read".into(),
        cap(
            "节点只读信息",
            CapabilityStatus::Supported,
            "读取节点 ID、网络名、在线节点、NAT / 路径与实时吞吐。",
            None,
            None,
            false,
        ),
    );
    features.insert(
        "node.identity.write".into(),
        cap(
            "节点身份写入",
            CapabilityStatus::Supported,
            "修改设备名、网络名、监听地址、虚拟地址、初始节点与入网凭据；凭据只写不回显。",
            Some("身份密钥重新生成仍未开放；配置写入在节点重启后生效。"),
            None,
            true,
        ),
    );
    features.insert(
        "node.config.write".into(),
        cap(
            "节点配置写入",
            CapabilityStatus::Supported,
            "读取、校验、revision 并发保护、原子写入与上一版快照回滚。",
            Some("写入磁盘后需重启节点才会加载；导入 / 导出在节点页提供脱敏 JSON。"),
            None,
            true,
        ),
    );
    features.insert(
        "node.start_stop".into(),
        cap(
            "节点启停",
            CapabilityStatus::Supported,
            "启动 / 暂停业务流量，或重启节点并重新加载磁盘配置。",
            Some("停止只暂停业务数据面，控制 API 保持在线；重启会短暂断开。"),
            None,
            true,
        ),
    );
    features.insert(
        "profiles.write".into(),
        cap(
            "网络配置档案",
            CapabilityStatus::Supported,
            "创建 / 删除 / 激活多套相互独立的网络配置（网络名、凭据、虚拟网段、场景、图标）。",
            Some("档案只保存网络身份，不动监听 / 接口 / MTU / ACL；激活后需重启才加载新网段。"),
            None,
            true,
        ),
    );
    features.insert(
        "invite.control".into(),
        cap(
            "临时协助与断开",
            CapabilityStatus::Supported,
            "邀请链接默认 2 小时有效；列出受邀设备、只断开某一台、解除断开、轮换网络密钥、结束临时协助并回滚到之前的网络。",
            Some("「断开」只是本机策略（换一个入口仍能回来）；要让旧成员永久失效请用「吊销设备」（ADR-0022），不必轮换全网密钥。"),
            Some("N3"),
            true,
        ),
    );
    features.insert(
        "device.revoke".into(),
        cap(
            "按设备吊销",
            CapabilityStatus::Supported,
            "签发者签发带版本号的签名吊销列表：定点踢掉某一台设备，本机立即拒绝、其余节点经扩散采纳，无需全网轮换网络密钥。",
            Some("只有本网络的签发者能新增吊销；被吊销设备持同一邀请链接也无法再入网。旧节点忽略吊销帧（需升级才受保护）。"),
            Some("ADR-0022"),
            true,
        ),
    );
    features.insert(
        "device.approval".into(),
        cap(
            "入网审批（本机闸门）",
            CapabilityStatus::Supported,
            "签发者侧准入闸门：策略切为「人工批准」后，新发现的设备被本机挡住并进入待批准队列，在 WebUI 批准后放行并下发入网凭据；默认策略为「自动批准」，与既有入网行为一致。",
            Some("只在本机生效：被挡的设备仍可与网络里其它节点互通（各节点各有自己的闸门，旧节点没有这道闸门）。全网入网审批需强制凭据验收 + 旧节点兼容策略，涉及「两台设备 3 分钟互通」验收路径改动，未纳入本轮。审批不替代吊销：吊销是跨节点生效的密码学定点止血。"),
            Some("P1-2"),
            true,
        ),
    );
    features.insert(
        "relay.deploy".into(),
        cap(
            "中继部署",
            CapabilityStatus::Supported,
            "重型部署能力（Cloudflare 盲中继部署/回滚/删除/账号管理、VPS 命令生成与输出解析、边缘优选与压测）由官方内置插件「中继部署」（com.mobihop.relay-deploy）提供；Core 保留只读视图（GET /api/v1/relay/registry、GET /api/v1/relay/edge-ips）与配置写入（POST /api/v1/relay/deploy/apply）。",
            Some("未安装/未启用插件时重型端点返回 410 并引导安装；Cloudflare 令牌只保存在受限文件里，不会回显。"),
            Some("Phase 3/4"),
            true,
        ),
    );
    features.insert(
        "topology.live".into(),
        cap(
            "实时拓扑",
            CapabilityStatus::Supported,
            "基于已签名描述符、下一跳与 WebSocket 统计渲染拓扑与节点列表。",
            None,
            None,
            false,
        ),
    );
    features.insert(
        "presets.read".into(),
        cap(
            "一键配置目录",
            CapabilityStatus::Supported,
            "读取服务端配方目录、依赖、风险与可应用状态；未实现配方置灰。",
            None,
            Some("迭代 2"),
            false,
        ),
    );
    features.insert(
        "presets.preview".into(),
        cap(
            "配方差异预览",
            CapabilityStatus::Supported,
            "读取当前配置并生成字段级差异；只开放服务端标记 supported 的配方。",
            Some("预览不写盘；字段差异不含 PSK 或配置原文。"),
            Some("迭代 2"),
            false,
        ),
    );
    features.insert(
        "presets.apply".into(),
        cap(
            "配方应用与回滚",
            CapabilityStatus::Supported,
            "快照、原子应用、revision 冲突保护与回滚；不会静默重启节点。",
            Some("只允许目录中 supported 的配方；应用后需由用户手动重启。"),
            Some("迭代 2"),
            true,
        ),
    );
    features.insert(
        "doctor.run".into(),
        cap(
            "网络环境检测",
            CapabilityStatus::Supported,
            "真实执行权限 / TUN / 地址冲突 / 路由 / DNS / STUN（NAT·UDP）/ MTU / 防火墙 / 安全基线检查，生成共享报告与评分。",
            Some("路径 MTU 与时钟偏差未测量时明确标注“未测量”，不伪造通过；报告默认只存本机、不上传云端。"),
            Some("迭代 3"),
            true,
        ),
    );
    features.insert(
        "doctor.history".into(),
        cap(
            "体检历史与对比",
            CapabilityStatus::Supported,
            "读取历史报告（最多 20 份），修复后自动复测并给出前后对比。",
            Some("历史报告保存在节点 data_dir/doctor，可在 WebUI 导出 JSON / Markdown。"),
            Some("迭代 3"),
            false,
        ),
    );
    features.insert(
        "observability.read".into(),
        cap(
            "事件时间线与指标",
            CapabilityStatus::Supported,
            "结构化事件环形日志（最近 512 条，落盘 JSONL 轮转）经 `/api/v1/events` 提供给 WebUI 时间线，并以 Prometheus 文本从 `/metrics` 暴露节点身份、邻居数、流量、RTT/丢包与事件计数。",
            Some("两个端点都需 Bearer Token（与其余控制 API 一致）；指标含节点 ID 与邻居拓扑，按本机敏感信息对待。"),
            Some("Phase B"),
            false,
        ),
    );
    features.insert(
        "observability.export".into(),
        cap(
            "诊断包导出",
            CapabilityStatus::Supported,
            "`POST /api/v1/diag/export` 与 CLI `mobihop diag export` 共用同一份采集与脱敏实现：在本机采集配置、service.log 尾部、事件日志、体检报告与 RPC 快照，脱敏后打包成单个 tar；WebUI「诊断与日志」页可直接下载。",
            Some("不上传任何端点（包在本机内存生成后直接回给浏览器，节点不落盘）；PSK / Token / 邀请 URI / Bearer / 私钥块在导出时替换为 <redacted>，发送前仍建议自行检查。"),
            Some("Phase B / P1-3"),
            true,
        ),
    );
    features.insert(
        "observability.webhook".into(),
        cap(
            "事件推送出口（Webhook）",
            CapabilityStatus::Supported,
            "`/api/v1/webhooks` 管理多个推送端点（增删改查 + 手动测试投递），每个端点可按**事件类别**与**最低级别**过滤；投递带 `X-MobiHop-Signature: sha256=<hex>`（HMAC-SHA256，签名体为 `{timestamp}.{body}`）与 `X-MobiHop-Timestamp`，接收方须同时校验时间戳窗口以防重放。失败按指数退避重试（5xx / 429 / 408，上限 5 次），4xx 视为配置错误立即放弃。",
            Some("密钥只写不回显（读接口只给掩码）；投递不带任何节点凭据；端点必须是 https（http 仅允许回环），并拒绝指向私网 / 回环 / 链路本地 / CGNAT / 云元数据地址的目标（SSRF 防护）；事件内容按本机敏感信息对待，投递前请确认接收方可信。队列满时**丢弃并计数**，绝不反压事件日志。"),
            Some("P1-5"),
            true,
        ),
    );
    features.insert(
        "transport.policy.read".into(),
        cap(
            "传输策略与当前档位",
            CapabilityStatus::Supported,
            "`GET /api/v1/transport/policy` 返回降级 / 回切判据（含是否为默认值、生效代次）、每个邻居当前档位、最近切换的完整证据（前后档位、机器码、实测丢包 / RTT / 样本数、判定前计数、当时阈值与代次、耗时）与最多 8 条切换历史，以及最近 32 条路径层切换（直连 ⇄ 中继的原因、中继地址、双入口 / 描述符 / 配置声明）。",
            Some("档位与质量均为本机实测；无样本时字段为 null，不补 0。链路层切换（重建 / 采纳）标 samples=0 并注明无质量样本；重建失败只进 lastError，不算切换。阈值是默认值，不是承诺。"),
            Some("Phase C"),
            false,
        ),
    );
    features.insert(
        "transport.policy.write".into(),
        cap(
            "传输策略调参",
            CapabilityStatus::Supported,
            "`PUT /api/v1/transport/policy` 整表替换判据或恢复默认；区间校验（回切阈值必须优于降级阈值、窗口数 2–10、冷却 3–120），保存后节点进入一轮冷却再按新阈值判定。",
            Some("改判据会改变链路切换时机；调完不等于链路已更优，请结合事件时间线观察实际切换。"),
            Some("Phase C"),
            true,
        ),
    );
    features.insert(
        "acl.simulate".into(),
        cap(
            "ACL 策略模拟",
            CapabilityStatus::Supported,
            "`POST /api/v1/acl/simulate` 用本机**已安装**的 ACL 对「源→目的→协议/端口/标签」做一次只读裁决，返回放行/阻断、命中的第几条规则（priority）、比较过的规则数与默认动作；与服务端同一套匹配函数。",
            Some("模拟只覆盖本机已安装策略（控制面下发的那一份）；未安装策略时如实报告「直通」，不会伪造规则。"),
            Some("Phase D"),
            true,
        ),
    );
    features.insert(
        "agent.approvals".into(),
        cap(
            "智能体调用审批",
            CapabilityStatus::Supported,
            "节点配置 `agent-policy.json` 后，远端工具调用按策略裁决：高危/需审批的调用挂起并回审批 id，`GET /api/v1/agent/approvals` 列出队列、`POST /api/v1/agent/approvals/{id}` 批准或拒绝；批准只放行一次相同调用。",
            Some("未配置策略文件时端点返回 503（不伪造空队列）；策略文件损坏时节点按默认拒绝运行。"),
            Some("Phase D"),
            true,
        ),
    );
    features.insert(
        "host.sessions".into(),
        cap(
            "智能体 Host 会话",
            CapabilityStatus::Supported,
            "`/api/v1/host/sessions` 与插件 Host Function `host-sessions`：创建 / 查询 / 附着 / 中断 / 终止会话，argv 数组启动（不拼 shell）、环境变量白名单、PTY 或 headless、控制租约（默认单写者）与重启后记录重建。",
            Some("会话进程随节点守护进程生命周期；重启后记录标记为 lost，不伪造仍在运行。终端写入需要短期 Session Token + 控制租约；插件侧需 agent.session.control（create 另需 agent.process），且只能操作自己创建的会话。"),
            Some("Phase G1"),
            true,
        ),
    );
    features.insert(
        "host.terminal".into(),
        cap(
            "终端流",
            CapabilityStatus::Supported,
            "`/api/v1/host/sessions/{id}/terminal` 以 WebSocket 传输 open/data/input/resize/close/heartbeat/error 帧；插件侧经 Host Function `host-terminal`（write / resize，base64 原始字节）使用同一份终端。",
            Some("ConPTY 与 TUI 的 DSR/DA 查询（ESC[6n 等）由服务端自动应答，客户端不必模拟终端；宽字符按 1 格计，光标报告可能偏左；只读观察者写终端会被拒绝；插件需 agent.pty。"),
            Some("Phase G1"),
            false,
        ),
    );
    features.insert(
        "host.webproxy".into(),
        cap(
            "Web 反代",
            CapabilityStatus::Supported,
            "`/api/v1/host/webproxies` 与插件 Host Function `host-webproxy`：为本地 HTTP 服务开动态回环端口，带随机能力前缀；支持 HTTP / WebSocket / SSE，重写 Host/Origin/Referer/Set-Cookie/Location。",
            Some("只支持 http 目标（TLS 目标需先本机转发）；每个服务独立 token，停止后端口立即释放；插件需 agent.web_proxy，且只能列出 / 停止自己开的反代。"),
            Some("Phase G1"),
            true,
        ),
    );
    features.insert(
        "doctor.fix".into(),
        cap(
            "低风险一键修复",
            CapabilityStatus::Supported,
            "只自动应用低风险、可逆动作（当前为弱网 MTU 配方），应用后自动复测。",
            Some("ACL / 身份 / 子网等动作只给建议，必须回到配方预览或 WebUI 二次确认。"),
            Some("迭代 3"),
            true,
        ),
    );
    features.insert(
        "agent.inventory".into(),
        cap(
            "智能体设备与工具目录",
            CapabilityStatus::Supported,
            "展示已宣告智能体能力的设备、工具、权限、可调用判定与原因。",
            Some("可调用判定 = 在线 + 已宣告工具 + 未被远端拒绝；最终授权在被调方沙箱。"),
            Some("迭代 4"),
            false,
        ),
    );
    features.insert(
        "agent.schedule".into(),
        cap(
            "智能体协同调度",
            CapabilityStatus::Supported,
            "策略、任务队列、审批 / 拒绝 / 取消、并发 / 超时 / 重试 / 限速 / 每日预算与一键熔断。",
            Some("只能调用已注册工具；策略与队列写入只在完整 WebUI，GUI 只读。"),
            Some("迭代 4"),
            true,
        ),
    );
    features.insert(
        "agent.fuse".into(),
        cap(
            "智能体一键熔断",
            CapabilityStatus::Supported,
            "中止所有排队 / 待审批 / 执行中的远程任务，并记录原因。",
            Some("熔断会取消当前任务；已完成的调用不受影响。"),
            Some("迭代 4"),
            true,
        ),
    );
    features.insert(
        "compat.matrix".into(),
        cap(
            "兼容项矩阵",
            CapabilityStatus::Supported,
            "以只读矩阵展示第三方面板全部功能 / 设置的状态、原因与计划阶段。",
            Some("矩阵本身可用；所有控件均为占位，不写配置。"),
            None,
            false,
        ),
    );
    features.insert(
        "plugins.center".into(),
        cap(
            "插件中心",
            CapabilityStatus::Supported,
            "插件列表、安装/升级/启停/卸载、权限审阅、签名信任与沙箱 iframe（只读 Host API + 限流/心跳治理）。",
            // Phase B-6：签名验证已在 B-1 落地；但**可信公钥与撤销列表的写入口只在 CLI**
            // （`mobihop plugin trust add|revoke|revoke-package`），控制 API 不提供
            // 信任写入口 —— 否则被 XSS 的前端可以自己给自己加可信公钥。
            // P2-3：控制面补一个**只读**信任链展示（GET /api/v1/plugins/trust），
            // WebUI 可见可信公钥 / key id / 活动与撤销状态 / 撤销包哈希与原因，
            // 但管理（增删改）仍全部走 CLI。
            Some("信任链由 CLI 管理（mobihop plugin trust …），WebUI 只读展示（GET /api/v1/plugins/trust），不提供信任写入口"),
            None,
            true,
        ),
    );
    features.insert(
        "plugin.config".into(),
        cap(
            "插件配置",
            CapabilityStatus::Supported,
            "读取 / 保存 Manifest 声明的非敏感配置（enum / boolean / 受限 string / number）。",
            Some("GUI 只提供 enum 快速选项；完整配置在 WebUI 编辑。secret 类型不支持，值不写入审计。"),
            None,
            true,
        ),
    );
    if let Some(plugin_config) = features.get_mut("plugin.config") {
        plugin_config.surfaces = vec!["webui".into(), "gui".into()];
    }
    features.insert(
        "routing.diagnostics".into(),
        cap(
            "路由诊断",
            CapabilityStatus::Supported,
            "本机 Mesh 路由、只读传输配置与 STUN 诊断。",
            None,
            None,
            true,
        ),
    );
    features.insert(
        "tunnel.read".into(),
        cap(
            "出口节点状态",
            CapabilityStatus::Supported,
            "读取统一隧道分流策略、五类决策计数、远端出口与已授权设备列表、出口能力与配额使用；可切换远端出口节点，并发放 / 撤销出口授权。",
            Some("本机出口能力（off / direct / proxy）需重启节点后生效；出口授权为内存态，重启后需重新授权。"),
            Some("Phase G2 / P0-6"),
            true,
        ),
    );
    features.insert(
        "sandbox.policy".into(),
        cap(
            "零信任沙箱",
            CapabilityStatus::Supported,
            "目录白名单、命令黑名单与本地审计。",
            None,
            None,
            true,
        ),
    );
    features.insert(
        "logs.read".into(),
        cap(
            "日志读取",
            CapabilityStatus::Supported,
            "读取服务日志尾部（有界、脱敏，不含 Token / 凭据 / 邀请链接），并显示配置路径与 Token 文件路径。",
            Some("仅读取本机 service.log 的最近窗口；前台运行时日志输出到终端，不伪造内容。"),
            Some("迭代 1"),
            false,
        ),
    );
    features.insert(
        "logs.level.write".into(),
        cap(
            "日志级别切换",
            CapabilityStatus::Supported,
            "在运行中切换 tracing 过滤级别（trace / debug / info / warn / error 或过滤指令），立即生效。",
            Some("需要节点进程装配 tracing 重载句柄；未装配时端点返回不可用，重启后仍按启动参数生效。"),
            Some("迭代 1"),
            true,
        ),
    );
    features.insert(
        "service.control".into(),
        cap(
            "系统服务控制",
            CapabilityStatus::Supported,
            "安装、卸载系统服务，并显示服务模式与开机自启状态。",
            Some("安装 / 卸载需要管理员 / root；启停由桌面托盘统一处理，避免停止正在承载控制台的进程。"),
            None,
            true,
        ),
    );
    features.insert(
        "config.import_export".into(),
        cap(
            "配置导入 / 导出",
            CapabilityStatus::Supported,
            "导出脱敏配置档案、导入并预览后复用校验与原子保存。",
            Some("导出不含 PSK、relay_token、私钥或 Token；导入后仍需审阅并保存。"),
            None,
            true,
        ),
    );
    // 云控制台**已交付**，但不在本机 API 内：它是独立部署的 `mobihop-control`
    // 进程 + 独立前端（`ui/cloud`），因此不挂任何本地界面 surface（见下方清空）。
    features.insert(
        "cloud.registration".into(),
        cap(
            "控制面注册",
            CapabilityStatus::Supported,
            "在 WebUI 写入自托管控制面地址与一次性 enrollment 凭据；凭据只写不回显、不进导出与日志，保存后需重启。",
            Some("注册状态在写入并重启后由 `/api/v1/status` 返回；控制台本身仍由独立部署的 mobihop-control 提供。"),
            Some("迭代 5"),
            true,
        ),
    );
    features.insert(
        "cloud.console".into(),
        cap(
            "自托管云控制台",
            CapabilityStatus::Supported,
            "独立部署的 `mobihop-control`：设备舰队、心跳、告警、RBAC 与审计、备份校验与恢复。",
            Some(
                "不随节点二进制提供；需单独部署 mobihop-control 与 ui/cloud 前端，并为控制面配 TLS 终结。",
            ),
            Some("迭代 5"),
            false,
        ),
    );
    features.insert(
        "wireguard.portal".into(),
        cap(
            "WireGuard 门户",
            CapabilityStatus::Unsupported,
            "让 WireGuard 客户端接入 MobiHop 网络。",
            Some("未实现，且本轮不计划引入；不在 UI 提供假开关。"),
            None,
            false,
        ),
    );
    features.insert(
        "crypto.post_quantum".into(),
        cap(
            "后量子混合握手",
            CapabilityStatus::Supported,
            "新节点默认在 Noise 握手内协商 X25519 + ML-KEM-768（FIPS 203）；PQ 标志放在 Noise 认证载荷里，主动剥离会被认证失败拒绝。",
            Some("旧节点不识别 PQ 载荷时自动回退纯 X25519；本能力为只读事实，不提供关闭开关。"),
            Some("D7"),
            false,
        ),
    );
    features.insert(
        "encryption.disable".into(),
        cap(
            "关闭端到端加密",
            CapabilityStatus::Unsupported,
            "以明文方式运行数据面。",
            Some("与 MobiHop 安全模型冲突，永不提供。"),
            None,
            false,
        ),
    );
    features.insert(
        "multi_instance".into(),
        cap(
            "多网络实例",
            CapabilityStatus::Partial,
            "CLI + WebUI：`mhop multi --manifest multi-instance.toml` 在同一进程运行多个独立网络实例；每实例独立 data_dir / TUN 接口 / 监听端口 / 虚拟网段，TUN 两侧做地址域隔离；网络管理页可查看、热添加和热移除实例。",
            Some("仍为 Partial：热增删已产品化，但进程级设备名 / STUN / 事件日志 / 指标仍共享、Windows 双 TUN 验证、网关 / 出口节点 / 统一隧道 / 额外 routes / 自动虚拟地址仍未完成；控制 API 所在实例不能热移除。"),
            Some("D8-P2"),
            true,
        ),
    );
    features.insert(
        "i18n".into(),
        cap(
            "界面语言切换",
            CapabilityStatus::Supported,
            "简体中文 / English 界面与原生托盘菜单同步。",
            Some("支持系统跟随、简体中文与 English，持久化到 localStorage (mhop.locale) 并同步 Tauri 托盘。"),
            None,
            true,
        ),
    );
    if let Some(i18n) = features.get_mut("i18n") {
        i18n.surfaces = vec!["webui".into(), "gui".into()];
    }

    // GUI 只消费与新手路径直接相关的能力；其余保持在 WebUI。
    for id in [
        "overview.read",
        "node.read",
        "node.config.write",
        "node.start_stop",
        "profiles.write",
        "invite.control",
        "service.control",
        "topology.live",
        "presets.read",
        "presets.preview",
        "presets.apply",
        "doctor.run",
        "doctor.fix",
        "agent.inventory",
        "agent.fuse",
        "agent.approvals",
    ] {
        if let Some(feature) = features.get_mut(id) {
            if !feature.surfaces.iter().any(|s| s == "gui") {
                feature.surfaces.push("gui".to_string());
            }
        }
    }

    features.insert(
        "remote.agent".into(),
        cap(
          "远程智能体会话",
          CapabilityStatus::Supported,
          "远程智能体页面：本机 Host 会话的创建 / 附着 / 终端与 Web 反代，查看会话卡片与控制租约；页面内审批队列与只读调用链（callId / 会话 / 耗时）同页可用。跨设备接管需目标设备签发 Session Token。",
          Some("厂商目录（显示名 / 默认 argv / 12 项能力 / 安装探测）由核心 mobihop-host::providers 提供，GET /api/v1/host/sessions 与 /api/v1/host/providers 如实返回；前端不再硬编码厂商知识。原 plugins/remote-agent 已并入核心并删除（其 agent-request 从未被产品调用）。审批队列与安全页共用 GET/POST /api/v1/agent/approvals（批准只放行一次），不新增写端点。终端写入需 Session Token + 控制租约；跨设备接管走 E-1 会话发现 + E-2 令牌签发。"),
          Some("R6"),
          true,
        ),
    );
    // 快速面板的「远程会话」页可直接打开本机/远端会话终端与审批通知，
    // 因此该能力同时挂到 `gui`，否则通知里的批准/拒绝按钮会被误置灰。
    if let Some(feature) = features.get_mut("remote.agent") {
        if !feature.surfaces.iter().any(|s| s == "gui") {
            feature.surfaces.push("gui".to_string());
        }
    }

    // Phase G1 只交付端点与库；Phase 7 把同一组能力以 Host Function
    // （host-sessions / host-terminal / host-webproxy）暴露给内置插件。
    // 底层 Host 能力只挂 `plugin` surface；WebUI 的会话界面由 `remote.agent` 承载，
    // 不在两个能力项上重复登记同一入口。
    for id in ["host.sessions", "host.terminal", "host.webproxy"] {
        if let Some(feature) = features.get_mut(id) {
            feature.surfaces = vec!["plugin".to_string()];
        }
    }

    // 明确不提供的能力不在任一界面渲染。multi_instance 只挂完整 WebUI，
    // 不挂 GUI，避免快速面板出现把高级多网络配置当成第五类主操作的入口。
    for id in ["wireguard.portal", "encryption.disable"] {
        if let Some(feature) = features.get_mut(id) {
            feature.surfaces.clear();
        }
    }

    // 云控制台已实现，但由独立部署提供：本机两个界面都不应出现入口
    // （否则会指向不存在的本地端点）。
    if let Some(feature) = features.get_mut("cloud.console") {
        feature.surfaces.clear();
    }

    features.insert(
        "wake.on_lan".into(),
        cap(
            "远程开机（Wake-on-LAN）",
            if platform.eq_ignore_ascii_case("windows") {
                CapabilityStatus::Supported
            } else if platform.eq_ignore_ascii_case("android") {
                CapabilityStatus::Unsupported
            } else {
                CapabilityStatus::Partial
            },
            "设置页「远程开机」：Windows 目标检测网卡 / 电源 / 快速启动并给出引导与可复制命令；由同局域网常开辅助设备经加密 0x07 通道收到指令后发送魔术包；控制器导入开机信息后可在概览对离线设备一键开机并等待真实上线。",
            Some("目标关机后节点已停止，必须有同局域网常开辅助设备；不自动改 BIOS / 网卡驱动；第一版被控端仅支持 Windows 有线网卡，Wi-Fi 为实验性；不提供远程任意 MAC 唤醒。"),
            Some("WoL"),
            !platform.eq_ignore_ascii_case("android"),
        ),
    );
    // 远程开机属专业配置，只进完整 WebUI，不挂快速面板。
    if let Some(feature) = features.get_mut("wake.on_lan") {
        feature.surfaces = vec!["webui".to_string()];
    }

    if platform.eq_ignore_ascii_case("android") {
        for (id, reason) in [
            (
                "service.control",
                "Android 由前台 VpnService 托管节点生命周期，不支持桌面系统服务安装/卸载。",
            ),
            (
                "multi_instance",
                "Android 仅允许单个 VpnService 实例，暂不支持多进程多网络实例管理。",
            ),
        ] {
            if let Some(feature) = features.get_mut(id) {
                if feature.status == CapabilityStatus::Supported {
                    feature.status = CapabilityStatus::Partial;
                }
                feature.writable = false;
                feature.reason = Some(reason.to_string());
            }
        }
        if let Some(feature) = features.get_mut("plugins.center") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = true;
            feature.reason = Some(
                "Android 端开放 Declarative 轻插件（安装/升级/启停/卸载、非敏感配置与沙箱 UI 面板）；暂不支持 WASM 与 Native Companion 插件宿主。"
                    .to_string(),
            );
        }
        if let Some(feature) = features.get_mut("remote.agent") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = true;
            feature.reason = Some(
                "Android 移动端作为控制端支持连接网格内桌面设备的远程会话、TUI 终端与 WebUI；本机不扫描或托管本地命令行智能体。"
                    .to_string(),
            );
        }
        // Android 端平台边界：路由/出口/日志能力保留 WebUI 入口，但把不可用子能力在能力目录与页面上讲清楚。
        if let Some(feature) = features.get_mut("routing.diagnostics") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = true;
            feature.reason = Some(
                "Android 端支持 Mesh 路由表、静态路由、子网宣告、STUN 诊断与 user-nat 网关；kernel-nat 依赖 Linux nftables，Android 不可用。"
                    .to_string(),
            );
        }
        if let Some(feature) = features.get_mut("tunnel.read") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = true;
            feature.reason = Some(
                "Android 端支持远端出口切换、隧道分流状态与出口授权查看；本机出口能力 direct（内核 NAT/重定向）与 proxy（仅 Linux）不可用。"
                    .to_string(),
            );
        }
        if let Some(feature) = features.get_mut("logs.read") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = false;
            feature.reason = Some(
                "Android 嵌入式节点日志写入系统日志（logcat），不提供 service.log 文件读取。"
                    .to_string(),
            );
        }
        if let Some(feature) = features.get_mut("logs.level.write") {
            feature.status = CapabilityStatus::Partial;
            feature.writable = false;
            feature.reason = Some(
                "Android 嵌入式节点未装配 tracing 重载句柄，日志级别不可热切换；请使用 logcat 查看诊断日志。"
                    .to_string(),
            );
        }
    }

    CapabilitySnapshot {
        api: "mhop-rpc/1".into(),
        schema_version: 1,
        version: env!("CARGO_PKG_VERSION").into(),
        platform: platform.to_string(),
        features,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_platform_marks_desktop_system_capabilities_read_only_without_dropping_surfaces() {
        let snap = snapshot_for_platform("android");
        assert_eq!(snap.platform, "android");
        for id in ["service.control", "multi_instance"] {
            let feature = snap.features.get(id).expect("capability exists");
            assert!(!feature.writable, "{id} should be read-only on android");
            assert!(
                feature.surfaces.iter().any(|s| s == "webui"),
                "{id} must keep webui surface on android"
            );
            assert!(
                feature
                    .reason
                    .as_deref()
                    .is_some_and(|r| r.contains("Android")),
                "{id} must explain android limitation"
            );
        }
        for id in [
            "plugins.center",
            "remote.agent",
            "routing.diagnostics",
            "tunnel.read",
        ] {
            let feature = snap.features.get(id).expect("capability exists");
            assert_eq!(feature.status, CapabilityStatus::Partial);
            assert!(feature.writable, "{id} should be writable on android");
            assert!(
                feature.surfaces.iter().any(|s| s == "webui"),
                "{id} must keep webui surface on android"
            );
            assert!(
                feature
                    .reason
                    .as_deref()
                    .is_some_and(|r| r.contains("Android")),
                "{id} must explain android partial scope"
            );
        }
        for id in ["logs.read", "logs.level.write"] {
            let feature = snap.features.get(id).expect("capability exists");
            assert_eq!(feature.status, CapabilityStatus::Partial);
            assert!(!feature.writable, "{id} should be read-only on android");
            assert!(
                feature
                    .reason
                    .as_deref()
                    .is_some_and(|r| r.contains("Android") && r.contains("logcat")),
                "{id} must explain android logcat limitation"
            );
        }
        assert!(snap.features["node.config.write"].writable);
        assert!(snap.features["profiles.write"].writable);
        assert!(snap.features["doctor.run"].writable);
    }

    /// 迭代 6 双界面回归：GUI 只能看到计划裁决的精简能力（当前 19 项），
    /// 且不含任何高级/危险能力（防 §7.1 "GUI 不出现高级入口"）。
    #[test]
    fn gui_surfaces_are_exactly_the_approved_set() {
        let snap = snapshot();
        let gui: Vec<&String> = snap
            .features
            .iter()
            .filter(|(_, f)| f.surfaces.iter().any(|s| s == "gui"))
            .map(|(id, _)| id)
            .collect();
        let expected = [
            "overview.read",
            "node.read",
            "node.config.write",
            "node.start_stop",
            "profiles.write",
            "invite.control",
            "service.control",
            "topology.live",
            "presets.read",
            "presets.preview",
            "presets.apply",
            "doctor.run",
            "doctor.fix",
            "agent.inventory",
            "agent.approvals",
            "agent.fuse",
            "remote.agent",
            "plugin.config",
            "i18n",
        ];
        assert_eq!(gui.len(), expected.len(), "GUI 能力数量须严格匹配: {gui:?}");
        for id in expected {
            assert!(gui.contains(&&id.to_string()), "GUI 缺少能力 {id}");
        }
        // 高级能力绝不进 GUI。
        for id in [
            "wireguard.portal",
            "encryption.disable",
            "multi_instance",
            "plugins.center",
            "agent.sandbox",
            "node.config.import",
        ] {
            assert!(
                !gui.contains(&&id.to_string()),
                "高级能力 {id} 不得出现在 GUI"
            );
        }
    }

    #[test]
    fn multi_instance_is_partial_with_hot_management_webui() {
        let snap = snapshot();
        let feature = snap.features.get("multi_instance").expect("multi_instance");
        assert_eq!(feature.status, CapabilityStatus::Partial);
        assert!(feature.summary.contains("mhop multi"));
        assert!(feature.summary.contains("热添加"));
        assert!(feature
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("Partial")));
        assert_eq!(feature.surfaces, vec!["webui".to_string()]);
        assert!(feature.writable);
    }

    #[test]
    fn unsupported_capabilities_have_no_surface() {
        let snap = snapshot();
        for (id, f) in &snap.features {
            if f.status == CapabilityStatus::Unsupported {
                assert!(
                    f.surfaces.is_empty(),
                    "unsupported 能力 {id} 不得在任何界面出现"
                );
                assert!(!f.writable, "unsupported 能力 {id} 不得可写");
            }
        }
    }

    #[test]
    fn unimplemented_write_capabilities_are_not_writable() {
        let snap = snapshot();
        for (id, f) in &snap.features {
            if f.status == CapabilityStatus::Planned || f.status == CapabilityStatus::Verify {
                assert!(
                    !f.writable,
                    "未 supported 的能力 {id} 不得可写（防前端 fallback 解锁）"
                );
            }
        }
    }

    #[test]
    fn every_capability_has_status_and_reason_when_disabled() {
        let snap = snapshot();
        for (id, f) in &snap.features {
            assert!(!f.label.is_empty(), "能力 {id} 缺 label");
            assert!(!f.summary.is_empty(), "能力 {id} 缺 summary");
            if f.status != CapabilityStatus::Supported {
                assert!(
                    f.reason.is_some(),
                    "未支持能力 {id} 必须给出 reason（§7.1 禁用项有原因）"
                );
            }
        }
    }

    /// Phase A / 改进点 I2：`Planned` 必须以阶段名收口，不能只挂“尚未实现”。
    /// 目录是前端置灰的唯一真源，含糊的 Planned 会让用户等待一个不存在的排期。
    #[test]
    fn planned_capabilities_name_a_phase() {
        let snap = snapshot();
        for (id, f) in &snap.features {
            if f.status == CapabilityStatus::Planned {
                assert!(
                    f.phase.as_deref().is_some_and(|p| !p.trim().is_empty()),
                    "Planned 能力 {id} 必须写明阶段"
                );
            }
        }
    }

    /// Phase 7：三个智能体 Host 能力只以插件 Host Function 形式暴露，
    /// 不得同时挂到 WebUI / GUI（那会指向尚未实现的页面）。
    #[test]
    fn host_capabilities_are_plugin_surface_only() {
        let snap = snapshot();
        for id in ["host.sessions", "host.terminal", "host.webproxy"] {
            let f = snap.features.get(id).unwrap_or_else(|| panic!("缺少 {id}"));
            assert_eq!(
                f.surfaces,
                vec!["plugin".to_string()],
                "{id} 只应挂 plugin surface: {:?}",
                f.surfaces
            );
            assert_eq!(
                f.status,
                CapabilityStatus::Supported,
                "{id} 已交付，不得报未支持"
            );
        }
    }

    /// R6：远程智能体 一等页面已交付，必须挂 webui surface 且可写。
    /// 与前端 `FALLBACK_CAPABILITIES['remote.agent']` 保持一致（两份目录的回归锁）。
    #[test]
    fn remote_agent_is_supported_webui_surface() {
        let snap = snapshot();
        let f = snap
            .features
            .get("remote.agent")
            .expect("缺少 remote.agent（前端 FALLBACK 也须同步）");
        assert_eq!(f.status, CapabilityStatus::Supported);
        assert!(f.surfaces.iter().any(|s| s == "webui"), "必须挂 webui");
        assert!(f.writable, "远程智能体需创建 / 附着等写操作");
    }

    /// Phase 4：中继部署的重型能力已迁移到官方内置插件；能力目录必须如实说明，
    /// 不得继续宣称 Core 端点提供一键部署（未启用插件时重型端点返回 410）。
    #[test]
    fn relay_deploy_is_plugin_provided_and_core_keeps_only_apply() {
        let snap = snapshot();
        let f = snap
            .features
            .get("relay.deploy")
            .expect("缺少 relay.deploy");
        assert_eq!(f.status, CapabilityStatus::Supported);
        assert!(
            f.summary.contains("com.mobihop.relay-deploy"),
            "必须指明由官方内置插件提供：{}",
            f.summary
        );
        assert!(
            f.summary.contains("POST /api/v1/relay/deploy/apply"),
            "必须说明 Core 保留的配置写入路径：{}",
            f.summary
        );
        assert!(
            f.reason.as_deref().unwrap_or_default().contains("410"),
            "必须说明重型端点返回 410：{:?}",
            f.reason
        );
    }

    /// 回归锁定：云控制台已交付（`mobihop-control` + `ui/cloud`），能力目录不得
    /// 再报 Planned，也不得在本机界面挂入口（否则指向不存在的本地端点）。
    #[test]
    fn cloud_console_is_supported_without_local_surface() {
        let snap = snapshot();
        let f = snap
            .features
            .get("cloud.console")
            .expect("缺少 cloud.console");
        assert_eq!(
            f.status,
            CapabilityStatus::Supported,
            "云控制台已交付，能力状态不得仍为 Planned"
        );
        assert!(
            f.surfaces.is_empty(),
            "云控制台属于独立部署，本机 WebUI/GUI 不得挂入口: {:?}",
            f.surfaces
        );
        assert!(!f.writable, "云控制台不通过本机 API 写入");
        assert!(
            f.reason
                .as_deref()
                .unwrap_or_default()
                .contains("mobihop-control"),
            "reason 必须指向真实交付物 mobihop-control"
        );
    }

    /// P1-3：诊断包导出已补 WebUI 入口，能力目录必须声明可写且挂在 webui surface。
    /// 回归锁：否则界面按钮会永久置灰（前端 `canWrite` 只认控制面的 `writable`）。
    #[test]
    fn diag_export_is_writable_on_webui_only() {
        let snap = snapshot();
        let f = snap
            .features
            .get("observability.export")
            .expect("缺少 observability.export（前端 FALLBACK 也须同步）");
        assert_eq!(f.status, CapabilityStatus::Supported);
        assert!(
            f.writable,
            "WebUI 已有导出入口，必须声明 writable（否则按钮永久置灰）"
        );
        assert_eq!(
            f.surfaces,
            vec!["webui".to_string()],
            "诊断包导出属专业操作，只进完整 WebUI，不得进快速面板: {:?}",
            f.surfaces
        );
        // 纪律：目录本身必须写明「不上传」。
        assert!(
            f.reason.as_deref().unwrap_or_default().contains("不上传"),
            "reason 必须声明不上传任何端点"
        );
    }

    /// P1-5：Webhook 属专业操作（会向外部发数据），必须**只**进完整 WebUI；
    /// 且目录必须写明「密钥只写不回显」与 SSRF 边界 —— 这两条是安全承诺，
    /// 前端与审计都要能读到，不能只藏在代码注释里。
    #[test]
    fn webhook_is_webui_only_and_declares_secret_and_ssrf_boundary() {
        let snap = snapshot();
        let f = snap
            .features
            .get("observability.webhook")
            .expect("缺少 observability.webhook（前端 FALLBACK 也须同步）");
        assert_eq!(f.status, CapabilityStatus::Supported);
        assert!(
            f.writable,
            "已有写入口，必须声明 writable（否则按钮永久置灰）"
        );
        assert_eq!(
            f.surfaces,
            vec!["webui".to_string()],
            "Webhook 会向外部发数据，只进完整 WebUI，不得进快速面板: {:?}",
            f.surfaces
        );
        let reason = f.reason.as_deref().unwrap_or_default();
        assert!(reason.contains("只写不回显"), "reason 必须声明密钥不回显");
        assert!(reason.contains("https"), "reason 必须声明传输加密要求");
        assert!(reason.contains("SSRF"), "reason 必须声明 SSRF 防护边界");
    }

    /// P1-2：入网审批只进完整 WebUI（专业操作不进快速面板），且 reason 必须写明
    /// 「只在本机生效」—— 否则会被误读成全网入网审批。
    #[test]
    fn device_approval_is_webui_only_and_declares_local_scope() {
        let snap = snapshot();
        let f = snap
            .features
            .get("device.approval")
            .expect("缺少 device.approval（前端 FALLBACK 也须同步）");
        assert_eq!(f.status, CapabilityStatus::Supported);
        assert!(f.writable, "审批是写操作，必须声明 writable");
        assert_eq!(
            f.surfaces,
            vec!["webui".to_string()],
            "审批属专业操作，只进完整 WebUI: {:?}",
            f.surfaces
        );
        assert!(
            f.reason
                .as_deref()
                .unwrap_or_default()
                .contains("只在本机生效"),
            "reason 必须声明本机闸门边界（防止误读成全网审批）"
        );
    }
}
