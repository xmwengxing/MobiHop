/**
 * 能力状态（capability）前端辅助模块。
 *
 * 设计约束：
 * - `/api/v1/capabilities` 是唯一真源；本文件的 `FALLBACK_CAPABILITIES` 只用于
 *   控制面不可达 / Mock 演示时保持只读骨架可见，**不得**据此解锁写操作。
 * - 未在响应中宣告的能力按 `verify`（需验证）处理，并禁止写操作。
 * - `surfaces` 决定能力属于完整 WebUI、精简 GUI 面板，还是两者共用。
 * - 状态色只是辅助，徽章始终带文字，避免只靠颜色传达信息。
 */

import type {
  CapabilitiesResponse,
  CapabilityFeature,
  CapabilityStatus,
  CapabilitySurface,
} from './types';

/** 状态元数据：徽章文案、颜色与解释。 */
export const CAPABILITY_STATUS_META: Record<
  CapabilityStatus,
  { label: string; description: string; badgeClass: string; dotClass: string }
> = {
  supported: {
    label: '已支持',
    description: '已有真实实现，可在能力范围内使用。',
    badgeClass: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200',
    dotClass: 'bg-emerald-400',
  },
  partial: {
    label: '部分支持',
    description: '已有部分实现，仍缺 UI、写入、一致性或真机验证。',
    badgeClass: 'border-amber-500/40 bg-amber-500/10 text-amber-200',
    dotClass: 'bg-amber-400',
  },
  planned: {
    label: '计划中',
    description: '尚未实现，已列入后续迭代。',
    badgeClass: 'border-sky-500/40 bg-sky-500/10 text-sky-200',
    dotClass: 'bg-sky-400',
  },
  unsupported: {
    label: '不提供',
    description: '与项目安全模型或架构冲突，不计划支持。',
    badgeClass: 'border-rose-500/40 bg-rose-500/10 text-rose-200',
    dotClass: 'bg-rose-400',
  },
  verify: {
    label: '需验证',
    description: '技术可能可行，但必须先 PoC / 真机验证；不得先开放写操作。',
    badgeClass: 'border-violet-500/40 bg-violet-500/10 text-violet-200',
    dotClass: 'bg-violet-400',
  },
};

/** 状态排序：总览卡片按这个顺序统计。 */
export const CAPABILITY_STATUS_ORDER: CapabilityStatus[] = [
  'supported',
  'partial',
  'planned',
  'verify',
  'unsupported',
];

/** 构造能力条目。 */
function feature(
  label: string,
  status: CapabilityStatus,
  surfaces: CapabilitySurface[],
  summary: string,
  reason: string | null = null,
  phase: string | null = null,
  writable = false,
): CapabilityFeature {
  return { label, status, summary, reason, phase, writable, surfaces };
}

/**
 * 控制面不可达时的保守目录。
 *
 * 与 `crates/mhop-rpc/src/capabilities.rs` 保持同一组 ID；状态不用于解锁写操作。
 */
export const FALLBACK_CAPABILITIES: CapabilitiesResponse = {
  api: 'mhop-rpc/1',
  schemaVersion: 1,
  version: 'dev',
  platform: 'unknown',
  features: {
    'overview.read': feature(
      '概览',
      'supported',
      ['webui', 'gui'],
      '展示节点摘要、实时吞吐、能力状态与最近一次网络体检评分。',
      '体检详情在「诊断与日志」查看；概览不重复实现探测逻辑。',
      '迭代 3',
    ),
    'node.read': feature(
      '节点只读信息',
      'supported',
      ['webui', 'gui'],
      '读取节点 ID、网络名、在线节点、NAT / 路径与实时吞吐。',
    ),
    'node.identity.write': feature(
      '节点身份写入',
      'supported',
      ['webui'],
      '修改设备名、网络名、监听地址、虚拟地址、初始节点与入网凭据；凭据只写不回显。',
      '身份密钥重新生成仍未开放；网络名 / 凭据 / Seed / 中继保存后立即生效，地址类字段仍需重启。',
    ),
    'node.config.write': feature(
      '节点配置写入',
      'supported',
      ['webui', 'gui'],
      '读取、校验、revision 并发保护、原子写入、热加载与上一版快照回滚。',
      '网络名 / 凭据 / Seed / 中继立即生效；监听地址、虚拟地址等仍需重启。导入 / 导出在节点页提供脱敏 JSON。',
    ),
    'node.start_stop': feature(
      '节点启停',
      'supported',
      ['webui', 'gui'],
      '暂停 / 恢复业务数据面，或重启节点并重新加载磁盘配置。',
      '停止只暂停业务流量，控制 API 保持在线；重启会短暂断开控制台。',
      '迭代 1',
    ),
    'profiles.write': feature(
      '网络配置档案',
      'supported',
      ['webui', 'gui'],
      '创建 / 删除 / 激活多套相互独立的网络配置（网络名、凭据、虚拟网段、场景、图标）。',
      '档案只保存网络身份，不动监听 / 接口 / MTU / ACL；激活后需重启才加载新网段。',
    ),
    'wake.on_lan': feature(
      '远程开机（Wake-on-LAN）',
      'partial',
      ['webui'],
      '设置页「远程开机」：Windows 目标检测网卡 / 电源 / 快速启动并给出引导与可复制命令；由同局域网常开辅助设备经加密 0x07 通道收到指令后发送魔术包；控制器导入开机信息后可在概览对离线设备一键开机并等待真实上线。',
      '目标关机后节点已停止，必须有同局域网常开辅助设备；不自动改 BIOS / 网卡驱动；第一版被控端仅支持 Windows 有线网卡，Wi-Fi 为实验性；不提供远程任意 MAC 唤醒。',
      'WoL',
      true,
    ),
    'relay.deploy': feature(
    '中继部署',
    'supported',
    ['webui'],
    '重型部署能力（Cloudflare 盲中继部署/回滚/删除/账号管理、VPS 命令生成与输出解析、边缘优选与压测）由官方内置插件「中继部署」（com.mobihop.relay-deploy）提供；Core 保留只读视图（GET /api/v1/relay/registry、GET /api/v1/relay/edge-ips）与配置写入（POST /api/v1/relay/deploy/apply）。',
    '未安装/未启用插件时重型端点返回 410 并引导安装；Cloudflare 令牌只保存在受限文件里，不会回显。',
    'Phase 3/4',
    true,
  ),
  'invite.control': feature(
      '临时协助与断开',
      'supported',
      ['webui', 'gui'],
      '邀请链接默认 2 小时有效；列出受邀设备、只断开某一台、解除断开、轮换网络密钥、结束临时协助并回滚到之前的网络。',
      '「断开」只是本机策略（换一个入口仍能回来）；要让旧成员永久失效请用「吊销设备」（ADR-0022），不必轮换全网密钥。',
      'N3',
      true,
    ),
    'device.revoke': feature(
      '按设备吊销',
      'supported',
      ['webui'],
      '签发者签发带版本号的签名吊销列表：定点踢掉某一台设备，本机立即拒绝、其余节点经扩散采纳，无需全网轮换网络密钥。',
      '只有本网络的签发者能新增吊销；被吊销设备持同一邀请链接也无法再入网。旧节点忽略吊销帧（需升级才受保护）。',
      'ADR-0022',
      true,
    ),
    'device.approval': feature(
      '入网审批（本机闸门）',
      'supported',
      ['webui'],
      '签发者侧准入闸门：策略切为「人工批准」后，新发现的设备被本机挡住并进入待批准队列，在 WebUI 批准后放行并下发入网凭据；默认策略为「自动批准」，与既有入网行为一致。',
      '只在本机生效：被挡的设备仍可与网络里其它节点互通（各节点各有自己的闸门，旧节点没有这道闸门）。全网入网审批需强制凭据验收 + 旧节点兼容策略，涉及「两台设备 3 分钟互通」验收路径改动，未纳入本轮。审批不替代吊销：吊销是跨节点生效的密码学定点止血。',
      'P1-2',
      true,
    ),
    'topology.live': feature(
      '实时拓扑',
      'supported',
      ['webui', 'gui'],
      '基于已签名描述符、下一跳与 WebSocket 统计渲染拓扑与节点列表。',
    ),
    'presets.read': feature(
      '一键配置目录',
      'supported',
      ['webui', 'gui'],
      '读取服务端配方目录、依赖、风险与可应用状态；未实现配方置灰。',
      null,
      '迭代 2',
    ),
    'presets.preview': feature(
      '配方差异预览',
      'supported',
      ['webui', 'gui'],
      '读取当前配置并生成字段级差异；只开放服务端标记 supported 的配方。',
      '预览不写盘；字段差异不含 PSK 或配置原文。',
      '迭代 2',
    ),
    'presets.apply': feature(
      '配方应用与回滚',
      'supported',
      ['webui', 'gui'],
      '快照、原子应用、revision 冲突保护与回滚；不会静默重启节点。',
      '只允许目录中 supported 的配方；应用后需由用户手动重启。',
      '迭代 2',
    ),
    'doctor.run': feature(
      '网络环境检测',
      'supported',
      ['webui', 'gui'],
      '真实执行权限 / TUN / 地址冲突 / 路由 / DNS / STUN（NAT·UDP）/ MTU / 防火墙 / 安全基线检查，生成共享报告与评分。',
      '路径 MTU 与时钟偏差未测量时明确标注“未测量”；报告默认只存本机、不上传云端。',
      '迭代 3',
      true,
    ),
    'doctor.history': feature(
      '体检历史与对比',
      'supported',
      ['webui'],
      '读取历史报告，修复后自动复测并给出前后对比，可导出 JSON / Markdown。',
      '历史报告保存在节点 data_dir/doctor（最多 20 份）。',
      '迭代 3',
    ),
    'observability.read': feature(
      '事件时间线与指标',
      'supported',
      ['webui'],
      '结构化事件环形日志（最近 512 条，落盘 JSONL 轮转）经 `/api/v1/events` 提供给 WebUI 时间线，并以 Prometheus 文本从 `/metrics` 暴露节点身份、邻居数、流量、RTT/丢包与事件计数。',
      '两个端点都需 Bearer Token；指标含节点 ID 与邻居拓扑，按本机敏感信息对待。',
      'Phase B',
      false,
    ),
    'observability.export': feature(
      '诊断包导出',
      'supported',
      ['webui'],
      '`POST /api/v1/diag/export` 与 CLI `mobihop diag export` 共用同一份采集与脱敏实现：在本机采集配置、service.log 尾部、事件日志、体检报告与 RPC 快照，脱敏后打包成单个 tar；WebUI「诊断与日志」页可直接下载。',
      '不上传任何端点（包在本机内存生成后直接回给浏览器，节点不落盘）；PSK / Token / 邀请 URI / Bearer / 私钥块在导出时替换为 <redacted>，发送前仍建议自行检查。',
      'Phase B / P1-3',
      true,
    ),
  'observability.webhook': feature(
    '事件推送出口（Webhook）',
    'supported',
    ['webui'],
    '`/api/v1/webhooks` 管理多个推送端点（增删改查 + 手动测试投递），每个端点可按事件类别与最低级别过滤；投递带 `X-MobiHop-Signature: sha256=<hex>`（HMAC-SHA256，签名体为 `{timestamp}.{body}`）与 `X-MobiHop-Timestamp`，接收方须同时校验时间戳窗口以防重放。失败按指数退避重试（5xx / 429 / 408，上限 5 次），4xx 视为配置错误立即放弃。',
    '密钥只写不回显（读接口只给掩码）；投递不带任何节点凭据；端点必须是 https（http 仅允许回环），并拒绝指向私网 / 回环 / 链路本地 / CGNAT / 云元数据地址的目标（SSRF 防护）；事件内容按本机敏感信息对待，投递前请确认接收方可信。队列满时丢弃并计数，绝不反压事件日志。',
    'P1-5',
    true,
  ),
    'remote.agent': feature(
      '远程智能体 会话',
      'supported',
      ['webui', 'gui'],
      '远程智能体 页面：本机 Host 会话的创建 / 附着 / 终端与 Web 反代，查看会话卡片与控制租约；页面内审批队列与只读调用链（callId / 会话 / 耗时）同页可用。跨设备接管需目标设备签发 Session Token。',
      '厂商目录（显示名 / 默认 argv / 12 项能力 / 安装探测）由核心 mobihop-host::providers 提供，GET /api/v1/host/sessions 与 /api/v1/host/providers 如实返回；前端不再硬编码厂商知识。原 plugins/remote-agent 已并入核心并删除（其 agent-request 从未被产品调用）。审批队列与安全页共用 GET/POST /api/v1/agent/approvals（批准只放行一次），不新增写端点。终端写入需 Session Token + 控制租约；跨设备接管走 E-1 会话发现 + E-2 令牌签发。',
      'R6',
      true,
    ),
    'host.sessions': feature(
      '智能体 Host 会话',
      'supported',
      ['plugin'],
      '`/api/v1/host/sessions` 创建 / 查询 / 附着 / 中断 / 终止会话：argv 数组启动（不拼 shell）、环境变量白名单、PTY 或 headless、控制租约（默认单写者）与重启后记录重建。',
      '会话进程随节点守护进程生命周期；重启后记录标记为 lost，不伪造仍在运行。终端写入需要短期 Session Token + 控制租约。',
      'Phase G1',
      true,
    ),
    'host.terminal': feature(
      '终端流',
      'supported',
      ['plugin'],
      '`/api/v1/host/sessions/{id}/terminal` 以 WebSocket 传输 open/data/input/resize/close/heartbeat/error 帧；断线重连先回放最近 64 KiB 输出。',
      'ConPTY 与 TUI 的 DSR/DA 查询（ESC[6n 等）由服务端自动应答，客户端不必模拟终端；宽字符按 1 格计，光标报告可能偏左；只读观察者写终端会被拒绝。',
      'Phase G1',
      false,
    ),
    'host.webproxy': feature(
      'Web 反代',
      'supported',
      ['plugin'],
      '`/api/v1/host/webproxies` 为本地 HTTP 服务开动态回环端口，带随机能力前缀；支持 HTTP / WebSocket / SSE，重写 Host/Origin/Referer/Set-Cookie/Location。',
      '只支持 http 目标（TLS 目标需先本机转发）；每个服务独立 token，停止后端口立即释放。',
      'Phase G1',
      true,
    ),
    'doctor.fix': feature(
      '低风险一键修复',
      'supported',
      ['webui', 'gui'],
      '只自动应用低风险、可逆动作（弱网 MTU 配方），应用后自动复测。',
      'ACL / 身份 / 子网动作只给建议，必须回到配方预览或 WebUI 二次确认。',
      '迭代 3',
      true,
    ),
    'agent.inventory': feature(
      '智能体设备与工具目录',
      'supported',
      ['webui', 'gui'],
      '展示已宣告智能体能力的设备、工具、权限、可调用判定与原因。',
      '可调用判定 = 在线 + 已宣告工具 + 未被远端拒绝；最终授权在被调方沙箱。',
      '迭代 4',
    ),
    'agent.schedule': feature(
      '智能体协同调度',
      'supported',
      ['webui'],
      '策略、任务队列、审批 / 拒绝 / 取消、并发 / 超时 / 重试 / 限速 / 每日预算与一键熔断。',
      '只能调用已注册工具；策略与队列写入只在完整 WebUI，GUI 只读。',
      '迭代 4',
      true,
    ),
    'agent.fuse': feature(
      '智能体一键熔断',
      'supported',
      ['webui', 'gui'],
      '中止所有排队 / 待审批 / 执行中的远程任务，并记录原因。',
      '熔断会取消当前任务；已完成的调用不受影响。',
      '迭代 4',
      true,
    ),
    'compat.matrix': feature(
      '兼容项矩阵',
      'supported',
      ['webui'],
      '以只读矩阵展示第三方面板全部功能 / 设置的状态、原因与计划阶段。',
      '矩阵本身可用；所有控件均为占位，不写配置。',
    ),
    'plugins.center': feature(
      '插件中心',
      'supported',
      ['webui'],
      '插件列表、安装/升级/启停/卸载、权限审阅、签名信任与沙箱 iframe（只读 Host API + 限流/心跳治理）。',
      '可信公钥与撤销列表由 CLI 管理（mobihop plugin trust …），WebUI 只读展示（GET /api/v1/plugins/trust），不提供信任写入口',
      null,
      true,
    ),
    'plugin.config': feature(
      '插件配置',
      'supported',
      ['webui', 'gui'],
      '读取 / 保存 Manifest 声明的非敏感配置；GUI 只提供 enum 快速选项。',
      '完整配置在 WebUI 编辑；secret 类型不支持，配置值不写入审计。',
      null,
      true,
    ),
    'routing.diagnostics': feature(
      '路由诊断',
      'supported',
      ['webui'],
      '本机 Mesh 路由、只读传输配置与 STUN 诊断。',
      null,
      null,
      true,
    ),
    'tunnel.read': feature(
      '出口节点状态',
      'supported',
      ['webui'],
      '读取统一隧道分流策略、五类决策计数、远端出口与已授权设备列表、出口能力与配额使用；可切换远端出口节点，并发放 / 撤销出口授权。',
      '本机出口能力（off / direct / proxy）需重启节点后生效；出口授权为内存态，重启后需重新授权。',
      'Phase G2 / P0-6',
      true,
    ),
    'sandbox.policy': feature(
      '零信任沙箱',
      'supported',
      ['webui'],
      '目录白名单、命令黑名单与本地审计。',
      null,
      null,
      true,
    ),
    'acl.simulate': feature(
      'ACL 策略模拟',
      'supported',
      ['webui'],
      '用本机已安装的 ACL 对「源→目的→协议/端口/标签」做一次只读裁决：放行 / 阻断、命中的第几条规则与比较过的规则数。',
      '只覆盖控制面下发的本机策略；未安装策略时如实报告「直通」，不伪造规则。',
      'Phase D',
      true,
    ),
    'agent.approvals': feature(
      '智能体调用审批',
      'supported',
      ['webui', 'gui'],
      '策略要求审批的远端工具调用挂起并回审批 id；审批队列可列出、批准或拒绝，批准只放行一次相同调用。',
      '未配置策略文件时端点返回 503（不伪造空队列）；策略文件损坏时节点按默认拒绝运行。',
      'Phase D',
      true,
    ),
    'transport.policy.read': feature(
      '传输策略与当前档位',
      'supported',
      ['webui'],
      '返回降级 / 回切判据、每个邻居当前档位、最近切换的前后档位 / 机器码 / 实测丢包 / RTT / 样本 / 判定前计数 / 当时阈值与代次 / 耗时、最多 8 条切换历史，以及最近 32 条路径层切换（直连 ⇄ 中继）证据。',
      '档位与质量均为本机实测；无样本时字段为 null，不补 0。链路层切换标 samples=0 并注明无质量样本；重建失败只进 lastError，不算切换。',
      'Phase C',
    ),
    'transport.policy.write': feature(
      '传输策略调参',
      'supported',
      ['webui'],
      '整表替换判据或恢复默认；区间校验通过后节点进入一轮冷却，再按新阈值判定。',
      '改判据会改变链路切换时机；调完不等于链路已更优，请结合事件时间线观察实际切换。',
      'Phase C',
      true,
    ),
    'logs.read': feature(
      '日志读取',
      'supported',
      ['webui'],
      '读取服务日志尾部（有界、脱敏，不含 Token / 凭据 / 邀请链接），并显示配置路径与 Token 文件路径。',
      '仅读取本机 service.log 的最近窗口；前台运行时日志输出到终端，不伪造内容。',
      '迭代 1',
    ),
    'logs.level.write': feature(
      '日志级别切换',
      'supported',
      ['webui'],
      '在运行中切换 tracing 过滤级别（trace / debug / info / warn / error 或过滤指令），立即生效。',
      '需要节点进程装配 tracing 重载句柄；未装配时端点返回不可用。',
      '迭代 1',
      true,
    ),
    'service.control': feature(
      '系统服务控制',
      'supported',
      ['webui', 'gui'],
      '安装、卸载系统服务，并显示服务模式与开机自启；启停由桌面托盘统一处理。',
      '安装 / 卸载需要管理员或 root；失败会返回真实权限错误。',
      '迭代 1',
    ),
    'config.import_export': feature(
      '配置导入 / 导出',
      'supported',
      ['webui'],
      '导出脱敏 JSON、导入并校验；导入不会包含也不接受 PSK / 中继令牌。',
      '导入后仍需保存并重启节点才会生效。',
      '迭代 1',
    ),
    // 服务端能力的离线回退副本：必须与 `crates/mhop-rpc/src/capabilities.rs` 一致。
    // 云控制台已交付，但由独立部署的 mobihop-control 提供，本机界面只提供“注册”。
    'cloud.registration': feature(
      '控制面注册',
      'supported',
      ['webui'],
      '在 WebUI 写入自托管控制面地址与一次性 enrollment 凭据；凭据只写不回显、不进导出与日志，保存后需重启。',
      '注册状态在写入并重启后由 `/api/v1/status` 返回；控制台本身仍由独立部署的 mobihop-control 提供。',
      '迭代 5',
      true,
    ),
    'cloud.console': feature(
      '自托管云控制台',
      'supported',
      [],
      '独立部署的 `mobihop-control`：设备舰队、心跳、告警、RBAC 与审计、备份校验与恢复。',
      '不随节点二进制提供；需单独部署 mobihop-control 与 ui/cloud 前端，并为控制面配 TLS 终结。',
      '迭代 5',
    ),
    'wireguard.portal': feature(
      'WireGuard 门户',
      'unsupported',
      [],
      '让 WireGuard 客户端接入 MobiHop 网络。',
      '未实现且本轮不计划引入；不在 UI 提供假开关。',
    ),
    'crypto.post_quantum': feature(
      '后量子混合握手',
      'supported',
      ['webui'],
      '新节点默认在 Noise 握手内协商 X25519 + ML-KEM-768（FIPS 203）；PQ 标志放在 Noise 认证载荷里，主动剥离会被认证失败拒绝。',
      '旧节点不识别 PQ 载荷时自动回退纯 X25519；该能力为只读事实，不提供关闭开关。',
      'D7',
    ),
    'encryption.disable': feature(
      '关闭端到端加密',
      'unsupported',
      [],
      '以明文方式运行数据面。',
      '与 MobiHop 安全模型冲突，永不提供。',
    ),
    'multi_instance': feature(
      '多网络实例',
      'partial',
      ['webui'],
      '同一进程运行多个独立网络实例，每实例独立 data_dir / TUN / 监听 / 虚拟网段；单网卡模式可在 WebUI 从网络档案一键启用并重启进入多网并发，之后支持热增删。',
      '仍为 Partial：设备名 / STUN 已按实例化，但网关、出口节点、统一隧道、额外 routes 与自动虚拟地址仍不支持；Windows 双 TUN 仅可行性验证，未覆盖生产矩阵。',
      'D8-P4 / 受控启动',
    ),
    'i18n': feature(
      '界面语言切换',
      'supported',
      ['webui', 'gui'],
      '简体中文 / English 界面与原生托盘菜单同步。',
      '支持系统跟随、简体中文与 English，持久化到 localStorage (mhop.locale) 并同步 Tauri 托盘。',
      undefined,
      true,
    ),
  },
};

/** 按界面过滤能力清单（服务端已过滤时是幂等操作）。 */
export function filterCapabilities(
  data: CapabilitiesResponse,
  surface: CapabilitySurface,
): CapabilitiesResponse {
  const features: Record<string, CapabilityFeature> = {};
  for (const [id, item] of Object.entries(data.features)) {
    if (item.surfaces.includes(surface)) features[id] = item;
  }
  return { ...data, features };
}

/** 控制面不可达时按界面过滤后的保守目录。 */
export function fallbackCapabilities(surface: CapabilitySurface): CapabilitiesResponse {
  return filterCapabilities(FALLBACK_CAPABILITIES, surface);
}

/** 未宣告能力的保守占位。 */
export function unknownCapability(id: string): CapabilityFeature {
  return feature(
    id,
    'verify',
    [],
    '控制面未返回该能力的状态。',
    '请检查 /api/v1/capabilities；在确认前不得开放写操作。',
    null,
    false,
  );
}

/** 取能力条目：优先使用控制面响应，缺失时退回保守占位。 */
export function capabilityOf(
  data: CapabilitiesResponse | null,
  id: string,
): CapabilityFeature {
  return data?.features[id] ?? FALLBACK_CAPABILITIES.features[id] ?? unknownCapability(id);
}

/** 判断某项能力是否允许写操作；控制面未返回数据时一律不允许。 */
export function canWrite(data: CapabilitiesResponse | null, id: string): boolean {
  return data !== null && data.features[id]?.writable === true;
}

/** 按状态统计能力数量。 */
export function summarizeCapabilities(
  data: CapabilitiesResponse | null,
): Record<CapabilityStatus, number> {
  const out: Record<CapabilityStatus, number> = {
    supported: 0,
    partial: 0,
    planned: 0,
    unsupported: 0,
    verify: 0,
  };
  const features = data?.features ?? FALLBACK_CAPABILITIES.features;
  for (const item of Object.values(features)) out[item.status] += 1;
  return out;
}
