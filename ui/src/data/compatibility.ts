/**
 * 第三方面板兼容项矩阵（只读）。
 *
 * 目的：把常用组网面板里的功能 / 设置逐项映射到 MobiHop 的状态，避免用户
 * 在 WebUI 里找不到对应项时误以为“漏做了”。矩阵不读取第三方配置，也不写
 * 任何配置；以下为静态迁移对照，不探测当前节点或实时授权。
 */

import type { CapabilityStatus } from '../api/types.ts';
import { readAppliedLocale, type Locale } from '../i18n/core.ts';
import { tNet, type NetworkKey } from '../i18n/network.ts';

const COMPAT_CATEGORY_KEY_MAP: Record<string, NetworkKey> = {
  基础网络: 'net.compat.cat.basic',
  路由与子网: 'net.compat.cat.routing',
  安全与凭据: 'net.compat.cat.security',
  传输与穿透: 'net.compat.cat.transport',
  服务与系统: 'net.compat.cat.service',
  协同与扩展: 'net.compat.cat.collab',
};

/** Locale-aware compatibility category label (accepts stable zh-CN category key). */
export function compatCategoryLabel(category: string, locale: Locale = readAppliedLocale()): string {
  const key = COMPAT_CATEGORY_KEY_MAP[category];
  return key ? tNet(key, undefined, locale) : category;
}

/** Locale-aware compatibility entry scope label. */
export function compatScopeLabel(scope: CompatibilityScope, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.compat.scope.${scope}` as NetworkKey, undefined, locale);
}

/** Locale-aware capability status label for compatibility matrix filters. */
export function compatStatusLabel(status: CapabilityStatus, locale: Locale = readAppliedLocale()): string {
  return tNet(`net.compat.status.${status}` as NetworkKey, undefined, locale);
}

/** Locale-aware compatibility item name (falls back to raw item name). */
export function compatItemName(item: CompatibilityItem, locale: Locale = readAppliedLocale()): string {
  const key = `net.compat.item.${item.id}.name` as NetworkKey;
  const out = tNet(key, undefined, locale);
  return out === key ? item.name : out;
}

/** Locale-aware compatibility item note (falls back to raw item note). */
export function compatItemNote(item: CompatibilityItem, locale: Locale = readAppliedLocale()): string {
  const key = `net.compat.item.${item.id}.note` as NetworkKey;
  const out = tNet(key, undefined, locale);
  return out === key ? item.note : out;
}

/** 功能入口归属。 */
export type CompatibilityScope = 'webui' | 'gui' | 'both' | 'cloud' | 'none';

export interface CompatibilityItem {
  /** 稳定 ID（用于搜索 / 深链）。 */
  id: string;
  /** 分类。 */
  category: string;
  /** 功能 / 设置名称。 */
  name: string;
  /** 当前状态。 */
  status: CapabilityStatus;
  /** 入口归属。 */
  scope: CompatibilityScope;
  /** 说明（为什么是这个状态）。 */
  note: string;
}

export const COMPAT_CATEGORIES = [
  '基础网络',
  '路由与子网',
  '安全与凭据',
  '传输与穿透',
  '服务与系统',
  '协同与扩展',
] as const;

export const COMPAT_SCOPE_LABEL: Record<CompatibilityScope, string> = {
  webui: 'WebUI',
  gui: '快速面板',
  both: 'WebUI + 快速面板',
  cloud: '云控制台',
  none: '不提供',
};

export const COMPAT_ITEMS: CompatibilityItem[] = [
  // 基础网络
  {
    id: 'network-name',
    category: '基础网络',
    name: '网络名称与入网凭据',
    status: 'supported',
    scope: 'webui',
    note: '可在网络管理页修改网络名与入网凭据；原子写入、revision 冲突保护与快照回滚，凭据只写不回显。',
  },
  {
    id: 'device-name',
    category: '基础网络',
    name: '设备名称与别名',
    status: 'supported',
    scope: 'webui',
    note: '可在网络管理页修改设备别名；写入磁盘后需重启节点才随签名描述符同步到全网。',
  },
  {
    id: 'node-id',
    category: '基础网络',
    name: '节点 ID 与公钥指纹',
    status: 'partial',
    scope: 'both',
    note: '完整控制台概览可查看节点 ID；当前不显示本机公钥指纹。',
  },
  {
    id: 'initial-peers',
    category: '基础网络',
    name: '初始节点 / 对等发现',
    status: 'supported',
    scope: 'webui',
    note: '可在网络管理页增删 Seed（地址 + 节点 ID），保存后立即热加载；已发现节点仍在拓扑中展示。',
  },
  {
    id: 'node-lifecycle',
    category: '基础网络',
    name: '节点启动 / 停止',
    status: 'supported',
    scope: 'both',
    note: 'WebUI 与快速面板都有启动 / 暂停入口；停止只暂停业务流量，控制 API 保持在线。',
  },
  {
    id: 'node-restart',
    category: '基础网络',
    name: '节点重启',
    status: 'supported',
    scope: 'both',
    note: '网络管理页可重启节点并重新加载磁盘配置；控制台会短暂断开，失败原因原样展示。',
  },
  {
    id: 'config-import-export',
    category: '基础网络',
    name: '配置导入 / 导出',
    status: 'supported',
    scope: 'webui',
    note: '网络管理页支持脱敏 JSON 导出与导入校验；PSK / 中继令牌 / 私钥 / Token 不进入导出文件。',
  },
  {
    id: 'config-validate',
    category: '基础网络',
    name: '配置校验',
    status: 'supported',
    scope: 'webui',
    note: '保存前可校验 CIDR、端口、Seed、MTU 与端口映射参数；校验失败不触碰当前文件。',
  },
  {
    id: 'config-revision',
    category: '基础网络',
    name: '配置版本 / 回滚',
    status: 'supported',
    scope: 'webui',
    note: '写入使用 revision + If-Match 并发保护，每次成功写入保留上一版快照并可回滚。',
  },
  {
    id: 'topology',
    category: '基础网络',
    name: '实时拓扑与节点列表',
    status: 'supported',
    scope: 'both',
    note: '基于签名描述符、下一跳与 WebSocket 实时事件渲染。',
  },
  {
    id: 'path-explain',
    category: '基础网络',
    name: '路径解释（直连 / 中继）',
    status: 'supported',
    scope: 'both',
    note: '展示直连 / 经中继与下一跳；缺测量时明确显示“暂无实测数据”。',
  },
  {
    id: 'virtual-ipv4',
    category: '基础网络',
    name: '虚拟 IPv4',
    status: 'supported',
    scope: 'both',
    note: '网络管理页可编辑虚拟 IPv4 CIDR；保存后需重启节点，重启前页面如实提示。',
  },
  {
    id: 'virtual-ipv6',
    category: '基础网络',
    name: '虚拟 IPv6',
    status: 'partial',
    scope: 'both',
    note: '网络管理页可编辑虚拟 IPv6 CIDR 并展示描述符地址；自动地址规划与冲突建议仍待后续。',
  },

  // 路由与子网
  {
    id: 'subnet-proxy',
    category: '路由与子网',
    name: 'CIDR 子网代理',
    status: 'partial',
    scope: 'webui',
    note: '路由页可配置 IPv4 宣告子网、静态导入路由与 user-nat / kernel-nat 网关（LAN IP、网卡），保存后需重启节点；暂不支持 IPv6 宣告。Mesh 路由表只编辑本机转发条目，不安装系统路由。',
  },
  {
    id: 'route-table',
    category: '路由与子网',
    name: '路由表查看',
    status: 'supported',
    scope: 'webui',
    note: '展示转发表与动态添加的路由条目，支持 15 秒轮询与手动刷新、生效/被学习路由覆盖标识，以及动态路由文件损坏时的降级警告。',
  },
  {
    id: 'manual-route',
    category: '路由与子网',
    name: '手动路由 / 指定下一跳',
    status: 'supported',
    scope: 'webui',
    note: '可从设备列表选择在线目的节点添加 / 移除本机 Mesh 路由；禁止 /0 默认路由，下一跳由节点计算；同前缀学习路由优先，页面标明是否生效并可重新启用历史保存项。',
  },
  {
    id: 'exit-node',
    category: '路由与子网',
    name: '出口节点 / 默认路由',
    status: 'partial',
    scope: 'webui',
    note: '路由页可配置远端出口（立即生效）、本机出口能力与高级策略（故障策略、代理端点、默认配额，需重启）以及按设备授予出口权限（配额/TTL）；授权为内存态，代理出口仅 Linux，重启后需重新授权。',
  },
  {
    id: 'custom-relay',
    category: '路由与子网',
    name: '自定义中继',
    status: 'supported',
    scope: 'webui',
    note: '到达点页可维护 UDP 中继和 WSS 边缘房间；中继部署可创建并应用新到达点。',
  },

  // 传输与穿透
  {
    id: 'transports',
    category: '传输与穿透',
    name: '传输协议与切换策略',
    status: 'partial',
    scope: 'webui',
    note: 'UDP 和 WSS 配置状态只读；传输策略可调整降级与回切阈值。无全局协议开关或 QUIC。',
  },
  {
    id: 'p2p-stun',
    category: '传输与穿透',
    name: 'P2P 打洞 / STUN 探测',
    status: 'supported',
    scope: 'webui',
    note: '诊断页使用当前 UDP 监听口做 STUN 探测，显示实际映射、样本和耗时。',
  },
  {
    id: 'port-forward',
    category: '传输与穿透',
    name: '端口映射 / UPnP',
    status: 'supported',
    scope: 'webui',
    note: '网络管理页可选择 off / auto / UPnP / NAT-PMP / PCP，并设置租约与网关；映射在重启后建立，失败会写入日志与事件。',
  },
  {
    id: 'wireguard-portal',
    category: '传输与穿透',
    name: 'WireGuard 门户',
    status: 'unsupported',
    scope: 'none',
    note: '本轮不计划引入；不在界面提供假开关。',
  },
  {
    id: 'mtu',
    category: '传输与穿透',
    name: 'MTU / 分片诊断',
    status: 'partial',
    scope: 'webui',
    note: '网络管理页可配置隧道 MTU（需重启）；路径 MTU 主动探测仍未实现，未测量时就显示“未测量”。',
  },

  // 安全与凭据
  {
    id: 'e2e-encryption',
    category: '安全与凭据',
    name: '端到端加密',
    status: 'supported',
    scope: 'both',
    note: '数据面默认加密；界面只展示状态，不提供关闭入口。',
  },
  {
    id: 'disable-encryption',
    category: '安全与凭据',
    name: '关闭端到端加密',
    status: 'unsupported',
    scope: 'none',
    note: '与安全模型冲突，永不提供。',
  },
  {
    id: 'key-rotation',
    category: '安全与凭据',
    name: '网络密钥轮换',
    status: 'supported',
    scope: 'webui',
    note: '在邀请与临时协助轮换密钥。旧凭据会失效，需保留的设备应重新加入。',
  },
  {
    id: 'acl',
    category: '安全与凭据',
    name: 'ACL / 节点访问控制',
    status: 'partial',
    scope: 'webui',
    note: '本机可模拟已安装 ACL；策略签发走独立控制面，本机配置文件设置授权上限。',
  },
  {
    id: 'sandbox',
    category: '安全与凭据',
    name: '零信任沙箱',
    status: 'supported',
    scope: 'webui',
    note: '目录白名单、命令黑名单与本地审计已可用。',
  },
  {
    id: 'approval',
    category: '安全与凭据',
    name: '高危命令审批',
    status: 'supported',
    scope: 'webui',
    note: '安全页可展示挂起审批并批准 / 拒绝；批准只放行一次相同调用，配置策略文件后生效。',
  },
  {
    id: 'control-token',
    category: '安全与凭据',
    name: '控制面 Token',
    status: 'supported',
    scope: 'both',
    note: '两个界面共用同一 Token；只保存在本机 localStorage，不进 URL。',
  },
  {
    id: 'plugin-trust',
    category: '安全与凭据',
    name: '插件签名与信任',
    status: 'partial',
    scope: 'webui',
    note: '已有信任级别展示；完整签名链与吊销列表待完善。',
  },
  {
    id: 'audit',
    category: '安全与凭据',
    name: '智能体调用审计',
    status: 'supported',
    scope: 'webui',
    note: '展示桥接器审计日志；导出与保留策略待后续迭代。',
  },

  // 服务与系统
  {
    id: 'service-mode',
    category: '服务与系统',
    name: '服务模式 / 开机自启',
    status: 'supported',
    scope: 'webui',
    note: '服务与系统页可安装 / 卸载系统服务并查看服务模式与开机自启；启停与切换由桌面托盘统一处理，需要管理员或 root。',
  },
  {
    id: 'logs',
    category: '服务与系统',
    name: '日志读取 / 日志级别',
    status: 'supported',
    scope: 'webui',
    note: '诊断页可读取服务日志尾部（有界、脱敏）并在支持的进程上切换运行时级别；无日志文件时明确显示空态。',
  },
  {
    id: 'auto-update',
    category: '服务与系统',
    name: '签名升级与回滚',
    status: 'partial',
    scope: 'none',
    note: '通过 CLI 的 mobihop update apply / rollback 管理签名升级；控制台不提供自动更新。',
  },
  {
    id: 'cloud-console',
    category: '服务与系统',
    name: '自托管云控制台',
    status: 'supported',
    scope: 'cloud',
    note: '云控制台单独部署并配置 TLS。当前节点的注册在「服务与系统 → 控制面注册」。',
  },
  {
    id: 'sso',
    category: '服务与系统',
    name: '单点登录 / 多用户',
    status: 'unsupported',
    scope: 'none',
    note: '本机控制台是单用户界面，不提供单点登录或多租户。',
  },
  {
    id: 'telemetry',
    category: '服务与系统',
    name: '指标导出 / 遥测',
    status: 'partial',
    scope: 'webui',
    note: '`/metrics` 已提供 Prometheus 文本（需 Bearer Token）；WebUI 尚无图表页，OTLP 与主动上报均未实现。',
  },
  {
    id: 'i18n',
    category: '服务与系统',
    name: '中文 / 英文界面',
    status: 'supported',
    scope: 'both',
    note: '已支持简体中文 / English 实时切换与跟随系统；入口在「设置 → 系统设置」，同步作用于所有控制台窗口。',
  },
  {
    id: 'theme',
    category: '服务与系统',
    name: '深色 / 浅色主题',
    status: 'partial',
    scope: 'webui',
    note: '支持跟随系统 / 浅色 / 深色，立即生效并保存在本机浏览器；入口在「设置 → 系统设置」。',
  },
  {
    id: 'mobile',
    category: '服务与系统',
    name: '移动端适配',
    status: 'supported',
    scope: 'both',
    note: '窄屏使用单列布局与窄屏菜单；表格在自身区域内滚动。',
  },

  // 协同与扩展
  {
    id: 'agent-federation',
    category: '协同与扩展',
    name: '智能体工具联邦',
    status: 'partial',
    scope: 'both',
    note: '可查看已宣告的工具和设备。在完整控制台配置调度策略、预算与队列。',
  },
  {
    id: 'agent-schedule',
    category: '协同与扩展',
    name: '智能体调度 / 审批 / 熔断',
    status: 'supported',
    scope: 'webui',
    note: '智能体协同页可创建任务、查看队列、审批 / 拒绝 / 取消、查看审计并一键熔断；未注册工具会被真实拒绝。',
  },
  {
    id: 'plugins',
    category: '协同与扩展',
    name: '插件中心 / UI 沙箱',
    status: 'supported',
    scope: 'webui',
    note: '插件列表、启停、信任与短期 UI 会话已可用。',
  },
  {
    id: 'compat-matrix',
    category: '协同与扩展',
    name: '兼容项矩阵',
    status: 'supported',
    scope: 'webui',
    note: '本页即矩阵；只读，不修改任何配置。状态以服务端能力目录与真实实现为准。',
  },
];
