export type GuiViewId = 'overview' | 'network' | 'plugins' | 'remote' | 'doctor' | 'agents' | 'logs';

const webGroups = {
  network: '组网',
  operations: '运维与安全',
  collaboration: '协同与扩展',
  system: '系统',
} as const;

type Subpage = readonly [id: string, label: string, keywords?: string];

const webPages = {
  overview: { label: '概览', group: 'network', description: '查看本机状态、设备和链路。', tabs: [] },
  network: { label: '网络管理', group: 'network', description: '管理网络配置档案、入网邀请、多网并发与连接设置。', tabs: [
    ['profiles', '网络配置档案', '创建 切换 启动 暂停 重启 网络名 Seed 中继地址 Cloudflare WSS 到达点 MTU 监听 端口映射 IPv4 IPv6 虚拟地址 网关 本机连接设置'],
    ['invites', '入网与邀请', '加入网络 入网 邀请链接 粘贴 二维码 临时协助 撤销 断开 恢复 轮换密钥 PSK 审批 吊销'],
    ['multi', '多网并发', '多网络实例 多网卡 清单 同时运行 只读 状态 虚拟地址'],
    ['revisions', '配置版本', '校验 导入 导出 回滚 revision 快照'],
  ] },
  optimize: { label: '网络体检与优化', group: 'network', description: '一键体检与低风险优化、预设与自定义优化场景、STUN 穿透探测。', tabs: [
    ['doctor', '体检与优化建议', '排障 历史 报告 复测 导出 延迟 丢包 优化建议'],
    ['profiles', '优化场景方案', '场景 配方 弱网 极速直连 CGNAT IPv6 安全加固 切换 保存 导入 导出'],
    ['stun', 'STUN 与穿透探测', 'NAT UDP 穿透 反射地址'],
  ] },
  routing: { label: '路由与子网', group: 'network', description: '查看流量去向，管理手工 Mesh 路由。', tabs: [
    ['table', '路由表', 'CIDR 下一跳 网关 子网宣告'], ['exit', '出口状态', 'Exit Node 默认路由 DNS'],
    ['transport', '传输策略', 'UDP WSS 阈值 降级 回切 冷却'],
  ] },
  agents: { label: '智能体协同', group: 'collaboration', description: '让 AI 客户端通过 MCP 调用全网工具，或直接向其他设备发起任务。', tabs: [
    ['tools', '工具联邦', '三步 概览 状态 设备 工具 共享 沙箱 暴露'], ['mcp', '接入 AI 客户端', 'MCP IDE Claude Code Cursor Windsurf Cline OpenCode Codex Gemini Qwen 一键接入'],
    ['tasks', '跨机调用与任务', '发起任务 出站保护 熔断 调度 活动 脉冲'], ['diagnose', '体检与追踪', '体检 统计 时间线 追踪 按调用方'],
  ] },
  remote: { label: '远程智能体', group: 'collaboration', description: '管理全网设备的智能体 TUI 终端、WebUI 会话与本机智能体发现。', tabs: [
    ['workspace', '会话工作台', '远程终端 TUI WebUI OpenCode DeepSeek Claude Codex Gemini Qwen Pi Cursor Shell 会话'],
    ['harnesses', '本机智能体与共享', '识别 扫描 登记 Harness 共享 MCP 自定义 CLI 外部 WebUI'],
  ] },
  plugins: { label: '插件', group: 'collaboration', description: '查看插件的运行状态、来源和授权。', tabs: [] },
  diagnostics: { label: '日志与排障', group: 'operations', description: '查看事件时间线、路径切换证据、运行日志与脱敏诊断包。', tabs: [
    ['events', '事件时间线', '握手 降级智能体调用 路径切换 Webhook 推送'],
    ['logs', '运行日志', '日志级别 service.log'],
    ['bundle', '诊断包导出', 'tar 脱敏 快照 导出 排障'],
  ] },
  security: { label: '安全', group: 'operations', description: '查看访问边界、处理审批、管理智能体沙箱。', tabs: [
    ['access', '访问与 ACL', '模拟 策略 规则'], ['approvals', '审批', '批准 放行 拒绝 Host'],
    ['sandbox', '智能体沙箱', '目录 白名单 黑名单 权限'], ['audit', '审计', '主体 访问记录'],
  ] },
  service: { label: '服务与系统', group: 'operations', description: '管理操作系统服务和自托管控制面注册。', tabs: [
    ['process', '本机服务', '系统服务 开机自启 安装 卸载'], ['registration', '控制面注册', 'enrollment 云管理'],
    ['system', '系统信息', '路径 日志目录 平台'],
  ] },
  settings: { label: '设置', group: 'system', description: '管理系统设置、访问令牌、语言与外观、远程开机配置，查看版本信息。', tabs: [
    ['access', '系统设置', '系统设置 语言 外观 主题 Token 令牌 基址 授权 WebSocket'],
    ['wol', '远程开机', '远程开机 Wake on LAN WOL 魔术包 网络唤醒 辅助设备 BIOS 网卡 开机'],
    ['about', '关于', '版本 检查更新'],
  ] },
  compat: { label: '兼容项', group: 'system', description: '查找其他组网工具的对应功能和入口。', tabs: [] },
} as const satisfies Record<string, { label: string; group: keyof typeof webGroups; description: string; tabs: readonly Subpage[] }>;

export type WebViewId = keyof typeof webPages;
type WebSubpage = { [Page in WebViewId]: `${Page}-${(typeof webPages)[Page]['tabs'][number][0]}` }[WebViewId];
export type WebFragment = WebViewId | WebSubpage | 'overview-list';
export type GuiFragment = GuiViewId | 'logs-runtime' | 'network-invites' | 'network-create';

export const WEB_VIEWS = (Object.keys(webPages) as WebViewId[]).map((id) => {
  const page = webPages[id];
  return { id, label: page.label, group: webGroups[page.group] };
});

// 一级入口 6 个不变：原「网络体检」槽位换成「远程会话」（完整控制台会话工作台的
// 快速面板适配版）；体检页本身保留为深链页（概览「查看体检」仍进 #doctor，不占一级导航）。
export const GUI_VIEWS: { id: GuiViewId; label: string }[] = [
  { id: 'overview', label: '概览' }, { id: 'network', label: '网络管理' },
  { id: 'plugins', label: '插件列表' }, { id: 'remote', label: '远程会话' },
  { id: 'agents', label: '智能体协同' }, { id: 'logs', label: '日志与事件' },
];

export const WEB_ROUTES: ReadonlyMap<string, WebRoute> = new Map([
  ...WEB_VIEWS.flatMap(({ id }) => {
    const tabs: readonly Subpage[] = webPages[id].tabs;
    return [
      [id, { view: id, tab: tabs[0]?.[0], fragment: id }],
      ...tabs.map(([tab]) => [`${id}-${tab}`, { view: id, tab, fragment: `${id}-${tab}` as WebFragment }] as const),
    ] as const;
  }),
  ['overview-list', { view: 'overview', tab: 'list', fragment: 'overview-list' }],
]);

export interface WebRoute {
  view: WebViewId;
  tab?: string;
  fragment: WebFragment;
}

const webAliases: ReadonlyMap<string, WebFragment> = new Map([
  ['mesh', 'overview'], ['topology', 'overview'], ['mesh-topology', 'overview'], ['mesh-list', 'overview-list'],
  ['node', 'network'],
  // 场景配置 + 体检收口到「网络体检与优化」后的旧书签兼容。
  ['scenarios', 'optimize-profiles'], ['presets', 'optimize-profiles'],
  ['scenarios-weak-network', 'optimize-profiles'], ['scenarios-safe-hardening', 'optimize-profiles'],
  ['doctor', 'optimize-doctor'], ['diagnostics-doctor', 'optimize-doctor'],
  ['diagnostics-stun', 'optimize-stun'], ['routing-stun', 'optimize-stun'],
  ['logs', 'diagnostics-logs'], ['events', 'diagnostics-events'], ['agent', 'agents'],
  ['remote-agent', 'remote'], ['remote-approvals', 'security-approvals'], ['sandbox', 'security-sandbox'], ['routing-cidr', 'routing-table'],
  ['agent-devices', 'agents-tools'], ['agent-overview', 'agents-tools'],
  ['agent-federated-tools', 'agents-tools'], ['agent-tasks', 'agents-tasks'], ['agent-policy', 'agents-tasks'],
  ['agents-policy', 'agents-tasks'], ['agent-diagnose', 'agents-diagnose'], ['agent-mcp-config', 'agents-mcp'], ['agent-pulse-monitor', 'agents-tasks'],
  // 网络管理 7→4 页签收口后的旧书签兼容：到达点与本机连接设置并入档案页，加入网络并入入网与邀请页。
  ['network-arrivals', 'network-profiles'], ['network-advanced', 'network-profiles'],
  ['network-join', 'network-invites'],
  // Phase 4：中继部署页收口到插件中心（13 → 12 入口）；旧书签落到插件页。
  ['relay', 'plugins'], ['relay-instances', 'plugins'], ['relay-deploy', 'plugins'], ['relay-edge-ips', 'plugins'],
  // 远程开机（WoL）旧书签别名：统一落到设置页「远程开机」页签。
  ['wake', 'settings-wol'], ['wol', 'settings-wol'], ['wol-settings', 'settings-wol'],
]);

const guiAliases: ReadonlyMap<string, GuiFragment> = new Map([
  ['node', 'network'], ['topology', 'overview'], ['mesh', 'overview'], ['mesh-list', 'overview'],
  // 旧快速面板书签：场景配置已从 GUI 移除，落到插件列表而不是空白概览。
  ['scenarios', 'plugins'], ['presets', 'plugins'], ['events', 'logs'], ['doctor-logs', 'logs'],
  // GUI 网络管理子导航 3→2 收口后的旧书签兼容。
  ['network-join', 'network-invites'],
  // Phase 4：快速面板旧书签里的中继部署也落到插件列表。
  ['relay', 'plugins'], ['relay-instances', 'plugins'], ['relay-deploy', 'plugins'], ['relay-edge-ips', 'plugins'],
]);

function hashKey(raw = ''): string {
  return raw.replace(/^#/, '').split('&')[0].trim().toLowerCase();
}

/**
 * 把少数目标明确的旧书签别名规范化为带完整深链参数的 canonical hash。
 * 仅在 hash 需要改变时返回 `#...` 字符串，否则返回 `null`（不改动调用方 history）。
 */
export function canonicalWebHash(raw?: string): string | null {
  const source = (raw ?? '').trim();
  const body = source.replace(/^#/, '');
  const amp = body.indexOf('&');
  const key = (amp >= 0 ? body.slice(0, amp) : body).trim().toLowerCase();
  const queryPart = amp >= 0 ? body.slice(amp + 1) : '';
  let target: string | null = null;
  if (key === 'agents-policy' || key === 'agent-policy') target = 'agents-tasks';
  else if (key === 'remote-approvals') target = 'security-approvals';
  if (!target) return null;
  const params = new URLSearchParams(queryPart);
  if (target === 'agents-tasks' && !params.get('drawer')) {
    params.set('drawer', 'outbound');
  }
  const qs = params.toString();
  const nextHash = `#${target}${qs ? `&${qs}` : ''}`;
  return nextHash === `#${body}` ? null : nextHash;
}

export function parseWebRoute(raw?: string): WebRoute {
  const key = hashKey(raw);
  return WEB_ROUTES.get(webAliases.get(key) ?? key) ?? { view: 'overview', fragment: 'overview' };
}

export function readWebRoute(): WebRoute {
  return parseWebRoute(typeof location === 'undefined' ? '' : location.hash);
}

export function parseGuiRoute(raw?: string): { view: GuiViewId; fragment: GuiFragment } {
  const key = hashKey(raw);
  const target = guiAliases.get(key) ?? key;
  // 体检页不在一级导航里，但概览「查看体检」的深链仍直达它。
  if (target === 'doctor') return { view: 'doctor', fragment: 'doctor' };
  if (target === 'logs-runtime') return { view: 'logs', fragment: target };
  if (target === 'network-invites') return { view: 'network', fragment: target };
  if (target === 'network-create') return { view: 'network', fragment: target };
  const view = GUI_VIEWS.find(({ id }) => id === target)?.id ?? 'overview';
  return { view, fragment: view };
}

export function readGuiRoute() {
  return parseGuiRoute(typeof location === 'undefined' ? '' : location.hash);
}

export function webPageInfo(id: WebViewId) {
  const { label, description, group, tabs } = webPages[id];
  return { label, description, group: webGroups[group], groupId: group, tabs: tabs as readonly Subpage[] };
}

export function webGroupKey(group: keyof typeof webGroups): `nav.group.${keyof typeof webGroups}` {
  return `nav.group.${group}`;
}

export function webPageLabelKey(id: WebViewId): `nav.page.${WebViewId}.label` {
  return `nav.page.${id}.label`;
}

export function webPageDescKey(id: WebViewId): `nav.page.${WebViewId}.desc` {
  return `nav.page.${id}.desc`;
}

export function webTabLabelKey(view: WebViewId, tab: string): string {
  return `nav.tab.${view}.${tab}`;
}

export function guiViewLabelKey(id: GuiViewId): `nav.gui.${GuiViewId}` {
  return `nav.gui.${id}`;
}

export function findWebFeatures(query: string, translate?: (key: string) => string) {
  const tr = (key: string, fallback: string) => {
    if (!translate) return fallback;
    const out = translate(key);
    return out && out !== key ? out : fallback;
  };
  const words = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
  return WEB_VIEWS.flatMap(({ id, label }) => {
    const page = webPageInfo(id);
    const localLabel = tr(webPageLabelKey(id), label);
    const localGroup = tr(webGroupKey(page.groupId), page.group);
    const localDesc = tr(webPageDescKey(id), page.description);
    const subpages = words.length ? page.tabs.map(([tab, name, keywords]) => {
      const localTab = tr(webTabLabelKey(id, tab), name);
      return {
        label: localTab,
        context: localLabel,
        target: `${id}-${tab}` as WebFragment,
        words: `${name} ${keywords ?? ''} ${tab}`,
      };
    }) : [];
    return [{
      label: localLabel,
      context: localGroup,
      target: id,
      words: `${label} ${page.group} ${page.description} ${localDesc} ${id}`,
    }, ...subpages];
  }).filter(item => words.every(word => `${item.label} ${item.context} ${item.words}`.toLowerCase().includes(word)));
}
