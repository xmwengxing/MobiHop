import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { existsSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import ts from 'typescript';
import { GUI_VIEWS, WEB_ROUTES, WEB_VIEWS, findWebFeatures, parseGuiRoute, parseWebRoute, webPageInfo } from '../src/navigation.ts';
import { configDraft, configUpdateFromSnapshot, exportConfig, importConfig, needsRestart, updateFromDraft } from '../src/api/nodeConfig.ts';
import { MUST_SHOW_CHECK_IDS, problemChecks } from '../src/api/doctor.ts';
import { peerPath } from '../src/api/peers.ts';
import { egressBuckets, egressTotal, formatFrameCount, formatRelayLimitMbps, formatRelayWindow, rxUnexplained } from '../src/api/pathAccounting.ts';
import { MOCK_STATUS } from '../src/mock/data.ts';
import { collectAgentPulses } from '../src/api/topologyPulses.ts';

const ui = new URL('../', import.meta.url);
const read = (path) => readFileSync(new URL(path, ui), 'utf8');
const readWithZh = (path) => [
  read(path),
  read('src/i18n/locales/zh-CN/common.ts'),
  read('src/i18n/locales/zh-CN/network.ts'),
  read('src/i18n/locales/zh-CN/agents.ts'),
  read('src/i18n/locales/zh-CN/pluginsGui.ts'),
].join('\n');
const sources = readdirSync(new URL('src/', ui), { recursive: true }).filter((path) => path.endsWith('.tsx')).map((path) => `src/${path.replaceAll('\\', '/')}`);

test('确认钩子必须在本组件 JSX 中挂载，而非只调用后等待不可见的弹窗', () => {
  const confirmed = new Set();
  for (const file of sources) {
    const ast = ts.createSourceFile(file, read(file), ts.ScriptTarget.ESNext, true, ts.ScriptKind.TSX);
    function check(node) {
      if (ts.isVariableDeclaration(node) && ts.isArrayBindingPattern(node.name) && node.initializer?.getText() === 'useConfirm()') {
        const dialog = node.name.elements[1].name.getText();
        let owner = node.parent;
        while (!ts.isFunctionLike(owner)) owner = owner.parent;
        assert.ok(owner.body, `${file}: 找不到使用确认钩子的组件`);
        assert.ok(owner.body.statements.some((stmt) => ts.isReturnStatement(stmt) && stmt.expression?.getText().includes(`{${dialog}}`)), `${file}: ${owner.name?.getText()} 未渲染确认弹窗`);
        confirmed.add(owner.name?.getText());
      }
      ts.forEachChild(node, check);
    }
    check(ast);
  }
  for (const name of ['NetworkPanel', 'TemporaryInviteCard', 'TemporaryAssistBanner', 'GuiAgentsPage', 'NodeSettingsView']) assert.ok(confirmed.has(name), name);
});

test('12 个完整控制台入口、29 个页内入口、6 个快速面板入口与旧书签', () => {
  assert.equal(WEB_VIEWS.length, 12);
  assert.deepEqual([...new Set(WEB_VIEWS.map(({ group }) => group))], ['组网', '协同与扩展', '运维与安全', '系统']);
  assert.equal(WEB_VIEWS.reduce((size, page) => size + webPageInfo(page.id).tabs.length, 0), 29);
  assert.deepEqual(webPageInfo('remote').tabs.map(([id]) => id), ['workspace', 'harnesses']);
  assert.deepEqual(webPageInfo('agents').tabs.map(([id]) => id), ['tools', 'mcp', 'tasks', 'diagnose']);
  assert.equal(GUI_VIEWS.length, 6);
  assert.deepEqual(GUI_VIEWS.map(({ label }) => label), ['概览', '网络管理', '插件列表', '远程会话', '智能体协同', '日志与事件']);
  // 「网络体检」不再占一级导航，但保留为深链页（概览「查看体检」仍直达）。
  assert.equal(parseGuiRoute('#doctor').view, 'doctor');
  assert.equal(parseGuiRoute('#remote').view, 'remote');
  assert.equal(GUI_VIEWS[2].id, 'plugins');
  assert.equal(webPageInfo('optimize').label, '网络体检与优化');
  assert.deepEqual(webPageInfo('optimize').tabs.map(([id]) => id), ['doctor', 'profiles', 'stun']);
  assert.equal(webPageInfo('diagnostics').label, '日志与排障');
  assert.deepEqual(webPageInfo('diagnostics').tabs.map(([id]) => id), ['events', 'logs', 'bundle']);
  assert.deepEqual(webPageInfo('network').tabs.map(([id]) => id), ['profiles', 'invites', 'multi', 'revisions']);
  assert.equal(parseGuiRoute('#plugins').view, 'plugins');
  assert.equal(parseGuiRoute('#scenarios').view, 'plugins');
  assert.equal(parseGuiRoute('#presets').view, 'plugins');
  for (const [fragment, route] of WEB_ROUTES) assert.equal(parseWebRoute(`#${fragment}`).fragment, route.fragment);
  const bookmarks = {
    node: 'network', mesh: 'overview', 'mesh-list': 'overview-list', topology: 'overview',
    scenarios: 'optimize-profiles', presets: 'optimize-profiles',
    'scenarios-weak-network': 'optimize-profiles', 'scenarios-safe-hardening': 'optimize-profiles',
    doctor: 'optimize-doctor', 'diagnostics-doctor': 'optimize-doctor',
    'diagnostics-stun': 'optimize-stun', 'routing-stun': 'optimize-stun',
    sandbox: 'security-sandbox', agent: 'agents', 'remote-agent': 'remote',
    events: 'diagnostics-events', logs: 'diagnostics-logs', relay: 'plugins',
    'relay-instances': 'plugins', 'relay-deploy': 'plugins', 'relay-edge-ips': 'plugins',
    'network-arrivals': 'network-profiles', 'network-advanced': 'network-profiles', 'network-join': 'network-invites',
    wake: 'settings-wol', wol: 'settings-wol', 'wol-settings': 'settings-wol',
    'remote-approvals': 'security-approvals',
    'agents-policy': 'agents-tasks', 'agent-policy': 'agents-tasks',
  };
  for (const [legacy, current] of Object.entries(bookmarks)) assert.equal(parseWebRoute(`#${legacy}`).fragment, current);
  assert.equal(parseGuiRoute('#events').fragment, 'logs');
  assert.equal(parseGuiRoute('#network-join').view, 'network');
  assert.equal(parseGuiRoute('#network-join').fragment, 'network-invites');
  assert.equal(parseGuiRoute('#network-create').view, 'network');
  assert.equal(parseGuiRoute('#network-create').fragment, 'network-create');
  assert.equal(parseWebRoute('#https://example.invalid').view, 'overview');
  assert.equal(parseWebRoute('#constructor').view, 'overview');
  assert.equal(findWebFeatures('MTU')[0].target, 'network-profiles');
  assert.ok(findWebFeatures('cli-dead-end').length === 0);
  assert.ok(findWebFeatures('Token').every(({ target }) => WEB_ROUTES.has(target)));
});

test('远程开机：设置页页签、旧书签、搜索命中与 GUI 不挂载', () => {
  assert.deepEqual(webPageInfo('settings').tabs.map(([id]) => id), ['access', 'wol', 'about']);
  for (const word of ['远程开机', 'WOL', '魔术包', '网络唤醒']) {
    assert.ok(findWebFeatures(word).some(({ target }) => target === 'settings-wol'), `搜索 ${word} 应命中 settings-wol`);
  }
  const settings = read('src/views/webui/SettingsView.tsx');
  assert.match(settings, /tab === 'wol'[\s\S]*?<WolSettingsView \/>/);
  const view = read('src/views/webui/WolSettingsView.tsx');
  const wizard = read('src/components/WolWizard.tsx');
  const client = read('src/api/client.ts');
  // 页面只通过 client.ts 封装调用写接口。
  for (const source of [view, wizard]) {
    assert.doesNotMatch(source, /apiPost\(|apiDelete\(|apiPut\(/, 'WoL 页面不得直接调用底层请求函数');
  }
  const topology = read('src/views/MeshTopologyView.tsx');
  for (const fn of ['fetchWolOverview', 'probeWol', 'enableWolTarget', 'disableWolTarget', 'createWolGrant', 'revokeWolGrant', 'importWolTarget', 'removeWolTarget', 'wakeWolTarget', 'updateWolHelperConfig', 'removeWolHelperTarget', 'removeWolHelperController']) {
    assert.match(client, new RegExp(`export function ${fn}\\(`), `client.ts 缺少封装 ${fn}`);
    assert.ok((view + wizard + topology).includes(fn), `WoL 页面未使用 ${fn}`);
  }
  // 本地测试发包接口在 client 中提供（页面以「测试」按钮经 wakeWolTarget(test=true) 覆盖主路径）。
  assert.match(client, /export function testSendWol\(/);
  assert.match(client, /'\/api\/v1\/wol'/);
  // 三张卡与关键文案（已外置到 i18n/locales/zh-CN/network.ts）。
  const combinedNet = readWithZh('src/views/webui/WolSettingsView.tsx') + read('src/components/WolWizard.tsx');
  for (const text of ['这台电脑', '作为辅助设备', '我的可开机设备', '目标关机后 MobiHop 也会停止', '开机信息等同于允许开机的权限', '已发送唤醒包，目标尚未上线']) {
    assert.ok(combinedNet.includes(text), `缺少关键文案：${text}`);
  }
  // 状态只来自真实检测：unknown 不得显示为通过。
  assert.match(readWithZh('src/api/wol.ts'), /未确认/);
  // 概览离线设备快捷开机入口。
  assert.match(topology, /wakeWolTarget\(/);
  const topologyZh = readWithZh('src/views/MeshTopologyView.tsx');
  assert.match(topologyZh, /目标已在线，无需唤醒/);
  assert.match(topologyZh, /辅助设备离线/);
  assert.match(topologyZh, /配置远程开机/);
  assert.match(topology, /href="#settings-wol"/);
  // 快速面板（GUI）不挂载 WoL 设置页或写操作。
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx') + read('src/views/gui/GuiPluginsPage.tsx');
  assert.doesNotMatch(gui, /WolSettingsView|WolWizard|wakeWolTarget|enableWolTarget|importWolTarget|settings-wol/);
  // Mock 契约覆盖。
  const mock = read('src/mock/handler.ts');
  assert.match(mock, /\/api\/v1\/wol\/overview/);
  assert.match(mock, /\/api\/v1\/wol\/targets\//);
});

test('多网络实例提供 WebUI 热增删但不新增 GUI 入口', () => {
  const network = webPageInfo('network');
  assert.ok(network.tabs.some(([id]) => id === 'multi'), '网络管理必须有 multi 子页');
  const panel = read('src/components/MultiInstancesPanel.tsx');
  assert.match(panel, /fetchMultiInstances\(\)/);
  assert.match(panel, /addMultiInstance\(/, 'WebUI 应能热添加实例');
  assert.match(panel, /removeMultiInstance\(/, 'WebUI 应能热移除实例');
  assert.match(readWithZh('src/components/MultiInstancesPanel.tsx'), /添加实例/);
  assert.match(panel, /fetchMultiSetup\(\)/, '单网卡模式应读取多网并发初始化配置');
  assert.match(panel, /enableMultiMode\(/, '单网卡模式应能从档案启用第二网络');
  assert.match(panel, /disableMultiMode\(/, '受控多网并发应能退出并恢复单网卡');
  assert.match(readWithZh('src/components/MultiInstancesPanel.tsx'), /启用多网并发并重启/);
  assert.match(readWithZh('src/components/MultiInstancesPanel.tsx'), /当前为单网卡模式/);
  assert.doesNotMatch(panel, /apiPost\(|apiDelete\(|saveNodeConfig|applyNodePreset/, '写操作必须走 client 封装');
  assert.doesNotMatch(read('src/GuiApp.tsx'), /MultiInstancesPanel|multi-instance/, '快速面板不挂多网络入口');
  assert.match(read('src/api/client.ts'), /fetchMultiInstances[\s\S]*?apiGet<MultiStatus>\('\/api\/v1\/multi\/instances'\)/);
  assert.match(read('src/api/client.ts'), /addMultiInstance[\s\S]*?apiPost<MultiStatus>\('\/api\/v1\/multi\/instances'/);
  assert.match(read('src/api/client.ts'), /removeMultiInstance[\s\S]*?apiDelete<MultiStatus>/);
  assert.match(read('src/api/client.ts'), /fetchMultiSetup[\s\S]*?apiGet<MultiSetupView>\('\/api\/v1\/multi\/setup'\)/);
  assert.match(read('src/api/client.ts'), /enableMultiMode[\s\S]*?apiPost<MultiSetupResult>\('\/api\/v1\/multi\/setup'/);
  assert.match(read('src/api/client.ts'), /disableMultiMode[\s\S]*?apiPost<MultiSetupResult>\('\/api\/v1\/multi\/setup\/disable'/);
});

test('跨端跳转聚合到 SurfaceLink，桌面传递仅有的白名单片段', () => {
  for (const file of sources.filter((name) => !name.includes('SurfaceLink') && !name.includes('cloud/'))) {
    assert.doesNotMatch(read(file), /<a\b[^>]*href="(?:\/#|\/gui)(?:[^"<]*)"/g, file);
  }
  assert.match(read('src/components/SurfaceLink.tsx'), /onClick=\{\(event\) => crossSurfaceClick/);
  const shell = read('src/desktop/shell.ts');
  assert.match(shell, /base && WEB_ROUTES\.has\(base\)/);
  assert.match(shell, /invoke\('mh_open_full_console_at', \{ hash: fragment \}\)/);
});

test('快速面板保留拓扑和复制，不挂载专业编辑页', () => {
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx') + read('src/views/gui/GuiPluginsPage.tsx');
  const guiPlugins = read('src/views/gui/GuiPluginsPage.tsx');
  assert.match(gui, /<TopologyCanvas mode="mini"/);
  assert.match(gui, /<CopyText\s+value=\{ip\}/);
  assert.match(read('src/views/MeshTopologyView.tsx'), /<TopologyCanvas mode="full"/);
  assert.doesNotMatch(gui, /<(?:NodeSettingsView|SettingsView|ServiceView|SandboxSecurityView|TransportPolicyCard|ApprovalQueueCard)|applyDoctorFix|saveNodeConfig|applyNodePreset/);
  assert.doesNotMatch(gui, /ScenariosView|OptimizationProfilesPanel|saveOptimizationProfile|applyOptimizationProfile/);
  assert.match(guiPlugins, /canOpenPluginUi\(plugin\)/);
  assert.match(guiPlugins, /grants: plugin\.grantedPermissions/);
  assert.doesNotMatch(guiPlugins, /grantAll|grantKeys|allowUnsigned\s*:\s*true/);
  assert.match(read('src/components/NetworkProfiles.tsx'), /gui \? null : <NetworkKeyRotation/);
});

test('配置写入不将派生地址变成固定地址，并明确预计重启的字段', () => {
  const snapshot = {
    networkName: 'mesh', listen: '0.0.0.0:51820', virtualIpv4: '10.77.0.1/24', virtualIpv4Auto: true,
    seeds: [], relays: [], mtu: 1384, portMapping: 'off', pskConfigured: true,
  };
  const draft = configDraft(snapshot);
  assert.equal(configUpdateFromSnapshot(snapshot).virtualIpv4, null);
  assert.equal(updateFromDraft(draft).virtualIpv4, null);
  assert.equal(needsRestart({ ...draft, edgeUrl: 'example.invalid' }, snapshot), false);
  assert.equal(needsRestart({ ...draft, mtu: '1320' }, snapshot), true);
  assert.equal(needsRestart({ ...draft, networkName: 'another-mesh' }, snapshot), true);
  const exported = exportConfig(snapshot);
  assert.equal(exported.config.virtualIpv4, snapshot.virtualIpv4);
  assert.ok(!Object.hasOwn(exported.config, 'newPsk'));
  assert.deepEqual(importConfig(JSON.stringify(exported)), draft);
  assert.throws(() => importConfig(JSON.stringify({ ...exported, config: { ...exported.config, seeds: [{ addr: '192.0.2.1', nodeId: 'demo', relay_token: 'test-only' }] } })), /秘密字段/);
});

test('路由与子网：设备选择、子网网关可写、生效状态与动态路由降级', () => {
  const view = read('src/views/RoutingDoctorView.tsx');
  const exitCard = read('src/components/ExitNodeControlCard.tsx');
  const subnet = read('src/components/SubnetGatewayCard.tsx');
  assert.match(view, /<SubnetGatewayCard/);
  assert.match(view, /<ExitNodeControlCard/);
  assert.match(view, /setInterval[\s\S]*15_000/);
  assert.match(view, /route\.shadowedBy/);
  assert.match(view, /peers\.map\(\(p\) =>/);
  assert.match(view, /routeWarnings/);
  assert.match(exitCard, /configUpdateFromSnapshot\(config\)/);
  assert.match(exitCard, /peers\.map\(\(peer\) =>/);
  assert.match(exitCard, /exitFailMode/);
  assert.match(exitCard, /exitQuotaBytes/);
  assert.match(subnet, /advertiseSubnets/);
  assert.match(subnet, /gatewayLanIp/);
  assert.match(subnet, /staticRoutes/);
  assert.match(subnet, /saveNodeConfig/);
});

test('概览拓扑不重复展示本机监听端口，改为拓扑内简易标签与悬浮详情', () => {
  const mesh = read('src/views/MeshTopologyView.tsx');
  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.doesNotMatch(mesh, /ListenPortsSummary/);
  assert.match(mesh, /localListen=\{\{ udp: status\?\.udpListen/);
  assert.match(canvas, /localListen\?: \{ udp\?: string \| null; tcp\?: string \| null \}/);
  assert.match(canvas, /tNet\('net\.topo\.canvas\.listenShort'/);
  assert.match(readWithZh('src/components/TopologyCanvas.tsx'), /UDP \{udp\} · TCP \{tcp\}/);
  assert.match(readWithZh('src/components/TopologyCanvas.tsx'), /本机监听端口/);
});

test('设置页：本机访问更名为系统设置，外观迁移、语言切换已开放，关于页提供检查更新占位', () => {
  const nav = read('src/navigation.ts');
  assert.match(nav, /\['access', '系统设置',/);
  assert.doesNotMatch(nav, /'本机访问'/);
  const view = read('src/views/webui/SettingsView.tsx');
  const about = view.slice(view.indexOf("if (tab === 'about')"), view.indexOf('const diagnostics'));
  const system = view.slice(view.indexOf('const diagnostics'));
  assert.match(view, /<Section title=\{t\('common\.settings\.title'\)\}/);
  assert.doesNotMatch(system, /<LocalNodeInfo/);
  assert.match(system, /<Section title=\{t\('common\.theme\.title'\)\}/);
  assert.match(system, /THEME_OPTIONS\.map/);
  assert.match(system, /<Section title=\{t\('common\.language\.title'\)\}/);
  assert.match(system, /id="settings-language"/);
  const languageStart = system.indexOf('id="settings-language"');
  const languageEnd = system.indexOf('</select>', languageStart);
  assert.ok(languageStart >= 0 && languageEnd > languageStart, 'language select block must exist');
  assert.doesNotMatch(system.slice(languageStart, languageEnd), /disabled/);
  assert.match(system, /value="system"/);
  assert.match(system, /value="zh-CN"/);
  assert.match(system, /value="en-US"/);
  assert.match(about, /<LocalNodeInfo \/>/);
  assert.doesNotMatch(about, /THEME_OPTIONS\.map/);
  assert.match(about, /<CheckUpdatePlaceholder/);
  assert.match(readWithZh('src/views/webui/SettingsView.tsx'), /检查更新/);
  assert.match(readWithZh('src/views/webui/SettingsView.tsx'), /检查更新功能将在正式发布后开放/);
  const compat = read('src/views/webui/CompatMatrixView.tsx');
  assert.match(compat, /i18n: 'settings-access', theme: 'settings-access'/);
});

test('未知链路不能仅凭非直连被计作中继', () => {
  assert.equal(peerPath({ direct: false }), 'unknown');
  assert.equal(peerPath({ direct: false, pathTier: 'peer-relay' }), 'peer-relay');
  assert.equal(peerPath({ direct: false, nextHop: 'known-hop' }), 'relay');
});

test('真实事件流断线不自动切换 Mock；远程智能体 按归属匹配 Web 窗口', () => {
  const socket = read('src/hooks/useWebSocket.ts');
  assert.doesNotMatch(socket, /setDemoMode\(true\)/);
  assert.equal(socket.match(/getMockSocketFactory\(\)/g)?.length, 1);
  assert.match(socket, /scheduleReconnect/);
  const remote = read('src/views/RemoteAgentView.tsx');
  assert.doesNotMatch(remote, /proxies\[0\]/);
  assert.match(remote, /proxyForSession\(/);
});

test('远程智能体 页不再承载审批入口，旧书签定向到安全页；调用链仍只读', () => {
  const view = read('src/views/RemoteAgentView.tsx');
  assert.doesNotMatch(view, /<ApprovalQueueCard \/>/);
  assert.doesNotMatch(view, /<HostCallAuditCard \/>/);
  assert.match(view, /security-approvals/);
  const security = read('src/views/webui/SecurityView.tsx');
  assert.match(security, /<ApprovalQueueCard \/>/);
  assert.match(security, /<HostCallAuditCard \/>/);
  const card = read('src/components/HostCallAuditCard.tsx');
  assert.match(card, /fetchAuditLog/);
  assert.match(card, /entry\.callId/);
  assert.match(card, /entry\.durationMs/);
  assert.doesNotMatch(card, /decideApproval|sessionAction|apiPost|apiPut|apiDelete/);
});

test('远程智能体 会话可清理：已结束会话有删除入口与批量清理', () => {
  const api = read('src/api/remoteAgent.ts');
  const view = read('src/views/RemoteAgentView.tsx');
  // 后端已有 DELETE /api/v1/host/sessions/{id}；前端必须真的调用它，而不是只做本地过滤。
  assert.match(api, /export async function removeHostSession/);
  assert.match(api, /method: 'DELETE'/);
  assert.match(api, /export function isFinishedSession/);
  assert.match(view, /removeHostSession\(/);
  assert.match(readWithZh('src/views/RemoteAgentView.tsx'), /清理已结束会话/);
  // 运行中的会话不得出现删除入口（避免误杀进程）。
  assert.match(view, /isFinishedSession\(session\)/);
});

test('两层策略模型的适用范围与「批准后自动继续执行」口径必须写在界面上', () => {
  const hub = readWithZh('src/views/AgentMeshHubView.tsx');
  assert.doesNotMatch(read('src/views/AgentMeshHubView.tsx'), /\*\*只约束|\*\*不受本页约束|\*\*被调方/, '策略提示不得把 markdown 加粗原样显示');
  assert.match(hub, /只约束在本页/);
  assert.match(read('src/views/AgentMeshHubView.tsx'), /<strong>\{ta\(/);
  const card = readWithZh('src/components/ApprovalQueueCard.tsx');
  // B-3（决策 D1）：调度策略只管本页创建的任务，MCP 客户端调用由被调方策略裁决。
  assert.match(hub, /只约束在本页/);
  assert.match(hub, /MCP 客户端/);
  // D3：挂起等待期间批准由后端唤醒自动继续执行，仅超时转持久化队列的需重新发起。
  assert.match(card, /自动继续执行/);
  assert.doesNotMatch(card, /批准不会自动执行|批准后不会自动执行/);
});

test('沙箱页只保留目录、命令策略与吸顶保存栏；调用方白名单与对外宣告已移出', () => {
  const view = read('src/views/SandboxSecurityView.tsx');
  const viewZh = readWithZh('src/views/SandboxSecurityView.tsx');
  const types = read('src/api/types.ts');
  // 后端仍兼容这些字段（供智能体协同/信任模式写入），但沙箱页不再编辑它们。
  assert.match(types, /commandReadOnly/);
  assert.match(types, /commandAllowList/);
  assert.match(types, /allowedCallers/);
  assert.match(types, /advertisedTools/);
  assert.match(types, /advertiseBuiltinTools/);
  assert.match(view, /commandReadOnly/);
  assert.match(view, /commandAllowList/);
  assert.doesNotMatch(view, /allowedCallers/);
  assert.doesNotMatch(view, /advertiseBuiltinTools/);
  assert.doesNotMatch(view, /usePeersOverview\(/);
  assert.match(view, /sticky bottom-0/);
  assert.match(view, /unsavedCount/);
  assert.match(viewZh, /命令策略/);
  assert.match(viewZh, /未保存的沙箱变更/);
});

test('远程 TUI 租约 holder 与 Session Token deviceId 必须一致', () => {
  const full = read('src/views/RemoteAgentView.tsx');
  const gui = read('src/views/gui/GuiRemotePage.tsx');
  for (const [name, src] of [['完整控制台', full], ['快速面板', gui]]) {
    assert.ok(src.includes('deviceId: holder'), `${name} 本地终端 token 必须绑定页面 holder`);
  }
  assert.ok(!full.includes("actRemoteSession(tab.peer, tab.sessionId, 'claim', { holder })"), '远程 claim 由目标端使用调用方节点 ID');
  assert.ok(!full.includes("actRemoteSession(tab.peer, tab.sessionId, 'interrupt', { holder })"), '远程 interrupt 不得使用随机 holder');
  assert.ok(!gui.includes("actRemoteSession(target.peer, target.sessionId, 'claim', { holder })"), '快速面板远程 claim 同上');
  assert.ok(!gui.includes("actRemoteSession(target.peer, target.sessionId, 'interrupt', { holder })"), '快速面板远程 interrupt 同上');
});

test('Phase R-4 远程智能体三页签重构：全网工作台、本机智能体发现共享、去黑话与跨页协同', () => {
  const view = read('src/views/RemoteAgentView.tsx');
  const harnesses = read('src/views/remote/LocalHarnessesTab.tsx');
  const api = read('src/api/remoteAgent.ts');
  const hub = read('src/views/AgentMeshHubView.tsx');
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');

  // 不得再出现已废弃的伪模式与工程黑话按钮。
  assert.doesNotMatch(view, /native-web|mobihop-web/);
  assert.doesNotMatch(view, /关闭 stdin|登记 Web 反代|id="ra-stdin"|id="ra-policy"/);

  // 工作台接入跨设备发现、远程 TUI 桥接、远程/本机 WebUI 独立子域隧道与自动轮询。
  assert.match(view, /listRemotePeers\(/);
  assert.match(view, /createRemoteSession\(/);
  assert.match(view, /remoteTerminalWsUrl\(/);
  assert.match(view, /openRemoteWebSession\(/);
  assert.match(view, /openLocalHarnessWeb\(/);
  assert.match(view, /revokeRemoteWebSession\(/);
  assert.match(view, /SESSION_POLL_MS/);

  // 本机智能体发现页：扫描、零信任共享开关、自定义添加、MCP 联动。
  assert.match(harnesses, /scanHarnesses\(/);
  assert.match(harnesses, /createHarness\(/);
  assert.match(harnesses, /updateHarness\(/);
  assert.match(harnesses, /deleteHarness\(/);
  assert.match(harnesses, /mesh_shared/);
  assert.doesNotMatch(harnesses, /injectMcpClient\(/, '本机智能体页不再提供一键写入 MCP 配置');
  assert.match(harnesses, /agents-mcp/);
  assert.match(harnesses, /undoShare/);

  // API 层保留控制面契约动作（含 close-stdin / stdinMode 等后端兼容类型）。
  assert.match(api, /'close-stdin'/);
  assert.match(api, /stdinMode\?: HostStdinMode/);
  assert.match(api, /ownerSessionId/);

  // 智能体协同页：扩容 8 款 MCP 客户端 + 一键进入远程终端工作台。
  for (const id of ['opencode', 'codex', 'gemini-cli', 'qwen-code']) {
    assert.match(hub, new RegExp(`'${id}'`), `AgentMeshHubView 缺少 MCP 客户端 ${id}`);
  }
  assert.match(hub, /buildRemoteWorkspaceHash\(/);
  assert.match(readWithZh('src/views/AgentMeshHubView.tsx'), /打开远程终端/);

  // 边界守卫：复杂远程智能体工作台不得进入快速面板。
  assert.doesNotMatch(gui, /RemoteAgentView|LocalHarnessesTab|openRemoteWebSession/);

  const audit = read('src/components/HostCallAuditCard.tsx');
  assert.match(audit, /sessionId/);
});

test('诊断包导出只在完整控制台出现，且不宣称上传', () => {
  const view = read('src/views/webui/DiagnosticsView.tsx');
  // 入口与能力门控都在。
  assert.match(view, /exportDiagBundle/);
  assert.match(view, /caps\.canWrite\('observability\.export'\)/);
  assert.match(view, /downloadBlob\(fileName, blob\)/);
  // 纪律：界面必须讲清「不上传任何端点」。
  assert.match(readWithZh('src/views/webui/DiagnosticsView.tsx'), /不上传任何端点/);
  // 专业操作只进 WebUI：快速面板不得出现该入口。
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /exportDiagBundle|导出诊断包/);
  // 客户端必须走二进制通道，不能用按 JSON 解析的 apiPost。
  const client = read('src/api/client.ts');
  assert.match(client, /export async function exportDiagBundle/);
  assert.doesNotMatch(client, /apiPost<[^>]*>\('\/api\/v1\/diag\/export'/);
  // 端点必须在契约白名单里，否则 SPA 回退会把 HTML 当成 tar。
  assert.match(client, /'\/api\/v1\/diag\/export'/);
  // 服务端与离线副本的能力目录必须同时声明可写（否则按钮永远置灰）。
  assert.match(read('src/api/capabilities.ts'), /'observability\.export':[\s\S]{0,600}?true,\n/);
});


test('传输切换证据来自后端，无样本不伪造，GUI 不重复入口', () => {
  const card = read('src/components/TransportPolicyCard.tsx');
  assert.match(card, /peer\.lastSwitch/);
  assert.match(card, /switchEvidence\(/);
  assert.match(card, /sw\.samples > 0/);
  assert.match(readWithZh('src/components/TransportPolicyCard.tsx'), /无质量样本/);
  assert.match(card, /peer\.linkMissing/);
  assert.match(card, /peer\.lastError/);
  assert.match(card, /snapshot\.pathDecisions/);
  const diag = read('src/views/webui/DiagnosticsView.tsx');
  assert.match(diag, /fetchTransportPolicy/);
  assert.match(diag, /pathDecisions/);
  assert.match(readWithZh('src/views/webui/DiagnosticsView.tsx'), /没有路径切换记录/);
  assert.match(diag, /policyQuery\.error/);
  const types = read('src/api/types.ts');
  assert.match(types, /interface TransportSwitch/);
  assert.match(types, /interface PathDecision/);
  const mock = read('src/mock/handler.ts');
  assert.match(mock, /switchHistory/);
  assert.match(mock, /pathDecisions/);
});
test('入网审批只在完整控制台出现，且如实声明「本机闸门」边界', () => {
  const card = read('src/components/DeviceApprovalCard.tsx');
  const cardZh = readWithZh('src/components/DeviceApprovalCard.tsx');
  // 入口与能力门控。
  assert.match(card, /useDeviceAdmission/);
  assert.match(card, /admission\.approve\(/);
  assert.match(card, /admission\.switchPolicy\(/);
  // 边界必须讲清：不能被误读成全网入网审批。
  assert.match(cardZh, /本机闸门/);
  assert.match(cardZh, /仍可与/);
  assert.match(cardZh, /不替代吊销|按设备吊销/);
  // 专业操作只进 WebUI：快速面板不得出现该入口；WebUI 唯一写入口收口在「安全 → 访问与 ACL」。
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /DeviceApprovalCard|入网审批/);
  const network = read('src/components/NetworkProfiles.tsx');
  assert.doesNotMatch(network, /<DeviceApprovalCard|<DeviceRevocationCard/);
  assert.match(network, /#security-access/);
  const security = read('src/views/webui/SecurityView.tsx');
  assert.match(security, /<DeviceApprovalCard admission=\{admission\} \/>/);
  assert.match(security, /<DeviceRevocationCard admission=\{admission\} \/>/);
  // 客户端端点必须在契约白名单里，否则 SPA 回退会把 HTML 当 JSON。
  const client = read('src/api/client.ts');
  for (const endpoint of [
    '/api/v1/node/devices/approvals',
    '/api/v1/node/devices/approve',
    '/api/v1/node/devices/reject',
    '/api/v1/node/devices/approval-policy',
  ]) {
    assert.match(client, new RegExp(endpoint.replaceAll('/', '\\/')), `缺少端点 ${endpoint}`);
  }
  // 能力目录两份必须同时声明可写（否则按钮永久置灰）。
  assert.match(read('src/api/capabilities.ts'), /'device\.approval':[\s\S]{0,700}?true,\n/);
  // Mock 必须保留默认 auto 策略（否则演示模式让人误以为入网默认需批准）。
  assert.match(read('src/mock/handler.ts'), /approvalPolicy: 'auto'/);
});

test('CGNAT 出路必须留在快速面板：NAT 层数不被 top-N 截断，且建议随项渲染', () => {
  // P1-4：端口映射在 CGNAT 下无解，用户必须看到「IPv6 / 公网 IP / 中继」三条出路。
  const topology = {
    id: 'nat-topology', category: 'nat', title: 'NAT 层数 / CGNAT', severity: 'warning',
    summary: '运营商级 NAT（CGNAT）：本机端口映射不会生效', evidence: [],
    suggestion: '运营商在 NAT，端口映射无解。三条出路：① 用 IPv6；② 申请公网 IP；③ 用中继。',
    actions: [],
  };
  const filler = (id) => ({
    id, category: 'quality', title: id, severity: 'warning', summary: id, evidence: [], suggestion: null, actions: [],
  });
  // 同为 warning 且排在前面时，NAT 层数仍必须入选。
  const report = { checks: [filler('a'), filler('b'), filler('c'), topology] };
  const shown = problemChecks(report, 3);
  assert.ok(shown.some((check) => check.id === 'nat-topology'), 'NAT 层数被 top-N 截断，CGNAT 出路不可见');
  assert.ok(MUST_SHOW_CHECK_IDS.has('nat-topology'));
  // 快速面板必须真的渲染建议，否则出路只在完整控制台可见。
  const gui = read('src/views/gui/GuiPages.tsx');
  assert.match(gui, /item\.suggestion/);
});

test('Webhook 只在完整控制台：端点在契约白名单、密钥不回显、快速面板无入口', () => {
  // P1-5：事件推送会向外部发数据，属专业操作，只进完整 WebUI。
  const client = read('src/api/client.ts');
  // 客户端端点必须在契约白名单里，否则 SPA 回退会把 HTML 当 JSON。
  assert.match(client, /'\/api\/v1\/webhooks',/, '缺少 /api/v1/webhooks 契约白名单');
  for (const fn of ['fetchWebhooks', 'createWebhook', 'updateWebhook', 'deleteWebhook', 'testWebhook']) {
    assert.match(client, new RegExp(`export function ${fn}\\(`), `缺少 ${fn}`);
  }
  // 快速面板不得出现 Webhook 入口。
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /WebhookCard|事件推送出口/, 'Webhook 不得进快速面板');
  // 组件必须渲染在完整控制台的诊断页。
  assert.match(read('src/views/webui/DiagnosticsView.tsx'), /<WebhookCard \/>/);
  // 组件必须如实声明密钥只写（否则用户会以为能读回明文）。
  const card = read('src/components/WebhookCard.tsx');
  assert.match(readWithZh('src/components/WebhookCard.tsx'), /密钥只写不回显/);
  assert.match(card, /secretMasked|secretConfigured/, '必须只用掩码字段，不得读明文');
  assert.doesNotMatch(card, /ep\.secret\b/, '组件不得访问 secret 明文字段');
  // 能力目录两份必须同时声明可写（否则按钮永久置灰）。
  const caps = read('src/api/capabilities.ts');
  assert.match(caps, /'observability\.webhook':[\s\S]{0,900}?true,\n/);
  assert.match(caps, /'observability\.webhook'[\s\S]{0,900}?\['webui'\]/);
});

test('主题：深浅可切换且跟随系统，令牌层翻转而不是逐组件改类名', () => {
  // P1-6：浅色主题在**令牌层**完成 —— Tailwind v4 的颜色工具类全部编译成
  // `var(--color-<色板>-<档位>)`，所以只需重定义色板就能翻转全站。
  const css = read('src/index.css');
  // ① 浅色块必须存在，且是属性选择器（JS 只写属性，不依赖 class）。
  //    注意：文件头注释里也提到过 `[data-theme='light']`，必须按「选择器 + {」定位真正的块。
  assert.match(css, /\[data-theme='light'\]\s*\{/);
  assert.match(css, /\[data-theme='light'\]\s*\{[\s\S]*?color-scheme:\s*light/);
  // ② slate 必须**按角色翻转**（深色 950=底 / 200=正文 → 浅色反过来），
  //    不是数值反相：浅色块里 950 的明度必须高于 200。
  const lightStart = css.indexOf("[data-theme='light'] {");
  assert.ok(lightStart > 0, '找不到浅色令牌块');
  const light = css.slice(lightStart);
  const lightness = (name) => {
    const match = light.match(new RegExp(`--color-${name}:\\s*oklch\\(([\\d.]+)%`));
    assert.ok(match, `浅色块缺少 --color-${name}`);
    return Number(match[1]);
  };
  assert.ok(lightness('slate-950') > lightness('slate-200'), '浅色下 slate-950 必须比 slate-200 更亮（角色翻转）');
  // ③ 深色令牌一个都不能被浅色块覆盖掉 —— 深色不得回归。
  const dark = css.slice(0, lightStart);
  assert.doesNotMatch(dark, /\[data-theme='light'\]\s*\{/, '深色区不得出现浅色块');
  assert.match(dark, /color-scheme:\s*dark/);
  // ④ 硬编码颜色必须收敛到变量：否则浅色下会残留深色孤岛。
  for (const token of ['--mhop-body-bg', '--mhop-control-bg', '--mhop-nav-fg', '--mhop-heading-fg', '--console-border']) {
    assert.match(css, new RegExp(token.replaceAll('-', '\\-')), `缺少语义令牌 ${token}`);
  }
  // ⑤ Canvas 2D 不解析 var()，必须由 JS 读令牌（否则浅色下画布仍是深色）。
  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.match(canvas, /readThemeToken/);
  assert.match(canvas, /subscribeThemeChange/);
  // ⑥ 主题状态必须落 localStorage，并在三个入口都初始化（WebUI / 快速面板 / 云控制台）。
  const theme = read('src/theme/theme.ts');
  assert.match(theme, /mhop\.theme/);
  assert.match(theme, /prefers-color-scheme/);
  for (const entry of ['src/main.tsx', 'src/main-gui.tsx', 'src/cloud/main-cloud.tsx']) {
    assert.match(read(entry), /initTheme\(\)/, `${entry} 未初始化主题`);
  }
  // ⑦ 三个 HTML 入口不得预设主题（否则与「跟随系统」冲突）。
  for (const html of ['index.html', 'gui.html', 'cloud.html']) {
    assert.doesNotMatch(read(html), /name="color-scheme" content="dark"/, `${html} 仍预设深色`);
  }
});

test('无障碍基线：全局 40px 触控命中区，且不破坏组件自身的显式尺寸', () => {
  // P1-6：40px 是**命中区**要求。基线用 `:where()`（零特异度）兜底，
  // 组件自己写的高度（min-h-[40px] / h-10 / 自绘标题栏 h-6）仍然优先。
  const css = read('src/index.css');
  assert.match(css, /:where\([\s\S]*?button[\s\S]*?\)\s*:not\(\[data-touch='compact'\]\)/);
  assert.match(css, /min-height:\s*40px/);
  assert.match(css, /min-width:\s*40px/);
  // 覆盖裸 <a>：只列类名会漏掉 `display:block` 的行内跳转链接（实测 16px 高）。
  assert.match(css, /a\[href\]/);
  // 整屏遮罩豁免（尺寸本来就远大于 40，不该被 min-width 撑出滚动条）。
  assert.match(css, /:not\(\.console-scrim\)/);
  // 抽屉遮罩必须真的标上豁免类。
  assert.match(read('src/components/DrawerSheet.tsx'), /console-scrim/);
  // 外壳控件的显式尺寸不低于 40（审计脚本会量真实命中区，这里锁源码不倒退）。
  for (const rule of [/\.console-button, \.console-link \{[^}]*min-height: 40px/, /\.console-input \{[^}]*min-height: 40px/, /\.console-nav a \{[^}]*min-height: 40px/, /\.console-subnav > a \{[^}]*min-height: 40px/]) {
    assert.match(css, rule);
  }
});

test('P2-2 中继容量与出站分账：与 /metrics 同名同义，WSS 单列一桶，缺数据不补 0', () => {
  // 与 crates/mhop-rpc/tests/api.rs 的 MockView 分账夹具同值：UI Mock 与后端口径漂移会在这里暴露。
  const accounting = MOCK_STATUS.pathAccounting;
  assert.ok(accounting, 'Mock 状态必须带 pathAccounting');
  assert.equal(egressTotal(accounting), 640 + 120 + 33 + 17);
  assert.deepEqual(
    egressBuckets(accounting).map(({ path, frames, share }) => [path, frames, Number(share.toFixed(3))]),
    [['direct', 640, 0.790], ['relay', 120, 0.148], ['transit', 33, 0.041], ['ws-relay', 17, 0.021]],
  );
  assert.equal(formatFrameCount(793), '793');
  assert.equal(rxUnexplained(accounting), 0, 'relayViaRx 已含在 relayRx 里，不得重复相减');
  // 把 relayViaRx 再加一遍会得到 -40 —— 这是最容易犯的重复计数错误。
  assert.notEqual(accounting.rxTotal - (accounting.directRx + accounting.relayRx + accounting.relayViaRx + accounting.plainRx + accounting.unknownRx + accounting.legMissingRx + accounting.probeRx + accounting.undecodableRx), 0);

  // 上限格式化：0 / 缺失必须返回 null（界面写“未公示”），不能显示 0 Mbps。
  const limit = { maxBytesPerWindow: 625000, maxPacketsPerWindow: 512, windowMs: 1000, maxBps: 50_000_000, rejectedPackets: 3 };
  assert.equal(formatRelayLimitMbps(limit), '50 Mbps');
  assert.equal(formatRelayLimitMbps({ ...limit, maxBps: 8_388_608 }), '8.39 Mbps');
  assert.equal(formatRelayLimitMbps({ ...limit, maxBps: 0 }), null);
  assert.equal(formatRelayLimitMbps(null), null);
  assert.equal(formatRelayWindow(1000, 'zh-CN'), '1 秒');
  assert.equal(formatRelayWindow(500, 'zh-CN'), '500 毫秒');
  assert.equal(formatRelayWindow(1000, 'en-US'), '1 s');
  assert.equal(formatRelayWindow(500, 'en-US'), '500 ms');
  assert.equal(formatRelayWindow(null), null);

  // 未上报分账时，卡片走 null 分支，不把“没有数据”渲染成三个 0。
  assert.equal(egressTotal(null), 0);
  const card = read('src/components/RelayCapacityCard.tsx');
  const cardZh = readWithZh('src/components/RelayCapacityCard.tsx');
  assert.match(cardZh, /分账数据未上报/);
  assert.match(cardZh, /中继上限未公示/);
  assert.match(cardZh, /节点状态不可读/);
  assert.doesNotMatch(card, /fetch\(/, '卡片只消费 status，不得自行发请求形成第二个真相源');

  // 两套界面都挂载，且 GUI 用紧凑模式；不新增导航入口或第五类主操作。
  assert.match(read('src/views/webui/OverviewView.tsx'), /<RelayCapacityCard status={status} \/>/);
  assert.match(read('src/views/gui/GuiPages.tsx'), /<RelayCapacityCard status=.*compact \/>/);
  assert.equal(WEB_VIEWS.length, 12);
  assert.equal(GUI_VIEWS.length, 6);
});

test('网络体检一键优化与外部人工建议：GUI/WebUI 共用 /api/v1/doctor/optimize，禁止双写', () => {
  const client = read('src/api/client.ts');
  assert.match(client, /export function optimizeDoctor[\s\S]*?'\/api\/v1\/doctor\/optimize'[\s\S]*?confirm:\s*true/);
  const guiPages = read('src/views/gui/GuiPages.tsx');
  const diagView = read('src/views/webui/DiagnosticsView.tsx');
  assert.match(guiPages, /optimizeDoctor\(/);
  assert.match(guiPages, /manualRecommendations/);
  assert.match(diagView, /optimizeDoctor\(/);
  assert.match(diagView, /manualRecommendations/);
  assert.doesNotMatch(guiPages, /applyDoctorFix|saveNodeConfig|applyNodePreset/);
  assert.equal(WEB_VIEWS.length, 12);
  assert.equal(GUI_VIEWS.length, 6);
});

test('网络管理 4 页签闭环与 GUI 2 子页签：连接设置收口到激活档案、创建弹窗两端一致', () => {
  const guiPages = read('src/views/gui/GuiPages.tsx');
  assert.match(guiPages, /href="#network"[^>]*>\{tPg\('pg\.gui\.network\.tabProfiles'/);
  assert.match(guiPages, /href="#network-invites"[^>]*>\{tPg\('pg\.gui\.network\.tabInvites'/);
  assert.doesNotMatch(guiPages, /href="#network-join"/, 'GUI 不再单独保留加入网络子页签');
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  assert.doesNotMatch(profiles, /showAdvanced=\{!gui\}/, 'GUI 创建弹窗不再阉割高级项');
  assert.match(profiles, /<CreateNetworkForm[^>]*showAdvanced/, 'GUI 与完整控制台共用同一创建弹窗（含高级连接选项）');
  assert.match(profilesZh, /加入他人网络/);
  assert.match(profilesZh, /邀请设备加入本网/);
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  assert.match(nodeView, /viewingInactiveProfile/, '查看非激活档案时不误编辑当前激活配置');
  assert.match(nodeView, /hasActiveProfile/, '没有激活档案时必须收起连接与到达点设置');
  assert.match(nodeView, /showInlineConfig = isProfiles && hasActiveProfile/, '只有激活档案才渲染连接设置');
  assert.doesNotMatch(nodeView, /href="#relay-edge-ips"/, '中继卡片不再放优选清单跳转链接');
  assert.match(nodeView, /<InfoTip text=\{hint\}/, '字段说明必须收进字段名旁的气泡');
  assert.doesNotMatch(nodeView, /\{hint \? <span className="mt-1 block text-xs text-slate-400">/, '字段说明不得常驻在输入框下方');
  assert.match(read('src/components/CopyText.tsx'), /group relative inline-flex/, '复制反馈的 sr-only 不得逃出滚动容器');
  assert.match(read('src/components/NetworkProfiles.tsx'), /<InfoTip/, '创建网络的字段说明必须收进气泡');
  assert.match(nodeView, /notifyProfilesChanged\(\)/, '保存配置后刷新档案视图避免漂移');
});

test('档案交互 Phase：邀请常驻、恢复文案统一、禁用网络、任意档案可编辑、切换中加载态、固定 IP 无气泡、直连模式', () => {
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  // 暂停后不再出现「启动节点」：统一为「恢复业务流量」，邀请按钮常驻（禁用态附原因）。
  assert.doesNotMatch(profilesZh, />启动节点</, '不得再出现「启动节点」主按钮文案');
  assert.match(profilesZh, /恢复业务流量/);
  assert.match(profiles, /title=\{canInvite \? undefined : inviteBlockedReason\}/, '邀请按钮禁用时给出原因');
  // 禁用网络（GUI+WebUI 共用同一端点）+ 任意选中档案可编辑。
  // GUI 概览页首屏该位置是「禁用网络」而非「邀请设备」（邀请仍在网络管理页）。
  assert.match(profiles, /gui && tab === 'overview'[\s\S]*?disableNetwork\(active\)/);
  assert.match(profilesZh, /禁用网络/);
  // 设备名下方显示系统信息而非节点 ID（两端设备列表同源 peerOsLabel）。
  assert.match(read('src/api/peers.ts'), /export function peerOsLabel/);
  assert.match(read('src/views/MeshTopologyView.tsx'), /peerOsLabel\(peer\)/);
  assert.doesNotMatch(read('src/views/MeshTopologyView.tsx'), /\{peer\.nodeId\}<\/p>/, '设备表设备名下方不得再显示节点 ID');
  assert.match(read('src/views/gui/GuiPages.tsx'), /peerOsLabel\(peer\)/);
  // WSS 边缘房间出口单独成桶（「中继帧没反应」的修复前端侧）。
  assert.match(read('src/api/pathAccounting.ts'), /ws-relay/);
  assert.match(readWithZh('src/components/RelayCapacityCard.tsx'), /边缘房间（WSS）|mobihop_edge_relay_egress_total/);
  assert.match(profilesZh, /编辑档案/);
  assert.match(profiles, /ProfileEditForm/);
  const client = read('src/api/client.ts');
  assert.match(client, /export function deactivateNetworkProfile[\s\S]*?\/deactivate/);
  assert.match(client, /export function updateNetworkProfile[\s\S]*?apiPut/);
  // 创建/切换网络的控制面重启窗口里显示加载/上次列表，不误报「档案读取失败」。
  assert.match(profiles, /profilesTransient/);
  assert.match(profilesZh, /正在读取网络配置档案/);
  assert.match(profilesZh, /档案列表显示上次读取结果/);
  // 固定连接 IP 已从网络管理主页面迁入「编辑档案 → WSS 边缘房间」，且不设悬浮气泡。
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  assert.doesNotMatch(nodeView, /仅 DNS 异常或优选加速时使用/);
  assert.doesNotMatch(nodeView, /固定连接 IP（可选）/, '固定连接 IP 只保留在编辑档案里，避免双写入口');
  assert.match(profilesZh, /固定连接 IP（可选）/);
  // 直连模式：后端 directMode → PeerBadge 与 GUI 设备行展示。
  assert.match(read('src/api/types.ts'), /directMode\?: string \| null/);
  assert.match(read('src/components/PeerBadge.tsx'), /直连 · \$\{directMode\}/);
  assert.match(read('src/views/gui/GuiPages.tsx'), /peer\.directMode/);
  assert.match(readWithZh('src/views/MeshTopologyView.tsx'), /直连模式/);
  // GUI「远程会话」：会话工作台的单栏适配版（无多标签/设备树，单会话终端视图）。
  const guiRemote = read('src/views/gui/GuiRemotePage.tsx');
  assert.match(read('src/GuiApp.tsx'), /case 'remote': content = <GuiRemotePage/);
  assert.match(guiRemote, /listRemotePeers/, '远端会话与 WebUI 同源端点');
  assert.match(guiRemote, /listHostSessions/, '本机会话与 WebUI 同源端点');
  assert.match(guiRemote, /TerminalViewer/, '单会话终端视图复用 xterm 查看器');
  assert.match(guiRemote, /接管控制权/, '只读观察时保留接管入口');
  assert.doesNotMatch(guiRemote, /openTabs|activeTabId/, '快速面板不做多标签工作台');
  assert.match(guiRemote, /remote-workspace/, '深度能力回完整控制台会话工作台');
});

test('网络体检与优化场景方案：声明式白名单、导入拒密、仅完整 WebUI 挂载', () => {
  const client = read('src/api/client.ts');
  assert.match(client, /'\/api\/v1\/doctor\/profiles'/);
  for (const fn of ['fetchOptimizationProfiles', 'saveOptimizationProfile', 'deleteOptimizationProfile', 'applyOptimizationProfile']) {
    assert.match(client, new RegExp(`export function ${fn}\\(`), `缺少 ${fn}`);
  }
  assert.match(client, /applyOptimizationProfile[\s\S]*?confirm:\s*true/);
  const panel = read('src/components/OptimizationProfilesPanel.tsx');
  assert.match(panel, /SECRET_KEY_RE/);
  assert.match(panel, /applyOptimizationProfile\(/);
  assert.match(panel, /saveOptimizationProfile\(/);
  assert.match(panel, /deleteOptimizationProfile\(/);
  assert.match(read('src/views/webui/DiagnosticsView.tsx'), /<OptimizationProfilesPanel/);
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /OptimizationProfilesPanel|saveOptimizationProfile|applyOptimizationProfile/);
});

test('Phase 4：中继部署收口到官方内置插件；Core 保留轻量只读视图与配置写入', () => {
  // 一级入口 13 → 12：中继部署不再是 Core 页面；旧书签全部兼容落到插件中心。
  assert.equal(WEB_VIEWS.some(({ id }) => id === 'relay'), false, '中继部署不得再占一级入口');
  for (const legacy of ['relay', 'relay-instances', 'relay-deploy', 'relay-edge-ips']) {
    assert.equal(parseWebRoute(`#${legacy}`).view, 'plugins', `${legacy} 必须兼容跳转到插件中心`);
  }
  // 旧页面文件必须已删除（重型 UI 已迁入 plugins/relay-deploy/plugin/ui/）。
  assert.throws(() => read('src/views/webui/RelayDeployView.tsx'), 'RelayDeployView 必须已移除');
  assert.throws(() => read('src/views/webui/EdgePreferredIpsPanel.tsx'), 'EdgePreferredIpsPanel 必须已移除');
  const client = read('src/api/client.ts');
  // 轻量只读视图与唯一配置写路径保留。
  for (const ep of ['/api/v1/relay/registry', '/api/v1/relay/edge-ips', '/api/v1/relay/deploy/apply']) {
    assert.match(client, new RegExp(ep.replaceAll('/', '\\/')), `缺少端点 ${ep}`);
  }
  // 重型端点已迁移：客户端不得再封装它们。
  for (const moved of [
    '/api/v1/relay/deploy/cloudflare',
    '/api/v1/relay/deploy/self-hosted',
    '/api/v1/relay/deploy/rollback',
    '/api/v1/relay/deploy/delete',
    '/api/v1/relay/accounts',
    '/api/v1/relay/edge-ips/probe',
  ]) {
    assert.equal(client.includes(moved), false, `客户端不应再封装已迁移端点 ${moved}`);
  }
  // 网络管理保留云监测台与中继部署入口；WSS 边缘房间与固定连接 IP 收口到「编辑档案」。
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  const nodeViewZh = readWithZh('src/views/webui/NodeSettingsView.tsx');
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  assert.match(nodeViewZh, /云监测台自动上报/);
  assert.match(nodeView, /fetchRelayRegistry/);
  assert.doesNotMatch(nodeView, /fetchEdgePreferredIps/, '优选 IP 清单位置已收口到编辑档案/');
  assert.doesNotMatch(nodeView, /从优选 IP 清单选择固定连接 IP/);
  assert.match(profilesZh, /WSS 边缘房间/);
  assert.match(profilesZh, /固定连接 IP（可选）/);
  // 智能入口：已启用插件则唤起插件窗口，否则跳插件中心并定位内置卡片。
  assert.match(nodeView, /com\.mobihop\.relay-deploy/);
  assert.match(nodeView, /openPluginStandaloneWindow/);
  assert.match(nodeView, /mobihop\.focusPlugin/);
  assert.match(nodeViewZh, /前往插件中心安装中继部署/);
  const pluginView = read('src/views/PluginCenterView.tsx');
  assert.match(pluginView, /mobihop\.focusPlugin/, '插件中心必须消费定位请求');
  const nodeCfg = read('src/api/nodeConfig.ts');
  assert.match(nodeCfg, /monitoringtoken/);
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /saveCloudflareAccount|deleteCloudflareWorker|monitoringToken|EdgePreferredIpsPanel|probeEdgePreferredIps/);
});

test('Phase 2 网络配置四卡片重排、创建弹窗去场景加 WSS/UDP 双选项、全量与迷你拓扑同步档案图标配色', () => {
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  const nodeViewZh = readWithZh('src/views/webui/NodeSettingsView.tsx');
  // 重复的主卡片已删除，网络管理只保留云监测台、高级参数与智能中继部署入口。
  assert.doesNotMatch(nodeView, /基础网络配置（必填）/);
  assert.doesNotMatch(nodeView, /<span>中继与到达点<\/span>/);
  assert.match(nodeViewZh, /云监测台自动上报/);
  assert.match(nodeViewZh, /高级网络与系统参数（可选，默认折叠）/);
  assert.match(nodeViewZh, /UDP 监听地址/);
  assert.match(nodeViewZh, /前往插件中心安装中继部署/);
  assert.doesNotMatch(nodeViewZh, /新的入网凭据/, '入网凭据文案不得再带“新的”二字');

  // 创建弹窗已移除已删除的“场景”字段，改为“档案外观（可选…）”，并带初始 WSS 边缘房间 + UDP 盲中继
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  assert.match(profilesZh, /档案外观（可选/);
  assert.doesNotMatch(profilesZh, /档案外观与场景/);
  assert.match(profilesZh, /初始 WSS 边缘房间地址（可选/);
  assert.match(profilesZh, /初始 UDP\/TCP 盲中继地址（可选/);
  assert.match(profilesZh, /同时支持 TCP 传输/);
  assert.match(profiles, /create-relay-tcp/);
  assert.match(profilesZh, /从已部署实例选用 WSS 边缘房间地址/);
  assert.match(profiles, /fetchRelayRegistry/);
  assert.match(profilesZh, /本机 UDP 监听地址/);

  // 完整拓扑与迷你拓扑均传入激活档案 icon + color，并由矢量图标渲染
  const fullTopo = read('src/views/MeshTopologyView.tsx');
  assert.match(fullTopo, /useNetworkProfiles/);
  assert.match(fullTopo, /localAccent=\{localAccent\}/);
  const guiPages = read('src/views/gui/GuiPages.tsx');
  assert.match(guiPages, /icon:\s*profile\.icon/);
  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.match(canvas, /function drawProfileVectorIcon/);
  assert.match(canvas, /subnetMismatch/);
});

test('Phase 3 可选 TCP 监听与自建中继 TCP 开关：仅完整 WebUI 挂载，不破坏 GUI 极简边界', () => {
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  const nodeViewZh = readWithZh('src/views/webui/NodeSettingsView.tsx');
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  assert.doesNotMatch(nodeViewZh, /自建云服务器中继（UDP \/ TCP）/, '自建中继编辑已收口到编辑档案');
  assert.match(profilesZh, /自建云服务器中继/);
  assert.match(profilesZh, /同时支持 TCP 传输/);
  assert.match(nodeViewZh, /TCP 监听地址（直连回退，默认开启）/);
  assert.match(nodeViewZh, /TCP 直连/);
  assert.match(profilesZh, /TCP 直连/);
  assert.match(readWithZh('src/components/ListenPortsSummary.tsx'), /本机监听端口/);
  assert.match(profiles, /<ListenPortsSummary/);
  const topo = read('src/views/MeshTopologyView.tsx');
  assert.doesNotMatch(topo, /<ListenPortsSummary/);
  assert.match(topo, /localListen=\{\{ udp: status\?\.udpListen/);

  // Phase 4：中继部署 UI 已迁入官方内置插件；Core 侧 TCP 监听与自建中继编辑仍在网络管理。
  const pluginUi = read('../plugins/relay-deploy/plugin/ui/index.html');
  assert.match(pluginUi, /VPS 自建中继/);
  assert.match(pluginUi, /零知识盲中继/);
  // Phase 4 追加：纯信令 + 云监测台部署模式（保留监测台，仅转发信令帧）。
  assert.match(pluginUi, /纯信令模式/);
  const pluginApp = read('../plugins/relay-deploy/plugin/ui/app.js');
  assert.match(pluginApp, /signalingOnly:\s*\$\("cf-signaling-only"\)\.checked/);

  const nodeCfg = read('src/api/nodeConfig.ts');
  assert.match(nodeCfg, /tcpListen/);

  // GUI 严禁出现 TCP 专业配置输入
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /tcpListen|使用 TCP 传输|TCP 监听地址/);
});

test('官方默认线路已摘除：仅保留自建 custom 边缘与 autoDns/custom 固定 IP，旧官方入口彻底移除', () => {
  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  const profiles = read('src/components/NetworkProfiles.tsx');
  const profilesZh = readWithZh('src/components/NetworkProfiles.tsx');
  assert.doesNotMatch(profilesZh, /官方默认（纯信令）|官方优选（每日自动更新|官方盲中继/);
  assert.doesNotMatch(profiles, /value="official"|edgeModeOfficial|officialAuto|refreshOfficialEdge/);
  assert.match(profilesZh, /手动填写（自建 \/ 同网共享）/);
  assert.match(profilesZh, /创建档案边缘模式/);
  assert.match(profilesZh, /编辑档案固定连接 IP/);
  assert.doesNotMatch(nodeView, /官方默认（推荐）|refreshOfficialEdge|officialAuto/);
  const client = read('src/api/client.ts');
  assert.doesNotMatch(client, /refreshOfficialEdge|\/api\/v1\/edge\/official\/refresh/);
  const types = read('src/api/types.ts');
  assert.doesNotMatch(types, /OfficialEdgeRefreshResult|'officialAuto'/);
  const mock = read('src/mock/handler.ts');
  assert.doesNotMatch(mock, /\/api\/v1\/edge\/official\/refresh|'officialAuto'|"officialAuto"/);
  // GUI 快速面板不得出现边缘专业配置入口。
  const gui = read('src/GuiApp.tsx') + read('src/views/gui/GuiPages.tsx');
  assert.doesNotMatch(gui, /edgeMode|edgeOfficialAvailable|refreshOfficialEdge/);
});
test('全局冻结二级页签、折叠凹凸样式、网络管理顶部统一横幅与低频卡片默认折叠', () => {
  const css = read('src/index.css');
  assert.match(css, /\.console-subnav \{[^}]*position: sticky; top: 0;/);
  assert.match(css, /\.console-sticky-banner \{[^}]*position: sticky;/);
  assert.match(css, /\.console-fold,\s*details\.console-card \{/);
  assert.match(css, /--mhop-fold-inset-top:/);

  const nodeView = read('src/views/webui/NodeSettingsView.tsx');
  assert.match(nodeView, /draftBar=\{draftBar\}/, '网络配置草稿按钮收敛到顶部统一横幅');
  assert.doesNotMatch(nodeView, /<span>中继与到达点<\/span>/, '中继与到达点卡片已删除');
  assert.match(nodeView, /<details className="console-fold">[\s\S]*?tn\('net\.node\.monTitle'\)/, '云监测台自动上报卡片默认折叠');
  assert.match(nodeView, /<details className="console-fold">[\s\S]*?tn\('net\.node\.advTitle'\)/);

  const profiles = read('src/components/NetworkProfiles.tsx');
  assert.match(profiles, /console-sticky-banner/);
  assert.doesNotMatch(profiles, /<dt className="text-slate-400">UDP 监听<\/dt>/, '档案卡片不再重复 5 行详情表');
});


test('服务与系统只保留状态驱动的安装/卸载，启停归桌面托盘', () => {
  const view = read('src/views/webui/ServiceView.tsx');
  const viewZh = readWithZh('src/views/webui/ServiceView.tsx');
  assert.match(view, /const info = systemQuery\.data;/);
  assert.match(view, /const canControl = caps\.canWrite\('service\.control'\) && busy === null;/);
  assert.doesNotMatch(view, /label="启动服务"|label="停止服务"|label="重启服务"/);
  assert.match(viewZh, /安装后台服务（开机自启）/);
  assert.match(viewZh, /卸载后台服务/);
  assert.match(view, /serviceState\.mode === 'service'/);
  assert.match(viewZh, /请在桌面托盘「高级操作 → 后台服务」中完成/);
  assert.match(viewZh, /服务状态刷新失败，当前显示上次成功读取的状态/);
});

test('网络体检页签更名、历史报告改为本次报告弹窗、解释卡片并排与检查项双栏', () => {
  const nav = read('src/navigation.ts');
  assert.match(nav, /体检与优化建议/);
  assert.doesNotMatch(nav, /体检与一键优化/);

  const view = read('src/views/webui/DiagnosticsView.tsx');
  const viewZh = readWithZh('src/views/webui/DiagnosticsView.tsx');
  assert.match(view, /title=\{ta\('diag\.report\.title'\)\}/);
  assert.match(viewZh, /'diag\.report\.title': '本次报告'/);
  assert.match(view, /ta\('diag\.report\.historyBtn'\)\}\{history\.length > 0/);
  assert.match(view, /<Modal[\s\S]*?title=\{ta\('diag\.history\.title'\)\}/);
  assert.match(viewZh, /'diag\.history\.title': '历史报告'/);
  assert.doesNotMatch(view, /<Section\s+title=\{ta\('diag\.history\.title'\)\}/);
  assert.match(view, /title=\{ta\('diag\.relayCard\.title'\)\}[\s\S]*?title=\{ta\('diag\.privacy\.title'\)\}/);
  assert.match(view, /grid grid-cols-1 gap-5 lg:grid-cols-2 lg:items-stretch/);
  assert.match(view, /title=\{ta\('diag\.checks\.title'\)\}[\s\S]*?columns-1 gap-4 lg:columns-2/);
  assert.match(view, /columns-1 gap-3 lg:columns-2/);
  assert.match(view, /break-inside-avoid/);
});

test('拓扑脉冲序号回退后重新接续，且丢弃序号不大于已见值的事件', () => {
  const first = collectAgentPulses(
    [{ seq: 1, peer: 'a' }, { seq: 2, peer: null }, { seq: 3, peer: 'b' }],
    1,
    1000,
  );
  assert.equal(first.lastSeq, 3);
  assert.deepEqual(first.pulses, [{ seq: 3, to: 'b', bornAt: 1000 }]);

  // 空批次不改变已见序号。
  const empty = collectAgentPulses([], 3, 2000);
  assert.equal(empty.lastSeq, 3);
  assert.deepEqual(empty.pulses, []);

  // 事件日志重建后 seq 从 1 重新计数：不能因为小于旧上限而永久丢弃。
  const restarted = collectAgentPulses(
    [{ seq: 1, peer: 'a' }, { seq: 2, peer: 'b' }],
    99,
    3000,
  );
  assert.equal(restarted.lastSeq, 2);
  assert.deepEqual(restarted.pulses, [
    { seq: 1, to: 'a', bornAt: 3000 },
    { seq: 2, to: 'b', bornAt: 3000 },
  ]);
});

test('P8 前端回归约束：画布主题缓存、轮询防重入、过期响应丢弃与弹窗隔离', () => {
  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.match(canvas, /paletteRef\.current \?\?= readPalette\(\)/, '画布令牌必须缓存，不能逐帧读取');
  assert.doesNotMatch(canvas, /const palette = readPalette\(\);/, 'drawFrame 不得每帧重读主题令牌');
  assert.match(canvas, /paletteRef\.current = readPalette\(\)/, '主题切换时必须刷新缓存');

  const pulses = read('src/hooks/useTopologyPulses.ts');
  assert.match(pulses, /collectAgentPulses\(/);
  assert.match(pulses, /let inFlight = false;/);
  assert.match(pulses, /if \(inFlight\) return;/);

  const timeline = read('src/components/EventTimeline.tsx');
  assert.match(timeline, /requestSeq/);
  assert.match(timeline, /if \(seq !== requestSeq\.current\) return;/);
  assert.match(timeline, /requestSeq\.current \+= 1;/);

  const admission = read('src/hooks/useDeviceAdmission.ts');
  assert.doesNotMatch(admission, /\.catch\(\(\) => null\)/, '端点失败不能静默吞掉');
  assert.match(admission, /setError\(failures\.length > 0/);

  const pluginView = read('src/views/PluginCenterView.tsx');
  assert.match(pluginView, /readAppliedTheme\(\)/, 'host.theme 必须读取当前生效主题');
  assert.equal(pluginView.match(/\.opener = null/g)?.length, 2, '插件代开的小窗必须断开 opener');
  assert.match(read('src/desktop/shell.ts'), /opened\.opener = null/);

  const sdk = read('src/plugin-sdk/index.ts');
  assert.equal(sdk.match(/取 `window\.location\.ancestorOrigins\[0\]`/g)?.length, 1, '重复 JSDoc 已清理');
});

test('Phase 4 安全前端：信任/本机 ACL、审批租约与全局通知、审计校验导出', () => {
  const client = read('src/api/client.ts');
  for (const endpoint of [
    '/api/v1/trust',
    '/api/v1/acl/local',
    '/api/v1/agent/approvals/leases',
    '/api/v1/agent/audit/verify',
    '/api/v1/agent/audit/export',
  ]) {
    assert.match(client, new RegExp(endpoint.replaceAll('/', '\\/')), `缺少端点 ${endpoint}`);
  }
  const security = read('src/views/webui/SecurityView.tsx');
  for (const component of ['TrustModeCard', 'LocalAclEditorCard', 'AuditIntegrityCard']) {
    assert.match(security, new RegExp(`<${component} />`), `安全页缺少 ${component}`);
  }
  const queue = read('src/components/ApprovalQueueCard.tsx');
  assert.match(queue, /15 \* 60 \* 1000/);
  assert.match(queue, /30 \* 60 \* 1000/);
  assert.match(queue, /120 \* 60 \* 1000/);
  assert.doesNotMatch(queue, /8 \* 60 \* 60 \* 1000/, '后端 MAX_LEASE_MS 已收紧且租约不随浏览器会话结束失效，不得再写 8h 本次会话');
  assert.match(queue, /revokeApprovalLease/);
  assert.match(queue, /setInterval\(\(\) => \{/, '审批队列需要轮询兜底');
  const notifier = read('src/components/ApprovalNotifier.tsx');
  assert.match(notifier, /POLL_MS = 4_000/);
  assert.match(notifier, /latestWsKey/);
  assert.match(notifier, /strict_zero_trust/);
  assert.match(read('src/App.tsx'), /<ApprovalNotifier inbox=\{approvalInbox\} surface="webui" \/>/);
  assert.match(read('src/GuiApp.tsx'), /<ApprovalNotifier inbox=\{approvalInbox\} surface="gui" \/>/);
  const network = read('src/components/NetworkProfiles.tsx');
  assert.doesNotMatch(network, /<DeviceApprovalCard|<DeviceRevocationCard/, '网络页不再双挂准入卡片，避免与安全管理页双写');
  assert.match(security, /useDeviceAdmission\(tab === 'access'\)/, '安全页两张准入卡片应共享同一份轮询状态');
  const revoke = read('src/components/DeviceRevocationCard.tsx');
  assert.match(revoke, /candidates\.some\(\(peer\) => peer\.nodeId === nodeId\)/);
  const input = read('src/components/DeviceRevocationCard.tsx');
  assert.doesNotMatch(input, /deviceRevoke\.idLabel/, '吊销目标应使用对端下拉而非自由输入');
  const audit = read('src/components/HostCallAuditCard.tsx');
  for (const key of ['hostAudit.filters.device', 'hostAudit.filters.agent', 'hostAudit.filters.action', 'hostAudit.filters.outcome', 'hostAudit.pageInfo']) {
    assert.match(audit, new RegExp(key.replace('.', '\\.')), `审计页缺少筛选/分页 ${key}`);
  }
  assert.match(read('src/api/types.ts'), /principal\?: AuditPrincipal \| null/);
  assert.match(audit, /#agents-diagnose&callId=/, 'callId 时间线卡片挂载在 #agents-diagnose 页签，深链应跳到该页签');
  assert.match(read('src/components/AgentOpsCards.tsx'), /readTimelineHashParams\(\)/);
  assert.match(read('../crates/mhop-rpc/src/server.rs'), /"principal": entry\.principal/, '审计接口需要返回调用主体供按智能体筛选');
});

test('Phase 5 远程智能体与快速面板前端重构：2 页签、直启/安全外链、终端能力与深链', () => {
  const remote = read('src/views/RemoteAgentView.tsx');
  const harnesses = read('src/views/remote/LocalHarnessesTab.tsx');
  const guiRemote = read('src/views/gui/GuiRemotePage.tsx');
  const terminal = read('src/components/TerminalViewer.tsx');
  const shell = read('src/desktop/shell.ts');
  const api = read('src/api/remoteAgent.ts');

  // 远程智能体页签收敛、默认目录直启与启动弹窗简洁化。
  assert.match(remote, /directLaunch\(/);
  assert.match(remote, /customWorkspace/);
  assert.doesNotMatch(remote, /window\.open\(/);
  assert.match(remote, /openWebUiExternal\(/);
  assert.match(remote, /sandbox="allow-scripts allow-same-origin allow-forms allow-downloads allow-popups"/);
  assert.match(remote, /referrerPolicy="no-referrer"/);
  assert.match(remote, /allow="clipboard-write; fullscreen"/);
  assert.doesNotMatch(remote, /allow-modals|clipboard-read/);
  assert.match(remote, /refreshInFlightRef/);
  assert.match(remote, /Promise\.allSettled\(/);
  assert.match(remote, /err instanceof HostApiError && err\.status === 409/);
  assert.match(remote, /socket\?: UseWebSocketResult/);
  assert.match(remote, /mobileTunnelBlocked/);
  assert.match(remote, /#security-access/);
  assert.doesNotMatch(remote, /revokeAllWebGrants|revokeAllWebSessions|openTabsRef/);

  // 本机智能体页：状态栏、即时共享+撤销、MCP 只读跳转。
  assert.match(harnesses, /fetchTrust\(/);
  assert.match(harnesses, /statusSummary/);
  assert.match(harnesses, /trustModeBadge/);
  assert.match(harnesses, /shareUndo/);
  assert.match(harnesses, /#agents-mcp/);
  assert.doesNotMatch(harnesses, /injectMcpClient\(/);

  // 终端：OSC52、窗口边界滚轮释放、快捷按键条与 bufferEarlyFrames。
  assert.match(read('src/api/osc52.ts'), /class Osc52Parser/);
  assert.match(terminal, /Osc52Parser/);
  assert.match(terminal, /bufferEarlyFrames/);
  assert.match(terminal, /scEsc/);
  assert.match(terminal, /Shortcuts|shortcutsOpen/);

  // 桌面壳外链安全校验与深链片段保留。
  assert.match(shell, /isSafeRemoteWebUiUrl/);
  assert.match(shell, /mh_open_webui_in_browser/);
  assert.match(read('src/navigation.ts'), /\['remote-approvals', 'security-approvals'\]/);

  // 快速面板：创建时间、bufferEarlyFrames、防卸载误杀、冲突判定、控制态、深链、外链。
  assert.match(api, /createdAtMs: number/);
  assert.match(guiRemote, /createdAtMs/);
  assert.match(guiRemote, /bufferEarlyFrames\(ws\)/);
  assert.match(guiRemote, /refreshInFlightRef/);
  assert.match(guiRemote, /openWebUiExternal\(/);
  assert.doesNotMatch(guiRemote, /window\.open\(/);
  assert.match(guiRemote, /err instanceof HostApiError && err\.status === 409/);
  assert.match(guiRemote, /buildRemoteWorkspaceHash\(target\.peer, target\.sessionId\)/);
  assert.doesNotMatch(guiRemote, /grantsRef/, '快速面板不再用 grantsRef 在切页/卸载时批量撤销授权');
  assert.match(guiRemote, /revokeRemoteWebSession/, '仅在外链打开失败回滚或用户显式关闭授权时撤销');
  assert.match(guiRemote, /defaultWorkspace/);
  assert.match(guiRemote, /detectedWebPorts/);
  const remoteTauri = read('../crates/mhop-desktop/src/rd_window.rs');
  assert.match(remoteTauri, /validate_remote_webui_url/);
  assert.match(remoteTauri, /mh_open_webui_in_browser/);
  const host = read('../crates/mobihop-host/src/harness.rs');
  assert.match(host, /deserialize_double_option/);
  assert.match(read('../crates/mhop-desktop/src/tray.rs'), /sanitize_console_fragment/);
});

test('Phase 6 智能体协同重构：4 页签、Schema 表单、出站保护抽屉、MCP 生命周期、熔断与追踪', () => {
  const hub = read('src/views/AgentMeshHubView.tsx');
  const ops = read('src/components/AgentOpsCards.tsx');
  const gui = read('src/views/gui/GuiPages.tsx');
  const client = read('src/api/client.ts');
  const types = read('src/api/types.ts');

  // 工具联邦：本机暴露面板、nodeId 唯一工具卡片、测试调用深链、无裸 Token 申请。
  assert.match(hub, /BUILTIN_TOOL_RISK/);
  assert.match(hub, /handleToggleExposure/);
  assert.match(hub, /advertiseBuiltinTools: next/);
  assert.match(hub, /agentHub\.exposure\.risk\./);
  assert.match(hub, /\$\{device\.nodeId\}:\$\{tool\.name\}/);
  assert.match(hub, /targetNodeId=/);
  assert.match(hub, /agentHub\.device\.testCall/);
  assert.doesNotMatch(hub, /requestRemoteToken/);
  assert.doesNotMatch(hub, /tokenNotice/);
  assert.match(hub, /agentHub\.status\.mcpConnected/);
  assert.match(hub, /fetchMcpClients/);

  // MCP：自动扫描、部署/更新/移除。
  assert.match(ops, /useEffect\(\(\) => \{\s*void load\(\)/);
  assert.match(ops, /removeMcpClient/);
  assert.match(ops, /agentOps\.discovery\.deploy/);
  assert.doesNotMatch(ops, /client\.injectable && client\.exists/);
  assert.match(client, /removeMcpClient/);
  assert.match(client, /\/api\/v1\/agent\/mcp-clients\/\$\{encodeURIComponent\(client\)\}\/entry/);

  // 任务：Schema 结构化表单 + 高级 JSON、校验、出站保护抽屉、WS、熔断与可选终止会话。
  assert.match(hub, /schemaProps/);
  assert.match(hub, /useJsonMode/);
  assert.match(hub, /invalidTimeout/);
  assert.match(hub, /requiredField/);
  assert.doesNotMatch(hub, /tab === 'policy'/);
  assert.match(hub, /outboundOpen/);
  assert.match(hub, /role="dialog"/);
  assert.match(hub, /readAgentHashState/);
  assert.match(hub, /policyHash/);
  assert.match(hub, /agentHub\.outbound\.open/);
  assert.match(hub, /wsTick/);
  assert.match(hub, /handleFuse/);
  assert.match(hub, /mcpCallsAborted/);
  assert.match(hub, /terminateFuseSession/);
  assert.match(hub, /isActiveSessionState/);
  assert.match(types, /mcpCallsAborted\?: number/);
  assert.match(types, /inputSchema\?: AgentToolJsonSchema/);
  assert.match(hub, /awaiting\.length/);
  assert.match(hub, /tasks\.map\(\(task\) => renderTask\(task\)\)/);
  assert.doesNotMatch(hub, /awaiting\.map\(\(task\) => renderTask\(task\)\)/, '任务列表只渲染一次，不再在待审批与全部任务重复渲染');

  // 诊断：自动体检/统计 byCaller/overflow、hash 同时读 callId+remote。
  assert.match(ops, /byCaller\.length/);
  assert.match(ops, /overflow-x-auto/);
  assert.match(ops, /readTimelineHashParams/);
  assert.match(ops, /params\.get\('remote'\)/);
  assert.match(ops, /\s*void run\(\);/);

  // 快速面板 /gui#agents 自动刷新、待审批角标与四个页签入口。
  assert.match(gui, /agentsWsTick/);
  assert.match(gui, /inventory\.reload\(\)/);
  assert.match(gui, /pendingCount/);
  assert.match(gui, /pg\.gui\.agents\.viewTools/);
  assert.match(gui, /pg\.gui\.agents\.viewMcp/);
  assert.match(gui, /pg\.gui\.agents\.viewDiagnose/);
  assert.match(gui, /fuseDoneWithMcp/);

  // 后端：MCP 移除、工具 Schema、熔断取消活跃 MCP 远端调用。
  const server = read('../crates/mhop-rpc/src/server.rs');
  assert.match(server, /agent_mcp_client_remove/);
  assert.match(server, /delete\(agent_mcp_client_remove\)/);
  assert.match(server, /input_schema: Some\(t\.input_schema\)/);
  assert.match(server, /bridge\.abort_remote_calls\(\)\.await/);
  assert.match(read('../crates/mhop-rpc/src/mcp_clients.rs'), /pub fn remove\(/);
  assert.match(read('../crates/mhop-rpc/src/mcp_clients.rs'), /remove_codex_toml/);
  assert.match(read('../crates/mobihop-agent/src/mcp.rs'), /pub async fn abort_remote_calls/);
  assert.match(read('../crates/mhop-rpc/src/model.rs'), /mcp_calls_aborted/);
});

test('canonicalWebHash 规范化旧别名并保留深链参数', async () => {
  const { canonicalWebHash, parseWebRoute } = await import('../src/navigation.ts');
  assert.equal(canonicalWebHash('#agents-policy'), '#agents-tasks&drawer=outbound');
  assert.equal(canonicalWebHash('#agents-policy&targetNodeId=abcd'), '#agents-tasks&targetNodeId=abcd&drawer=outbound');
  assert.equal(canonicalWebHash('#remote-approvals'), '#security-approvals');
  assert.equal(canonicalWebHash('#agents-tasks&drawer=outbound'), null);
  assert.equal(parseWebRoute(canonicalWebHash('#agents-policy')).fragment, 'agents-tasks');
});

test('P2-5 真实 Mock 与 CONTRACT_ENDPOINTS 契约：新增与重构端点不再落入未实现分支', async () => {
  // 用 Node 原生 resolve hook 让 mock/handler.ts 中省略扩展名的相对 TS 导入可被直接加载；
  // 加载完成后立刻注销 hook，不影响同进程其它测试。
  const hook = registerHooks({
    resolve(specifier, context, nextResolve) {
      if ((specifier.startsWith('./') || specifier.startsWith('../')) && !/\.[a-z0-9]+$/i.test(specifier)) {
        const base = new URL(specifier, context.parentURL);
        if (existsSync(fileURLToPath(new URL(`${base.href}.ts`)))) {
          return nextResolve(`${specifier}.ts`, context);
        }
      }
      return nextResolve(specifier, context);
    },
  });
  let client;
  let handleMockRequest;
  try {
    client = await import('../src/api/client.ts');
    ({ handleMockRequest } = await import('../src/mock/handler.ts'));
  } finally {
    hook.deregister();
  }

  // 1) 显式 Mock 模式下走完整 client.ts 导出函数 → handleMockRequest 闭环（真实解析 URL/方法/请求体/返回结构）。
  const storage = new Map([['mhop.mock', '1']]);
  const prevLocalStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: { getItem: (k) => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, String(v)), removeItem: (k) => storage.delete(k) },
  });
  client.registerMockHandler(handleMockRequest);
  try {
    const trust = await client.fetchTrust();
    assert.equal(typeof trust.mode, 'string');
    assert.ok(Array.isArray(trust.modes) && trust.modes.length === 3);
    const savedTrust = await client.saveTrust({ mode: 'team_governed' });
    assert.equal(savedTrust.mode, 'team_governed');

    const acl = await client.fetchLocalAcl();
    assert.equal(typeof acl.installed, 'boolean');
    assert.ok(Array.isArray(acl.rules));
    await client.saveLocalAcl({ defaultAction: 'deny', rules: [] });
    await client.clearLocalAcl();

    const chain = await client.verifyAuditHashChain();
    assert.equal(typeof chain.ok, 'boolean');
    await assert.rejects(client.exportSignedAudit(), /签名|私钥/);

    const leases = await client.fetchApprovalLeases();
    assert.ok(Array.isArray(leases.leases));
    await client.revokeApprovalLease('lease-nonexistent');

    const disc = await client.discoverMcpClients();
    assert.ok(Array.isArray(disc.clients) && disc.clients.length >= 8);
    const claude = disc.clients.find((c) => c.id === 'claude-code');
    assert.ok(claude && typeof claude.configured === 'boolean');
    const inj = await client.injectMcpClient('cursor');
    assert.ok(typeof inj.outcome === 'string' && typeof inj.path === 'string');
    const removed = await client.removeMcpClient('claude-code');
    assert.equal(removed.outcome, 'removed');
    assert.equal(typeof removed.path, 'string');

    const sessions = await client.fetchMcpClients();
    assert.ok(Array.isArray(sessions.clients));

    const health = await client.fetchAgentHealth();
    assert.ok(Array.isArray(health.checks) && typeof health.ok === 'boolean');
    const stats = await client.fetchAgentStats('24h');
    assert.ok(Array.isArray(stats.byTool) && Array.isArray(stats.byCaller));
    assert.ok(stats.byCaller.length > 0, 'stats mock 必须包含非空 byCaller');
    assert.ok(typeof stats.byCaller[0].nodeId === 'string');

    const timeline = await client.fetchAgentCallTimeline('41');
    assert.equal(timeline.callId, '41');
    assert.ok(Array.isArray(timeline.steps) && timeline.steps.length > 0);

    const pol = await client.fetchAuthorizationPolicy();
    assert.equal(pol.enabled, true);
    assert.ok(pol.policy && Array.isArray(pol.policy.rules));
    const polSaved = await client.saveAuthorizationPolicy(pol.policy);
    assert.equal(polSaved.ok, true);
    assert.equal(typeof polSaved.restartRequired, 'boolean');
    const sim = await client.simulateAgentPolicy({ callerDevice: '0011223344556677', target: 'fs_read', action: 'read' });
    assert.ok(['allow', 'deny', 'require-approval'].includes(sim.decision));
    assert.ok(sim.matchedRule === null || typeof sim.matchedRule.requiresApproval === 'boolean');

    const rev = await client.fetchDeviceRevocations();
    assert.ok(Array.isArray(rev.revoked) && typeof rev.isIssuer === 'boolean');
    const revoked = await client.revokeDevice('0123456789abcdef');
    assert.equal(revoked.nodeId, '0123456789abcdef');
    assert.equal(typeof revoked.version, 'number');
    assert.equal(typeof revoked.message, 'string');

    const devices = await client.fetchDeviceApprovals();
    assert.ok(Array.isArray(devices.entries) && typeof devices.pending === 'number');
    const inv = await client.fetchAgentInventory();
    assert.ok(Array.isArray(inv.devices));
    const pols = await client.fetchAgentPolicy();
    assert.ok(pols && typeof pols === 'object');
    const tasks = await client.fetchAgentTasks(10);
    assert.ok(Array.isArray(tasks.tasks));
  } finally {
    if (prevLocalStorage) Object.defineProperty(globalThis, 'localStorage', prevLocalStorage);
    else delete globalThis.localStorage;
  }

  // 2) 非 Mock 模式下后端 SPA 回退返回 HTML 时，CONTRACT_ENDPOINTS 必须把 GET 请求识别为已知契约端点未实现（404 not_implemented）。
  const storageReal = new Map([['mhop.mock', '0']]);
  const prevLs2 = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const prevFetch = globalThis.fetch;
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: { getItem: (k) => storageReal.get(k) ?? null, setItem() {}, removeItem() {} },
  });
  globalThis.fetch = async () => new Response('<!doctype html><html><body>spa</body></html>', {
    status: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
  });
  try {
    const readCalls = [
      () => client.fetchTrust(),
      () => client.fetchLocalAcl(),
      () => client.verifyAuditHashChain(),
      () => client.exportSignedAudit(),
      () => client.fetchApprovalLeases(),
      () => client.fetchApprovals(10),
      () => client.fetchAgentHealth(),
      () => client.fetchAgentStats('24h'),
      () => client.fetchAgentCallTimeline('41'),
      () => client.fetchMcpClients(),
      () => client.discoverMcpClients(),
      () => client.fetchAgentInventory(),
      () => client.fetchAgentPolicy(),
      () => client.fetchAgentTasks(10),
      () => client.fetchDeviceRevocations(),
      () => client.fetchDeviceApprovals(),
      () => client.fetchAuthorizationPolicy(),
    ];
    for (const call of readCalls) {
      await assert.rejects(call, (err) => err?.code === 'not_implemented' && err?.status === 404, '已知契约 GET 端点必须命中 CONTRACT_ENDPOINTS 前缀');
    }
  } finally {
    globalThis.fetch = prevFetch;
    if (prevLs2) Object.defineProperty(globalThis, 'localStorage', prevLs2);
    else delete globalThis.localStorage;
  }
});

test('Phase 6：relay-deploy 插件 UI 引导式向导、GUI 摘要边界与逻辑模块引用', () => {
  const pluginUi = read('../plugins/relay-deploy/plugin/ui/index.html');
  const pluginApp = read('../plugins/relay-deploy/plugin/ui/app.js');
  assert.match(pluginUi, /<link rel="stylesheet" href="\.\/style\.css">/);
  assert.match(pluginUi, /<script src="\.\/logic\.js"><\/script>/);
  assert.match(pluginUi, /id="view-gui"/);
  assert.match(pluginUi, /id="view-webui"/);
  assert.match(pluginUi, /data-wiz-method="cf"/);
  assert.match(pluginUi, /data-wiz-method="vps"/);
  assert.match(pluginUi, /data-wiz-method="existing"/);
  assert.match(pluginUi, /id="cf-domain" list="cf-domain-datalist"/);
  for (const m of pluginUi.matchAll(/<pre\b[^>]*>([\s\S]*?)<\/pre>/g)) {
    assert.ok(m[1].trim().length < 200, '不应有裸露大段静态 JSON 文本块（动态诊断内容已折叠并脱敏）');
  }
  assert.match(pluginApp, /host\.open\.webui/);
  assert.match(pluginApp, /surface = L\.normalizeSurface\(params && params\.surface\)/);
});

test('页面细节修正：无孤立分号、冻结范围、拓扑端口文本与对端档案外观、抽屉收敛', () => {
  // AppHeader 的 JSX 里遗留的分号会渲染成每页左上角的孤立文本行。
  assert.doesNotMatch(read('src/components/AppHeader.tsx'), /<\/header>;/);

  const css = read('src/index.css');
  assert.match(css, /\.console-subnav\.console-subnav-static \{ position: static;/);
  assert.match(css, /\.console-overview-grid \{[^}]*align-items: stretch;/);
  const guiPages = read('src/views/gui/GuiPages.tsx');
  assert.match(guiPages, /className="console-subnav console-subnav-static"/);
  const profiles = read('src/components/NetworkProfiles.tsx');
  assert.match(profiles, /const stickyBanner = tab === 'profiles' && !gui;/);
  assert.match(profiles, /style=\{stickyBanner \? \{ display: 'contents' \} : undefined\}/);
  assert.match(profiles, /showNote=\{!gui\}/);
  const drawer = read('src/GuiApp.tsx');
  assert.doesNotMatch(drawer, /\['logs', 'common\.drawer\.logs'\]/);

  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.match(canvas, /const listenOverlay = listenUdpPort \|\| listenTcpPort/);
  assert.match(canvas, /className="pointer-events-none absolute left-2\.5 top-2 z-\[1\] whitespace-nowrap text-\[11px\] leading-none text-slate-400"/);
  assert.doesNotMatch(canvas, /node\.y \+ node\.r \+ 40/);
  assert.match(canvas, /node\.peer\.profileIcon/);
  assert.match(guiPages, /localListen=\{status\.error \? null : localListenFromStatus\(status\.data\)\}/);
  assert.match(read('src/components/RelayCapacityCard.tsx'), /className=\{compact \? undefined : 'h-full'\}/);
  assert.match(read('src/api/types.ts'), /profileIcon\?: string \| null;/);
});

test('远程智能体会话工作台：设备折叠、全屏侧栏、操作菜单、向上快捷键、WebUI 凭据与 PowerShell profile 修复', () => {
  const view = read('src/views/RemoteAgentView.tsx');
  assert.match(view, /collapsedPeers/);
  assert.match(view, /aria-expanded=\{!collapsed\}/);
  assert.match(view, /remote\.collapsePeer/);
  assert.match(view, /remote\.sessionActions/);
  assert.match(view, /<TerminalViewer[\s\S]{0,400}?meta=\{/);
  // 原先顶部单独的四个按钮不再作为独立工具栏渲染，统一收进标签栏右侧菜单。
  assert.doesNotMatch(view, /disabled=\{busy \|\| status !== 'open' \|\| !writable\}\s+onClick=\{\(\) => void handleInterrupt\(\)\}/);
  // 全屏时也保留侧栏开合按钮，并让侧栏参与全屏 flex 布局。
  assert.doesNotMatch(view, /\{!fullscreen \? \([\s\S]{0,220}?remote\.collapseSidebar/);
  assert.match(view, /fullscreen\s*\?\s*'flex min-h-0 flex-1 flex-col gap-4 md:flex-row'/);
  assert.match(view, /fullscreen \? 'w-full shrink-0 overflow-y-auto md:w-\[280px\] md:max-w-\[42vw\]' : ''/);
  assert.match(view, /onActionsChange=\{handleTuiActions\}/);

  const terminal = read('src/components/TerminalViewer.tsx');
  assert.match(terminal, /meta\?: ReactNode/);
  assert.match(terminal, /bottom-full left-0 right-0/);
  assert.match(terminal, /terminal\.scLeft/);
  assert.match(terminal, /terminal\.scRight/);
  assert.match(terminal, /left: \['\\x1b\[D', '\\x1bOD'\]/);
  assert.match(terminal, /right: \['\\x1b\[C', '\\x1bOC'\]/);
  for (const locale of ['zh-CN', 'en-US']) {
    const dict = read(`src/i18n/locales/${locale}/agents.ts`);
    assert.match(dict, /'terminal\.scLeft'/);
    assert.match(dict, /'terminal\.scRight'/);
    assert.match(dict, /'remote\.collapsePeer'/);
  }

  // 5. Windows 通用 Shell 默认与旧配置迁移都必须禁用 PowerShell profile。
  const providers = read('../crates/mobihop-host/src/providers.rs');
  assert.match(providers, /"-NoProfile"\.into\(\)/);
  const harness = read('../crates/mobihop-host/src/harness.rs');
  assert.match(harness, /ensure_windows_shell_no_profile/);
  assert.match(harness, /if info\.id == "shell"[\s\S]{0,180}?ensure_windows_shell_no_profile/);

  // 4. OpenCode WebUI 需要捕获启动输出里的 server password 并透传 Authorization/Cookie。
  assert.match(harness, /"opencode" => BuiltinProfile[\s\S]{0,1400}?requires_cookie_isolation: true/);
  const capture = read('../crates/mobihop-host/src/web_capture.rs');
  assert.match(capture, /pub fn parse_server_password/);
  assert.match(capture, /pub fn attach_launch_password/);
  assert.match(capture, /PASSWORD_LINE_GRACE/);
  const remoteHost = read('../crates/mobihop-node/src/remote_host.rs');
  assert.match(remoteHost, /web_launch_paths/);
  assert.match(remoteHost, /remembered_launch_path/);
});

test('控制台细节：快速面板去页标题/顶栏刷新/插件说明，拓扑去总数并修正图层开关', () => {
  const guiApp = read('src/GuiApp.tsx');
  assert.doesNotMatch(guiApp, /<h1\b/, '快速面板不渲染页内大标题');
  const header = read('src/components/AppHeader.tsx');
  assert.match(header, /\{gui \? <ConsoleBrand \/>/, '快速面板 LOGO 旁不再带“快速面板”标签');
  assert.doesNotMatch(header, /<RefreshButton/, '快速面板顶栏不再渲染刷新按钮');
  const pluginsGui = read('src/views/gui/GuiPluginsPage.tsx');
  assert.doesNotMatch(pluginsGui, /sectionDesc/, '快速面板插件列表不再显示说明文案');

  const topo = read('src/views/MeshTopologyView.tsx');
  assert.doesNotMatch(topo, /net\.topo\.knownNodes|net\.topo\.linkCount/, '拓扑上方不再显示已知节点/链路总数');
  assert.match(topo, /disabled=\{!hasRateData\}/);
  assert.match(topo, /disabled=\{!hasRelayData\}/);
  assert.match(topo, /disabled=\{!hasAgentData\}/);
  assert.match(topo, /showRates=\{layers\.rates\}/);
  assert.match(topo, /showRelayHub=\{layers\.relayHub\}/);
  assert.match(topo, /showAgentLayer=\{layers\.agent\}/);
  for (const locale of ['zh-CN', 'en-US']) {
    const dict = read(`src/i18n/locales/${locale}/network.ts`);
    assert.doesNotMatch(dict, /'net\.topo\.(knownNodes|linkCount)'/);
    assert.match(dict, /'net\.topo\.layerRatesHint'/);
    assert.match(dict, /'net\.topo\.layerRelayHubEmpty'/);
    assert.match(dict, /'net\.topo\.layerAgentHint'/);
  }
  const canvas = read('src/components/TopologyCanvas.tsx');
  assert.match(canvas, /const hasHub = showRelayHub && relayPeers\.length > 0/);
  assert.match(canvas, /ratesVisible &&/);
  assert.match(canvas, /showAgentLayer && !isLocal && up && node\.peer\.agentPathTier/);
});
