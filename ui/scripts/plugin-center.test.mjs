/**
 * 插件中心（Phase B-5）静态契约回归。
 *
 * 这些是「修好一次、很容易改回去」的安全边界，用源码文本钉死：
 * 1. 消息桥必须同时校验 `event.source` 与 `origin === 'null'`，且校验在转发之前；
 * 2. 权限审阅必须渲染 Manifest 的 `requestedPermissions`，未签名插件必须额外确认，
 *    并且不允许部分勾选（后端授权是全量或无）；
 * 3. session 续期/过期恢复路径必须存在，`host.ready` 不得在 iframe 加载时无条件发送；
 * 4. 生命周期 API 全部带 Bearer（走 client.ts 的统一注入，不自己拼 fetch）。
 *
 * 运行：node --test scripts/plugin-center.test.mjs
 */

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

const here = dirname(fileURLToPath(import.meta.url));
const uiRoot = join(here, '..');
const read = (p) => readFileSync(join(uiRoot, p), 'utf8');

const view = read('src/views/PluginCenterView.tsx');
const api = read('src/api/plugins.ts');
const client = read('src/api/client.ts');
const trustApi = read('src/api/pluginTrust.ts');
const types = read('src/api/types.ts');

test('消息桥：先校验 event.source，再校验 opaque origin "null"，最后才转发', () => {
  const sourceIdx = view.indexOf('event.source !== frame');
  const originIdx = view.indexOf("event.origin !== 'null'");
  const forwardIdx = view.indexOf('void forward(event.data, frame)');
  assert.notEqual(sourceIdx, -1, '必须校验 event.source（防同页面其它窗口伪造）');
  assert.notEqual(originIdx, -1, '必须校验 origin === "null"（sandbox 无 allow-same-origin）');
  assert.notEqual(forwardIdx, -1, '校验通过后应转发 host.call');
  assert.ok(sourceIdx < forwardIdx, 'event.source 校验必须在转发之前');
  assert.ok(originIdx < forwardIdx, 'origin 校验必须在转发之前');
  // 回包只能发给当前 iframe，不能用广播。
  assert.ok(view.includes("frame.postMessage(response, '*')"), '回包目标必须是当前 iframe 的 contentWindow');
  assert.ok(view.includes("sandbox=\"allow-scripts\""), 'iframe 只能有 allow-scripts');
  assert.ok(!/sandbox="[^"]*allow-same-origin/.test(view), '不允许给 iframe allow-same-origin');
});

test('host.ready 只在 plugin.hello 之后发送（3 秒兼容兜底）', () => {
  assert.ok(view.includes("method: 'plugin.hello'"), '加载后应先向插件发起 plugin.hello 握手');
  const loadIdx = view.indexOf('const handleLoad = () => {');
  assert.notEqual(loadIdx, -1, '应保留 iframe onLoad 处理');
  const loadBody = view.slice(loadIdx, view.indexOf('};', view.indexOf('helloTimerRef.current = setTimeout', loadIdx)) + 2);
  assert.ok(!loadBody.includes("'host.ready'"), 'onLoad 里不能直接 host.ready（必须等插件握手）');
  assert.ok(loadBody.includes('sendReady'), 'onLoad 只能安排兜底 sendReady');
  assert.ok(/HELLO_TIMEOUT_MS = 3_000/.test(view), '兜底时长应为 3 秒');
  assert.ok(view.includes("sendReady('hello', version)"), '收到 plugin.hello 后立即 ready');
  assert.ok(view.includes("sendReady('compat')"), '未实现 hello 的旧插件走兼容路径');
});

test('资源治理：客户端限流、消息上限、心跳看门狗与关闭即吊销', () => {
  // 与服务端一致：20 次/秒、突发 40。
  assert.ok(/CALL_RATE_PER_SEC = 20/.test(view), '客户端令牌桶速率须与服务端一致');
  assert.ok(/CALL_BURST = 40/.test(view), '客户端令牌桶容量须与服务端一致');
  assert.ok(view.includes('new CallBudget()'), '每个 iframe 必须新建独立预算');
  assert.ok(view.includes('budgetRef.current.tryTake()'), '超出预算的 host.call 必须被丢弃');
  assert.ok(view.includes("'host.call rate limit exceeded'"), '超限要给插件返回明确错误');

  // 单条请求 64 KiB 上限（服务端同样拒绝）。
  assert.ok(/MAX_INBOUND_BYTES = 64 \* 1024/.test(view), '单条插件消息上限应为 64 KiB');
  assert.ok(view.includes('new TextEncoder()'), '必须按真实字节数而不是字符数计量');
  assert.ok(view.includes("'request exceeds the 64 KiB limit'"), '超限请求不得转发');

  // 协议 v2 看门狗：4 秒 ping，连续 3 次无 pong 就卸载 iframe。
  assert.ok(/PING_INTERVAL_MS = 4_000/.test(view), '心跳间隔应为 4 秒');
  assert.ok(/PING_MISS_LIMIT = 3/.test(view), '连续 3 次无应答才拆');
  assert.ok(view.includes("method: 'plugin.ping'"), '必须发送 plugin.ping');
  assert.ok(view.includes('isPluginPong(event.data)'), '必须识别 plugin.pong');
  assert.ok(view.includes('setUnresponsive(true)'), '无响应必须进入卸载态');
  assert.ok(view.includes('{unresponsive ? null : ('), '无响应时必须卸载 iframe，而不是继续保留');
  assert.ok(view.includes('协议 v2'), '兼容说明必须保留（旧插件不启用看门狗）');

  // 关闭/切换面板时吊销 session，避免服务端会话槽被白占。
  assert.ok(view.includes('closePluginUiSession(plugin.id, session.session)'), '卸载时必须吊销 session');
  assert.ok(api.includes('export function closePluginUiSession'), 'API 封装必须存在');
  assert.ok(api.includes('/close`'), '必须调用 close 端点');

  // Permissions Policy 能力全部拒绝。
  assert.ok(view.includes('allow=""'), 'iframe 必须显式拒绝所有 Permissions Policy 能力');
});

test('权限审阅：渲染 requestedPermissions、未签名必须确认、不允许部分授权', () => {
  assert.ok(view.includes('plugin.requestedPermissions'), '必须渲染 Manifest 请求的权限');
  assert.ok(view.includes('requested.map('), '逐条渲染权限');
  assert.ok(view.includes('pluginPermissionInfo(key)'), '每条权限要有中文说明与风险等级');
  assert.ok(view.includes('ackUnsigned'), '未签名插件必须勾选风险确认');
  assert.ok(view.includes('const unsigned = plugin.trust !== \'signed\''), '非 signed 一律按未签名处理');
  assert.ok(view.includes('const allAllowed = requested.every'), '确认按钮要求全部勾选');
  assert.ok(view.includes('disabled={!canConfirm}'), '未满足条件时禁用确认');
  assert.ok(view.includes('MobiHop 的插件授权是全量或无'), '必须向用户解释为什么不能部分授权');
});

test('session 续期与过期恢复', () => {
  assert.ok(view.includes('renewPluginUiSession'), '应调用续期接口');
  assert.ok(/RENEW_LEAD_MS = 120_000/.test(view), '剩余 2 分钟时续期');
  assert.ok(/RENEW_TICK_MS = 30_000/.test(view), '每 30 秒检查一次');
  assert.ok(view.includes('isPluginSessionExpired'), '失效要按过期处理，而不是普通 RPC 错误');
  assert.ok(view.includes('重新打开'), '过期后必须能一键恢复');
  assert.ok(view.includes('onReopen'), '恢复路径要重新签发 session');
  assert.ok(view.includes('key={`${active.plugin.id}:${active.session.session}`}'), '新 session 必须重建 iframe');
});

test('实时刷新：订阅 plugin WS 事件并关闭失效的界面', () => {
  assert.ok(view.includes('useWebSocket'), '插件中心应订阅 WS 事件');
  assert.ok(view.includes('pluginEvents'), '使用 plugin 事件列表');
  assert.ok(view.includes('query.reload()'), '事件到达后刷新列表');
  assert.ok(view.includes("fresh.state !== 'enabled'"), '插件被停用/撤销后必须关闭界面');
});

test('生命周期 API 全部走 Bearer 注入的 client 封装', () => {
  for (const fn of ['installPlugin', 'upgradePlugin', 'enablePlugin', 'disablePlugin', 'updatePluginGrants', 'removePlugin', 'renewPluginUiSession']) {
    assert.ok(api.includes(`export function ${fn}`), `缺少 ${fn}`);
  }
  assert.ok(api.includes("from './client'"), '必须复用 client.ts（Bearer 注入）');
  assert.ok(!/\bfetch\(/.test(api), '不得自行 fetch 绕过 Token 注入');
  assert.ok(api.includes('confirm=true'), '卸载必须带 confirm=true');
  assert.ok(api.includes('contentBase64'), '上传字段名与后端契约一致');
  // 权限键必须覆盖后端 Permissions::requested_keys 的全部 19 个键。
 const keys = [
 'network.read', 'network.send', 'network.service.register', 'network.connect',
 'network.udp.hook', 'network.packet.subtypes', 'device.read', 'agent.read',
 'agent.task', 'agent.process', 'agent.pty', 'agent.session.control',
 'agent.web_proxy', 'http.loopback', 'workspace.files.read', 'workspace.files.write',
 'workspace.git', 'events.subscribe', 'gossip.meta.write', 'native.rpc',
 ];
  for (const key of keys) {
    assert.ok(api.includes(`'${key}':`), `权限说明缺少 ${key}`);
  }
});

test('上传目录：去掉用户选中的目录名并拒绝穿越路径', () => {
  assert.ok(api.includes('webkitRelativePath'), '目录选择器依赖 webkitRelativePath');
  assert.ok(api.includes('segments.shift()'), '包内路径必须相对包根目录');
  assert.ok(api.includes("path.includes('..')"), '必须拒绝 ..');
  assert.ok(api.includes("path.includes('\\\\')"), '必须拒绝反斜杠路径');
});


test('可安装页签：索引安装仍经验签与权限审阅', () => {
  assert.ok(view.includes("tPg('pg.center.tab.available'"), '插件中心必须有走 i18n 的「获取插件」页签');
  assert.ok(read('src/i18n/locales/zh-CN/pluginsGui.ts').includes("'pg.center.tab.available': '获取插件'"), 'zh-CN 的获取插件页签文案必须非空');
  assert.ok(read('src/i18n/locales/en-US/pluginsGui.ts').includes("'pg.center.tab.available': 'Get plugins'"), 'en-US 的获取插件页签文案必须完整');
  assert.ok(view.includes('fetchPluginCatalog'), '获取插件页签必须读取内置目录');
  assert.ok(view.includes('installBundledPlugin'), '内置包安装必须走专用端点');
  assert.ok(view.includes('fetchPluginIndex'), '索引读取必须走 API 封装');
  assert.ok(view.includes('installPluginFromIndex'), '安装必须走索引安装端点');
  assert.ok(view.includes('expectedPackageSha256'), '安装必须携带审阅过的包哈希');
  assert.ok(view.includes('PluginMarketPanel'), '可安装页签应有独立面板');
  assert.ok(!view.includes('enablePluginFromIndex'), '索引安装不得绕过权限审阅自动启用');
  assert.ok(api.includes('/api/v1/plugin-index'), '必须调用索引 API');
  assert.ok(api.includes('/api/v1/plugins/install-from-index'), '必须调用索引安装 API');
  assert.ok(api.includes("from './client'"), '索引请求复用 Bearer 客户端');
});
test('WS 规范化保留 plugin 事件（不再被丢弃）', () => {
  const normalize = read('src/api/ws-normalize.ts');
  assert.ok(normalize.includes("case 'plugin':"), 'plugin 事件必须被规范化');
  assert.ok(normalize.includes("pluginId: pickString(raw, 'pluginId', 'plugin_id')"), '字段按契约归一化');
  const hook = read('src/hooks/useWebSocket.ts');
  assert.ok(hook.includes("case 'plugin':"), 'hook 必须把 plugin 事件送入缓冲');
});

test('信任链：只读快照走 Bearer 客户端，页面不提供任何写入口', () => {
  assert.ok(client.includes("'/api/v1/plugins/trust'"), '信任链端点必须登记为契约端点');
  assert.match(client, /export function fetchPluginTrust\(\): Promise<PluginTrustResponse>\s*\{\s*return apiGet<PluginTrustResponse>\('\/api\/v1\/plugins\/trust'\);/);
  assert.ok(trustApi.includes("import { fetchPluginTrust } from './client'") && trustApi.includes('export { fetchPluginTrust };'), '插件信任 API 必须复用 Bearer 客户端');
  assert.ok(trustApi.includes('PluginTrustedKey') && trustApi.includes('PluginTrustResponse'), '信任 API 必须暴露快照类型');
  assert.ok(types.includes('export interface PluginTrustedKey') && types.includes('export interface PluginRevokedPackage'), '快照类型必须覆盖公钥与撤销包');
  const panel = view.slice(view.indexOf('function PluginTrustPanel()'), view.indexOf('/** 单个插件 iframe'));
  assert.ok(panel.includes('fetchPluginTrust()'), '信任面板必须读取真实快照');
  for (const mutation of ['installPlugin(', 'enablePlugin(', 'disablePlugin(', 'removePlugin(', 'trustAdd', 'trustRemove', 'apiPost', 'apiPut', 'apiDelete']) {
    assert.ok(!panel.includes(mutation), `只读信任面板不得调用 ${mutation}`);
  }
  assert.ok(view.includes("tPg('pg.center.tab.trust'"), '插件中心必须有走 i18n 的信任链页签');
  assert.ok(read('src/i18n/locales/zh-CN/pluginsGui.ts').includes("'pg.center.tab.trust': '信任链'"), 'zh-CN 的信任链页签文案必须非空');
});

test('信任链：公钥、撤销状态、时间、包哈希与复制操作完整呈现', () => {
  for (const field of ['key.keyId', 'key.publicKey', 'key.name', 'key.addedAtMs', 'key.revoked', 'key.revokedAtMs']) {
    assert.ok(view.includes(field), `可信公钥字段缺少 ${field}`);
  }
  for (const field of ['entry.packageHash', 'entry.reason', 'entry.revokedAtMs']) {
    assert.ok(view.includes(field), `撤销包字段缺少 ${field}`);
  }
  assert.ok(view.includes('aria-expanded={expanded.has(key.keyId)}'), '公钥展开必须暴露 aria-expanded');
  assert.ok(view.includes('copyTrustText(key.publicKey, setCopyError)') && view.includes('copyTrustText(entry.packageHash, setCopyError)'), '公钥和撤销哈希都应可复制');
  assert.ok(view.includes('navigator.clipboard.writeText(value)'), '复制必须经过剪贴板 API');
  assert.ok(view.includes('!navigator.clipboard?.writeText'), '剪贴板 API 缺失时必须安全降级，不能抛同步异常');
  assert.ok(view.includes('复制失败；请检查浏览器剪贴板权限后手动选择文本复制。'), '剪贴板拒绝必须给出可行动错误');
  assert.ok(view.includes('mobihop plugin trust …'), '必须引导用户使用 CLI 管理信任');
});


test('插件配置：WebUI 四类控件与 GUI 仅 enum，均走同一 Bearer 端点', () => {
  const dialog = read('src/components/PluginConfigDialog.tsx');
  const guiConfig = read('src/views/gui/GuiPluginConfig.tsx');
  assert.ok(client.includes('/api/v1/plugins/${encodeURIComponent(pluginId)}/config'), '配置端点必须对插件 id 编码');
  assert.ok(/export function fetchPluginConfig/.test(client) && /export function updatePluginConfig/.test(client), '配置读取/写入必须有统一封装');
  assert.ok(/apiPut<PluginConfigSnapshot>/.test(client), '写入必须走带 Bearer 的 apiPut');
  assert.ok(types.includes('hasConfig: boolean') && types.includes('PluginConfigSnapshot'), '列表必须暴露 hasConfig，类型必须覆盖配置快照');
  assert.match(
    view,
    /plugin\.hasConfig\s*&&\s*plugin\.state !== 'revoked'\s*&&\s*plugin\.id !== 'com\.mobihop\.remote-desktop'/,
    '只有声明配置且未撤销的插件才显示配置按钮；远程桌面插件只保留插件设置页单一入口'
  );
  for (const kind of ["'enum'", "'boolean'", "'string'", "'number'"]) {
    assert.ok(dialog.includes(`item.type === ${kind}`), `WebUI 配置编辑器缺少 ${kind} 控件`);
  }
  assert.ok(dialog.includes('buildPluginConfigValues(snapshot, draft)'), '保存时必须提交完整有效值包（含隐藏项当前值）');
  assert.ok(dialog.includes('if (!item.hidden) continue'), '隐藏配置项保存时必须沿用当前值，不能被默认值覆盖');
  assert.ok(read('src/api/capabilities.ts').includes("'plugin.config': feature("), '能力目录必须声明 plugin.config');
  assert.ok(dialog.includes('snapshot.warnings.length > 0'), '配置 schema 漂移必须显式提示');
  assert.ok(dialog.includes('保存失败：'), '写入失败必须保留后端原文');
  assert.ok(dialog.includes('disabled={!snapshot || !dirty || saving || loading}'), '未改动或保存中不得重复提交');
  assert.ok(guiConfig.includes("item.type === 'enum'"), 'GUI 快速设置只允许 enum');
  assert.ok(!guiConfig.includes("item.type === 'boolean'") && !guiConfig.includes("item.type === 'number'") && !guiConfig.includes("item.type === 'string'"), 'GUI 不得展示专业/自由文本配置');
  assert.ok(
    guiConfig.includes('if (!item.hidden && item.key in snapshot.values)') &&
      guiConfig.includes('nextValues[key] = value') &&
      guiConfig.includes('updatePluginConfig(plugin.id, nextValues)'),
    'GUI 保存必须提交全部可见项的有效值并覆盖本次改动项，避免只发改动项导致其他可见项回退默认值'
  );
  assert.ok(!guiConfig.includes('...snapshot.values'), 'GUI 不得回写快照里的 hidden 旧值，隐藏项由后端保留磁盘当前值');
  assert.ok(guiConfig.includes('保存失败：') && guiConfig.includes('配置读取失败：'), 'GUI 必须区分读取失败与保存失败');
  assert.ok(!/secret|password|token/i.test(dialog + guiConfig), '配置界面不得出现密钥/口令字段');
});

test('信任链：未接入、空库、读取失败三种状态不可混淆', () => {
  assert.ok(view.includes('信任链读取失败'), '读取失败必须有独立错误态');
  assert.ok(view.includes('这不是“空信任库”'), '读取失败不得伪装为空库');
  assert.ok(view.includes('控制面未接入插件信任库'), '未接入必须有独立说明');
  assert.ok(view.includes('可信库为空，尚未信任任何公钥'), '空库必须明确说明');
  assert.ok(view.indexOf('trust.error') < view.indexOf('!trust.data?.storeAvailable'), '错误判断必须先于未接入与空库判断');
  const mock = read('src/mock/handler.ts');
  assert.ok(mock.includes("case 'GET /api/v1/plugins/trust'"), 'Mock 必须覆盖只读端点');
  assert.ok(mock.includes('不会伪造可信公钥或撤销记录'), 'Mock 不得伪造信任记录');
});

test('Phase 2：运行健康徽章与快速面板开关语义', () => {
  assert.ok(types.includes('runtimeState') && types.includes('platformSupported') && types.includes('entrypointPresent'), '类型必须暴露运行健康/平台/入口字段');
  assert.ok(view.includes('HEALTH_LABEL') && view.includes('plugin.runtimeState'), 'WebUI 必须渲染运行健康徽章');
  assert.ok(view.includes('data-plugin-health'), '健康徽章必须可定位');
  const gui = read('src/views/gui/GuiPluginsPage.tsx');
  assert.ok(gui.includes('canToggleHere') && gui.includes('grantedCovers'), 'GUI 必须按签名+已持有权限判定能否本地启停');
  assert.ok(gui.includes("plugin.trust === 'signed'"), 'GUI 本地启用必须要求已签名');
  assert.ok(gui.includes('去完整控制台授权'), '不满足条件时 GUI 必须引导到完整控制台');
  assert.ok(!/allowUnsigned\s*:\s*true/.test(gui), 'GUI 不得携带 allowUnsigned 绕过确认');
});

test('Phase 3：详情/回滚/撤销/收敛/审计 API 与页面治理', () => {
  for (const fn of ['fetchPluginDetail', 'rollbackPlugin', 'revokePlugin', 'enforcePlugins', 'fetchPluginAudit']) {
    assert.ok(api.includes(`export function ${fn}`), `缺少 ${fn} API 封装`);
  }
  assert.ok(api.includes('/rollback') && api.includes('/revoke') && api.includes('/enforce') && api.includes('/audit'), '治理端点必须登记');
  assert.ok(api.includes('{ confirm: true }'), '回滚/撤销必须带 confirm');
  assert.ok(view.includes('PluginDetailDrawer'), '必须有详情抽屉');
  assert.ok(view.includes('版本历史') && view.includes('审计时间线'), '详情必须含历史与审计');
  assert.ok(view.includes('filteredPlugins'), '列表必须支持搜索/筛选');
  assert.ok(view.includes('按信任库收敛'), '信任链页签必须有收敛入口');
  assert.ok(types.includes('PluginDetailResponse') && types.includes('PluginAuditResponse'), '类型必须覆盖详情/审计');
});

test('A1：内置目录含三个官方插件（file-transfer / remote-desktop / relay-deploy）；remote-agent 已并入核心并删除', () => {
  const staging = read('../tools/stage-bundled-plugins.ps1');
  assert.ok(staging.includes('com.mobihop.file-transfer') && staging.includes('com.mobihop.remote-desktop'), 'staging 必须包含两个分发插件');
  assert.ok(staging.includes('com.mobihop.relay-deploy'), 'staging 必须包含中继部署插件（Phase 3）');
  assert.ok(!/Stage-Plugin[^\n]*remote-agent/.test(staging), 'staging 不得把 remote-agent 列入内置目录');
  const mock = read('src/mock/handler.ts');
  assert.ok(!mock.includes('com.mobihop.remote-agent'), 'Mock 内置目录不得含 remote-agent');
  // 插件已删除：页面与 Mock 不得再声称它存在或可安装。
  assert.ok(!view.includes('com.mobihop.remote-agent'), '插件中心不得再引用已删除的 remote-agent');
  assert.ok(!view.includes('/api/v1/host/*'), '插件中心不再展示“远程智能体会话页由核心提供”的旧文案');
});

test('内置官方包：展示签名指纹并自动校验签名（无需手动 trust add）；第三方索引仍引导 CLI trust add', () => {
  assert.ok(view.includes('pg.market.firstInstallBefore'), '内置卡片必须展示签名指纹说明');
  assert.ok(view.includes('pg.market.firstInstallMid'), '内置卡片必须说明自动校验签名');
  assert.ok(!view.includes('首装请核对签名指纹'), '内置卡片不再要求首装手动 trust add');
  assert.ok(!view.includes('mobihop plugin trust add'), '内置卡片不再内嵌手动 trust add 命令');
  assert.ok(view.includes('entry.signatureKeyId'), '必须渲染签名公钥指纹');
  const staging = read('../tools/stage-bundled-plugins.ps1');
  assert.ok(staging.includes('SigningKey') && staging.includes('plugin sign'), 'staging 必须支持可选签名');
  const releaseCheck = read('../tools/release-check.sh');
  assert.ok(releaseCheck.includes('内置插件目录'), 'release-check 必须校验内置目录');
  assert.ok(!releaseCheck.includes('com.mobihop.remote-agent'), 'release-check 不得再引用已删除的插件');
});

test('「开机加载」开关只在权限弹窗里，插件卡片按钮行不再出现独立控件', () => {
  const dialogStart = view.indexOf('function PermissionReviewDialog');
  const dialogEnd = view.indexOf('function DirectoryInput', dialogStart);
  assert.notEqual(dialogStart, -1);
  assert.ok(dialogEnd > dialogStart);
  const dialog = view.slice(dialogStart, dialogEnd);
  // 只有声明 boot_load 的插件才显示，且只在已启用（grants 模式）时可选。
  assert.ok(dialog.includes('bootLoadConfigurable'), '权限弹窗必须按 manifest 声明显示开机加载项');
  assert.ok(dialog.includes("mode === 'grants'"), '开机加载只在已启用插件的权限弹窗里可调');
  assert.ok(dialog.includes('开机加载'), '权限弹窗必须有开机加载开关');
  assert.ok(!dialog.includes('role="switch"'), '开机加载是普通复选框，不得套用全局 switch 尺寸');
  assert.ok(dialog.includes('bootLoad: bootLoadConfigurable ? bootLoad : undefined'), '开关值随授权一起提交');
  assert.ok(view.includes('updatePluginGrants(review.plugin.id, grants, allowUnsigned)'), 'grants 保存必须透传未签名确认');
  assert.ok(api.includes('{ grants, allowUnsigned }'), 'grants API 必须发送 allowUnsigned，避免已启用未签名插件保存授权时被拒');

  // 卡片按钮行（列表 li 渲染区）不得再出现独立开关，避免和其它小按钮样式打架。
  const cardStart = view.indexOf('data-plugin-id={plugin.id}');
  const cardEnd = view.indexOf('</li>', cardStart);
  assert.notEqual(cardStart, -1);
  assert.ok(cardEnd > cardStart);
  const card = view.slice(cardStart, cardEnd);
  assert.ok(!card.includes('role="switch"'), '插件卡片不得再渲染开机加载开关');
});

test('H-3：host.open.url 仅允许本机回环应用页，并优先桌面独立窗口', () => {
  assert.ok(view.includes("'host.open.url'"), '必须处理 host.open.url 开窗请求');
  assert.ok(view.includes('validLoopbackAppUrl'), '必须校验回环应用页地址');
  assert.ok(view.includes("openUrlWindowNative(url, title)"), '桌面端必须走独立窗口命令');
  assert.ok(view.includes('invalid loopback app url'), '非法地址必须拒绝');
  assert.ok(view.includes('/browser'), '必须允许 /browser 路径');
  // 只接受 127.0.0.1 与十六进制 token；不得允许任意外部 URL 或额外查询参数。
  const fnStart = view.indexOf('function validLoopbackAppUrl');
  assert.notEqual(fnStart, -1);
  const fnBody = view.slice(fnStart, fnStart + 600);
  assert.ok(fnBody.includes('^http:\\/\\/127\\.0\\.0\\.1:'), '只允许 127.0.0.1');
  assert.ok(fnBody.includes('(browser)?'), '只允许根路径或 /browser');
  assert.ok(fnBody.includes('token=') && fnBody.includes('{16,128}'), 'token 必须限制为十六进制并限定长度');
  assert.ok(view.includes('openUrlWindowNative'), 'shell.ts 必须暴露原生独立窗入口');
  const shell = read('src/desktop/shell.ts');
  assert.ok(shell.includes('mh_open_url_window'), 'shell.ts 必须调用 mh_open_url_window 命令');
  // 桌面壳后端同口径校验。
  const rd = read('../crates/mhop-desktop/src/rd_window.rs');
  assert.ok(rd.includes('validate_loopback_app_url') && rd.includes('mh_open_url_window'), '桌面壳必须校验并注册独立窗口命令');
});

test('升级后回到未启用：打开界面不得静默无反应，改为先审阅权限再启用并打开', () => {
  // 后端 upgrade 会重置授权并把状态置为 installed（安全边界，不能改成自动继承授权）。
  assert.ok(view.includes("pendingOpenId"), '需要记住「启用并打开」的意图，启用成功后继续打开');
  assert.ok(view.includes("'启用并打开'"), '未启用插件的主按钮应明确提示先启用');
  assert.ok(view.includes("plugin.state !== 'enabled' && plugin.state !== 'revoked'"), '未启用插件不应被直接禁用导致点击无反应');
  assert.ok(view.includes('升级会重置原有授权并回到未启用'), '升级完成提示要说明授权已重置');
  assert.ok(view.includes('scrollIntoView'), '内嵌面板打开后应滚入可视区，避免列表下方看起来没有反应');
});

test('Phase 3：中继配置应用必须经宿主原生二次确认并走 Core 唯一写路径', () => {
  // 服务端对 relay.*.apply 一律拒绝，必须由宿主 UI 弹确认框后调用 Core 写路径。
  assert.ok(view.includes('relay.endpoint.apply'), '必须处理 relay.endpoint.apply');
  assert.ok(view.includes('relay.edge_ip.apply'), '必须处理 relay.edge_ip.apply');
  assert.ok(view.includes('useConfirm'), '必须使用宿主原生确认框');
  assert.ok(view.includes('applyRelayEndpoint'), '到达点写入必须走 Core 的 apply 端点');
  const clientTs = read('src/api/client.ts');
  assert.ok(view.includes('applyRelayEdgeIp') && clientTs.includes('/api/v1/relay/edge-ips/apply'), '固定连接 IP 写入必须走 Core 窄写端点（目标域/端口双层校验）');
  assert.ok(view.includes('checkRelayEdgeIpTargetMatch'), '固定连接 IP 应用前必须做 Host 侧目标一致性预检');
  assert.ok(view.includes('plugin.grantedPermissions.includes(\'relay.apply\')'), '必须按已授予的 relay.apply 权限把关');
  assert.ok(view.includes('用户取消了中继配置写入'), '取消确认时不得写入');
  // 服务端拒绝（单写原则）。
  const rpc = read('../crates/mhop-rpc/src/plugin_ui.rs');
  assert.ok(rpc.includes('"relay.endpoint.apply" | "relay.edge_ip.apply" =>'), '服务端必须识别这两个 API');
  assert.ok(rpc.includes('relay.apply must be confirmed by the host UI'), '服务端必须明确拒绝并要求宿主确认');
  // 新权限必须在 UI 权限说明表里有中文标签与风险说明。
  assert.ok(api.includes("'native.data_dir':"), '权限说明必须覆盖 native.data_dir');
  assert.ok(api.includes("'relay.apply':"), '权限说明必须覆盖 relay.apply');
  assert.ok(api.includes('应用中继配置'), 'relay.apply 必须有中文说明');
});

test('插件市场（Phase 3）：双语市场模块、npm 预览先行与严格签名无旁路', () => {
  assert.ok(types.includes("'official' | 'third-party' | 'local' | 'npm'"), 'PluginOrigin 必须包含 npm');
  assert.ok(types.includes('PluginNpmPreview') && types.includes('PluginNpmInstallRequest'), 'npm 预览/安装类型必须登记');
  assert.ok(api.includes('/api/v1/plugins/npm/resolve'), '必须调用 npm resolve API');
  assert.ok(api.includes('/api/v1/plugins/install-from-npm'), '必须调用 npm 安装 API');
  assert.ok(api.includes('export function resolveNpmPlugin'), '必须暴露 resolveNpmPlugin');
  assert.ok(api.includes('export function installPluginFromNpm'), '必须暴露 installPluginFromNpm');
  assert.ok(api.includes('new URLSearchParams({ spec })'), 'spec 必须 URL 编码进查询串');
  const market = view.slice(view.indexOf('function PluginMarketPanel'), view.indexOf('/** Phase 3：插件详情抽屉'));
  assert.ok(market.includes('resolveNpmPlugin'), '市场面板必须解析 npm 预览');
  assert.ok(market.includes('installPluginFromNpm'), '市场面板必须走 npm 安装端点');
  assert.ok(market.includes('expectedIntegrity: current.integrity'), 'npm 安装必须携带预览时的 integrity 防 TOCTOU');
  assert.ok(market.includes('expectedPackageSha256: entry.packageSha256'), 'bundle 索引安装必须携带包哈希');
  assert.ok(market.includes('preview.trust === \'signed\''), '只有已签名且受信任的 npm 预览允许安装');
  assert.ok(market.includes('preview.signatureKeyId'), '预览必须展示签名公钥指纹');
  assert.ok(market.includes('npmTrustGuidance'), '未信任公钥必须引导用 CLI trust add');
  assert.ok(market.includes('marketQuery') && market.includes('marketCategory') && market.includes('marketSource'), '市场必须支持搜索与分类/来源筛选');
  assert.ok(market.includes('descriptionI18n'), '市场必须按当前语言选择本地化描述');
  assert.ok(view.includes('raw.githubusercontent.com/xmwengxing/mobihop-plugins/main/index.json'), '默认官方市场索引地址必须与后端一致');
  assert.ok(market.includes('useConfirm'), '安装前必须弹宿主确认框');
  for (const forbidden of ['trustAdd', 'trustRemove', 'apiPost', 'allowUnsigned', 'http://']) {
    assert.ok(!market.includes(forbidden), `市场面板不得包含 ${forbidden}（信任写入口只限 CLI / 不允许未签名旁路）`);
  }
  assert.ok(view.includes('npm: \'pg.origin.npm\''), '来源标签必须覆盖 npm');
  const zh = read('src/i18n/locales/zh-CN/pluginsGui.ts');
  const en = read('src/i18n/locales/en-US/pluginsGui.ts');
  for (const key of ["'pg.market.npmTitle'", "'pg.market.marketTitle'", "'pg.origin.npm'", "'pg.market.cat.security'"]) {
    assert.ok(zh.includes(key) && en.includes(key), `双语字典缺少 ${key}`);
  }
});

test('Phase 4：relay-deploy 非只读/计划执行由宿主确认 + 服务端单次票据授权，iframe 无法自批', () => {
  const client = read('src/api/client.ts');
  const appJs = read('../plugins/relay-deploy/plugin/ui/app.js');
  const rpc = read('../crates/mhop-rpc/src/plugin_ui.rs');
  assert.ok(view.includes('mintRelayApproval'), '宿主必须调用 Bearer 审批票据铸造接口');
  assert.ok(view.includes('handleRelayNativeCall'), '必须注册 native.call 宿主处理函数');
  assert.ok(view.includes('classifyRelayNativeCall'), '必须走纯函数分类器（fail-closed）');
  assert.ok(view.includes('plan_get'), '计划确认必须拉取服务端权威 plan_get 摘要');
  assert.ok(view.includes('plan_discard'), '用户取消时必须作废计划');
  const relayClassify = read('src/views/relayApproval.ts');
  assert.ok(relayClassify.includes('export function relayJobRequiresApproval'), '非只读判定集中在 relayApproval.ts');
  assert.ok(relayClassify.includes('delete args.approvalId'), '分类器必须剥离 iframe 自填的 approvalId');
  assert.ok(client.includes('/api/v1/relay-deploy/approvals'), 'client.ts 必须封装 approvals 铸造端点');
  assert.ok(client.includes('/api/v1/relay-deploy/secrets/reveal'), 'client.ts 必须封装宿主 secrets/reveal 端点');
  assert.ok(rpc.includes('relay_job_requires_approval(kind)'), '服务端 /ui/rpc 必须独立强制票据');
  assert.ok(rpc.includes('-32006'), '服务端缺少票据必须返回 -32006');
  assert.ok(appJs.includes('async function runPlanFlow(') && appJs.includes('nativeCall("cf_plan"'), 'app.js 必须走 cf_plan -> plan_execute 计划流');
  assert.ok(!appJs.includes('runJob("cf_deploy"'), '部署不得绕过计划确认直接 runJob');
  assert.ok(!appJs.includes('if (!(await askConfirm("确认把 Worker'), '回滚不得弹两次确认框');
});

test('Phase 5：边缘优选按目标分区、relay.edge_config.get 窄读与跨域双层拦截', () => {
  const clientTs = read('src/api/client.ts');
  const typesTs = read('src/api/types.ts');
  const appJs = read('../plugins/relay-deploy/plugin/ui/app.js');
  const indexHtml = read('../plugins/relay-deploy/plugin/ui/index.html');
  const rpc = read('../crates/mhop-rpc/src/plugin_ui.rs');
  const serverRs = read('../crates/mhop-rpc/src/server.rs');
  assert.ok(rpc.includes('"relay.edge_config.get"') && rpc.includes('safe_edge_config_view'), '服务端必须提供脱敏窄读 relay.edge_config.get');
  assert.ok(serverRs.includes('/api/v1/relay/edge-ips/apply') && serverRs.includes('不能直接套到当前'), 'Core 必须实现并校验 /api/v1/relay/edge-ips/apply');
  assert.ok(clientTs.includes('applyRelayEdgeIp') && clientTs.includes('/api/v1/relay/edge-ips/apply'), 'client.ts 必须封装固定 IP 窄写端点');
  assert.ok(typesTs.includes('steadyMiBPerSec') && typesTs.includes('operator?:'), '类型必须明确 MiB/s 与运营商字段');
  assert.ok(appJs.includes('relay.edge_config.get') && appJs.includes('relay.edge_ip.apply'), '插件 UI 必须用 relay.edge_config.get 预填目标并走宿主 relay.edge_ip.apply');
  assert.ok(appJs.includes('entry.steadyMiBPerSec') && appJs.includes('targetDomain: entry.targetDomain'), '渲染与应用必须按 targetDomain / MiB/s 分区字段');
  assert.ok(appJs.includes('recommended') && indexHtml.includes('btn-edge-sources-quick'), '默认少源推荐与快速优选源按钮必须存在');
  assert.ok(indexHtml.includes('MiB/s') && !indexHtml.includes('88 源'), '表头必须标 MiB/s 且不再硬编码 88 源文案');
  assert.ok(indexHtml.includes('公网 IP'), '必须展示外部源可见公网 IP 的隐私提示');
});

test('Phase 6：surface 注入、GUI 只读边界、宿主顶层秘密 Modal（秘密不回传 iframe）与撤销语义', () => {
  const guiPage = read('src/views/gui/GuiPluginsPage.tsx');
  const winView = read('src/views/PluginWindowView.tsx');
  const clientTs = read('src/api/client.ts');
  const appJs = read('../plugins/relay-deploy/plugin/ui/app.js');
  const indexHtml = read('../plugins/relay-deploy/plugin/ui/index.html');
  const logicJs = read('../plugins/relay-deploy/plugin/ui/logic.js');
  const styleCss = read('../plugins/relay-deploy/plugin/ui/style.css');
  const pgScript = read('../tools/phase-gate.ps1');
  const gateScript = read('../tools/gate.ps1');
  const linStage = read('../plugins/relay-deploy/scripts/stage-package-linux.sh');
  const macStage = read('../plugins/relay-deploy/scripts/stage-package-macos.sh');

  assert.ok(guiPage.includes('surface="gui"'), 'GUI 插件页必须传 surface="gui"');
  assert.ok(winView.includes('surface="standalone"'), '独立宿主窗必须传 surface="standalone"');
  assert.ok(view.includes('protocolVersion, surface }'), 'host.ready 必须携带 surface');
  assert.ok(view.includes("'host.open.webui'") && view.includes('validRelayWebuiPage') && view.includes("openShellWindow('full', page)"), '必须支持校验后的 host.open.webui 跳转');

  for (const apiName of ['relay.secret.reveal', 'relay.monitor.export', 'relay.operation.run', 'relay.endpoint.undo']) {
    assert.ok(view.includes(`'${apiName}'`), `宿主必须处理 ${apiName}`);
  }
  assert.ok(clientTs.includes('revealRelaySecret') && clientTs.includes('exportRelayMonitorHandle'), 'client.ts 必须封装 Bearer 揭示与导出');

  // 秘密绝不通过 postMessage 传回 iframe：逐段检查 handleRelayExtraHostApi 中所有 postMessage 语句不含秘密字段。
  const extraStart = view.indexOf('const handleRelayExtraHostApi = useCallback(');
  const extraEnd = view.indexOf('/** 发送 `host.ready`', extraStart);
  assert.ok(extraStart > 0 && extraEnd > extraStart, '必须定位 handleRelayExtraHostApi');
  const slice = view.slice(extraStart, extraEnd);
  for (const seg of slice.split('frame.postMessage').slice(1)) {
    const stmt = seg.slice(0, seg.indexOf(');') + 2);
    assert.ok(!stmt.includes('data.secret') && !stmt.includes('rows') && !stmt.includes('secret:'), `postMessage 不得携带秘密：${stmt}`);
  }
  assert.ok(slice.includes('result: { shown: true'), '秘密揭示只向 iframe 回执 shown');

  // 撤销只恢复非秘密快照并保留 monitoring_token。
  assert.ok(view.includes('buildRelayUndoSnapshot') && view.includes("draft.monitoringToken = ''") && view.includes('monitoringTokenKept'), '撤销快照不含秘密并保留 monitor token');
  assert.ok(view.includes('buildEndpointApplyConfirmCopy'), '到达点确认必须明确替换 WSS / 追加中继文案');

  // 插件 iframe UI 与 logic.js 分层。
  assert.ok(indexHtml.includes('./logic.js') && indexHtml.includes('./style.css'), 'index.html 必须加载 logic.js 与 style.css');
  assert.ok(appJs.includes('job_batch_status') && appJs.includes('job_cancel') && appJs.includes('job_list'), '批量轮询/取消/重进接管必须存在');
  assert.ok(appJs.includes('webuiRoot.remove()') && appJs.includes('guiRoot.remove()'), 'GUI 与 WebUI 必须按 surface 移除另一面 DOM');
  assert.ok(appJs.includes('host.locale') && appJs.includes('host.theme') && appJs.includes('redactForDiagnostics'), '必须响应宿主语言/主题并脱敏诊断');
  assert.ok(logicJs.includes('module.exports = api') && logicJs.includes('computeBackoffDelay') && logicJs.includes('redactForDiagnostics'), 'logic.js 必须同时导出 CommonJS 与纯函数');
  assert.ok(styleCss.includes('[data-theme="light"]') && styleCss.includes('min-height: 40px') && styleCss.includes('tabular-nums'), 'style.css 必须含浅色主题、40px 触控与等宽数字');
  assert.ok(!appJs.includes('window.confirm('), 'iframe 无 allow-modals 不得调用 window.confirm');

  // 门禁与打包覆盖 logic.js。
  assert.ok(pgScript.includes('relay-deploy ui logic') && pgScript.includes('logic.test.cjs'), 'phase-gate.ps1 必须运行 logic.test.cjs');
  assert.ok(gateScript.includes('relay-deploy ui logic') && gateScript.includes('logic.test.cjs'), 'gate.ps1 必须运行 logic.test.cjs');
  assert.ok(linStage.includes('cp -R "$ROOT/plugin/ui/."') && macStage.includes('cp -R "$ROOT/plugin/ui/."'), 'Linux/macOS 打包必须复制整个 ui 目录以包含 logic.js/style.css');
});

test('三个内置插件界面统一响应 host.theme 并提供同色系浅色主题', () => {
  const relayCss = read('../plugins/relay-deploy/plugin/ui/style.css');
  const relayJs = read('../plugins/relay-deploy/plugin/ui/app.js');
  const rdHtml = read('../plugins/remote-desktop/plugin/ui/index.html');
  const rdJs = read('../plugins/remote-desktop/plugin/ui/app.js');
  const ftHtml = read('../plugins/file-transfer/plugin/ui/index.html');
  const ftJs = read('../plugins/file-transfer/plugin/ui/app.js');
  const ftPanel = read('../plugins/file-transfer/companion/assets/index.html');

  for (const [name, css, selector] of [
    ['relay-deploy', relayCss, '[data-theme="light"]'],
    ['remote-desktop', rdHtml, '[data-mhop-theme="light"]'],
    ['file-transfer', ftHtml, '[data-mhop-theme="light"]'],
    ['file-transfer panel', ftPanel, '[data-mhop-theme="light"]'],
  ]) {
    assert.ok(css.includes(selector), `${name} 必须提供浅色主题选择器`);
    assert.ok(css.includes('#f4f6fa') && css.includes('#0f172a') && css.includes('#cbd5e1') && css.includes('#0e7490'), `${name} 浅色主题色板应与宿主统一`);
  }
  assert.ok(relayJs.includes('host.theme') && relayJs.includes('dataset.mhopTheme'), 'relay-deploy 必须响应 host.theme 并写入统一主题属性');
  assert.ok(rdJs.includes('host.theme') && rdJs.includes('dataset.mhopTheme'), 'remote-desktop 必须响应 host.theme 并写入统一主题属性');
  assert.ok(ftJs.includes('host.theme') && ftJs.includes('dataset.mhopTheme') && ftJs.includes('searchParams.set("theme"'), 'file-transfer 入口必须响应 host.theme 并把主题带入面板 URL');
  assert.ok(ftPanel.includes('mhop.panelTheme') && ftPanel.includes('dataset.mhopTheme') && ftPanel.includes('host.theme') === false, 'file-transfer 面板必须读取主题参数并记住主题');
});
