/**
 * remoteAgent.ts 纯逻辑单测（node --experimental-strip-types，无浏览器依赖）。
 * 只测不依赖 fetch/WebSocket 的纯函数：设备分组、卡片模型、能力一致性。
 * 运行：node --experimental-strip-types src/api/remoteAgent.test.ts
 */

import { browserSessionSupport, groupByDevice, isLoopbackHostname, toCardModel, type HostSession } from './remoteAgent.ts';

function session(id: string, instanceId: string, provider: string, state: HostSession['state'] = 'running'): HostSession {
  return {
    id,
    instanceId,
    provider,
    installDir: null,
    workspace: '/work',
    interaction: 'interactive',
    state,
    pid: 42,
    createdAtMs: 100,
    updatedAtMs: 200,
    attached: 1,
    restored: false,
    cols: 120,
    rows: 32,
    lease: { controller: 'win-pc', observers: [], pending: [], expiresAtMs: null, holderRole: 'controller' },
  };
}

function assert(cond: boolean, msg: string) {
  if (!cond) throw new Error(`FAIL: ${msg}`);
}

// 设备分组：default 实例归「本机」，其它按实例 id 分组；instanceId 缺失不得凭空造设备。
const grouped = groupByDevice([
  session('default:ses-1', 'default', 'opencode'),
  session('g2:ses-2', 'g2', 'pi'),
  session('g2:ses-3', 'g2', 'deepseek-harness', 'exited'),
]);
assert(grouped.has('本机') && grouped.get('本机')!.length === 1, 'default 实例归本机');
assert(grouped.get('g2')?.length === 2, 'g2 实例含两个会话');
assert(groupByDevice([session('orphan', '', 'opencode')]).get('本机')?.length === 1, 'instanceId 缺失时归本机，不虚构设备分组');

// 卡片模型只从真实字段派生；无原生审批事件源，模型不得包含审批字段（Phase C-4/C-5）。
const card = toCardModel(session('g2:ses-2', 'g2', 'pi'));
assert(card.provider === 'pi' && card.state === 'running', '卡片保留厂商与状态');
assert(card.controller === 'win-pc', '卡片保留控制者');
assert(
  !('waitingApproval' in card)
    && JSON.stringify(Object.keys(card).sort()) === JSON.stringify(['attached', 'controller', 'id', 'provider', 'state', 'workspace']),
  '卡片字段集合固定且不含 waitingApproval（审批由节点 agent-policy.json 驱动）',
);

console.log('remoteAgentpure-logic tests: 6 passed');

// ---- ISS/W1-B1 跨域回归：Host API 403 等错误必须翻译成可行动的中文提示 ----
import { HostApiError, describeHostError, proxyForSession, type WebProxyView } from './remoteAgent.ts';

const e403 = new HostApiError('HTTP 403', 403);
assert(
  describeHostError(e403, 'terminal').includes('403') && describeHostError(e403, 'terminal').includes('租约'),
  'terminal 403 提示指向租约与重开终端',
);
assert(
  describeHostError(e403, 'web').includes('web_proxy') || describeHostError(e403, 'web').includes('反代'),
  'web 403 提示解释网关会话绑定（W1-B1 跨会话 403 契约）',
);
assert(
  describeHostError(e403, 'action').includes('申请控制'),
  'action 403 提示引导先申请控制',
);
assert(describeHostError(new HostApiError('HTTP 401', 401), 'list').includes('令牌'), '401 提示指向令牌');
assert(describeHostError(new Error('fetch failed'), 'list').includes('无法连接'), '网络错误不伪装成 HTTP 状态');
assert(describeHostError(new HostApiError('HTTP 500', 500), 'list').includes('内部错误'), '5xx 如实呈现');
assert(describeHostError(new HostApiError('boom', 404), 'action').includes('刷新'), '404 引导刷新会话列表');

// ---- WebWindow 反代归属：只认 ownerSessionId，缺失/不匹配不借用别人的入口 ----
const proxy = (id: string, ownerSessionId: string | null | undefined): WebProxyView => ({
  id,
  label: null,
  target: 'http://127.0.0.1:8080',
  port: 8080,
  pathPrefix: '/',
  createdAtMs: 1,
  requests: 0,
  bytesOut: 0,
  ownerSessionId,
});

const proxies = [proxy('px-1', 'g2:ses-2'), proxy('px-2', null), proxy('px-3', 'other:ses')];
assert(proxyForSession(proxies, 'g2:ses-2')?.id === 'px-1', '精确匹配归属会话的反代');
assert(proxyForSession(proxies, 'g2:ses-3') === null, 'ownerSessionId 不一致时不借用（避免跨会话 403）');
assert(proxyForSession(proxies, 'default:ses-1') === null, '归属缺失（旧后端）时不猜测入口');
assert(proxyForSession([], 'x') === null, '空列表返回 null');

// ---- 浏览器 Web 会话拓扑（ADR-0018）：仅浏览器与节点同机 ----
for (const h of ['127.0.0.1', 'localhost', 'app.localhost', '[::1]', '127.1.2.3']) {
  assert(isLoopbackHostname(h), `${h} 是回环`);
  assert(browserSessionSupport(h).supported, `${h} 支持浏览器会话`);
}
for (const h of ['192.168.1.5', 'node.example.com', '10.0.0.1', 'localhost.evil.com', '']) {
  const r = browserSessionSupport(h);
  assert(!r.supported && !!r.reason && r.reason.includes('远程'), `${h} 必须禁用并给出原因`);
}

// ---- Phase R-4：跨页跳转 hash 构造与解析、存活状态判定 ----
import { buildRemoteWorkspaceHash, isActiveSessionState, parseRemoteHashIntent } from './remoteAgent.ts';

const built = buildRemoteWorkspaceHash('ubuntu-dev', 'default:ses-9');
assert(built === '#remote-workspace&peer=ubuntu-dev&session=default%3Ases-9', '构造跨页直达 hash');
const parsed = parseRemoteHashIntent(built);
assert(parsed?.peer === 'ubuntu-dev' && parsed?.sessionId === 'default:ses-9', '解析 peer 与 sessionId');
assert(parseRemoteHashIntent('#remote-workspace') === null, '无参数时返回 null');
assert(parseRemoteHashIntent('#remote-workspace&peer=win-1')?.peer === 'win-1', '支持只带 peer');
assert(isActiveSessionState('running') && isActiveSessionState('suspended') && isActiveSessionState('created'), '存活态判定');
assert(!isActiveSessionState('exited') && !isActiveSessionState('terminated') && !isActiveSessionState('expired'), '终态判定');

console.log('remoteAgent pure-logic tests: all asserts passed');
