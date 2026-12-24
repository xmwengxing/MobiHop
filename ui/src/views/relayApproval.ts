/**
 * Phase 4：`com.mobihop.relay-deploy` iframe `native.call` 的宿主侧分类与参数清洗（纯函数）。
 *
 * 安全边界：
 * - iframe 永远无法直接调用宿主专用工具（`secret_reveal` / `monitor_export_handle`）或生命周期 `shutdown`；
 * - iframe 传入的任何 `approvalId` 都会被剥离（只有宿主原生确认后经 Bearer 端点铸造的票据才合法）；
 * - 非只读 `job_start` 与 `plan_execute` 必须先在宿主弹一次原生确认，再铸造单次票据回传 `/ui/rpc`；
 * - 与服务端 `crates/mhop-rpc/src/relay_jobs.rs` 的 `READ_ONLY_JOB_KINDS` 严格一致。
 */

export const RELAY_PLUGIN_ID = 'com.mobihop.relay-deploy';

export const RELAY_READ_ONLY_JOB_KINDS: readonly string[] = [
  'cf_instances',
  'cf_accounts_list',
  'registry_list',
  'edge_sources',
  'edge_get',
  'parse_output',
  'self_hosted_prepare',
];

export function relayJobRequiresApproval(kind: string): boolean {
  return !RELAY_READ_ONLY_JOB_KINDS.includes(kind);
}

const RELAY_FORWARD_TOOLS = new Set([
  'job_status',
  'job_batch_status',
  'job_cancel',
  'job_list',
  'cf_plan',
  'plan_get',
  'plan_discard',
  'deployment_runs',
]);

const RELAY_HOST_ONLY_TOOLS = new Set(['secret_reveal', 'monitor_export_handle', 'shutdown']);

export type RelayNativeAction =
  | { action: 'forward'; tool: string; arguments: Record<string, unknown> }
  | { action: 'job'; tool: 'job_start'; kind: string; arguments: Record<string, unknown> }
  | { action: 'plan'; planId: string; arguments: { kind: 'plan_execute'; payload: { planId: string } } }
  | { action: 'deny'; reason: string };

function asRecord(value: unknown): Record<string, unknown> {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return { ...(value as Record<string, unknown>) };
  }
  return {};
}

/**
 * 判定 iframe 的一次 `native.call` 在宿主 UI 中如何处理。
 * 任何分支返回的 `arguments` 都不包含 `approvalId`。
 */
export function classifyRelayNativeCall(tool: string, rawArguments: unknown): RelayNativeAction {
  const args = asRecord(rawArguments);
  delete args.approvalId;

  if (RELAY_HOST_ONLY_TOOLS.has(tool)) {
    return { action: 'deny', reason: `host_only_or_lifecycle_tool: ${tool}` };
  }

  if (tool === 'plan_execute') {
    const planId = typeof args.planId === 'string' ? args.planId.trim() : '';
    if (!planId) return { action: 'deny', reason: 'plan_execute 缺少 planId' };
    return {
      action: 'plan',
      planId,
      arguments: { kind: 'plan_execute', payload: { planId } },
    };
  }

  if (tool === 'job_start') {
    const kind = typeof args.kind === 'string' ? args.kind.trim() : '';
    if (kind === 'plan_execute') {
      const payload = asRecord(args.payload);
      const planId = typeof payload.planId === 'string' ? payload.planId.trim() : '';
      if (!planId) return { action: 'deny', reason: 'plan_execute 作业缺少 planId' };
      return {
        action: 'plan',
        planId,
        arguments: { kind: 'plan_execute', payload: { planId } },
      };
    }
    if (!kind) {
      return { action: 'deny', reason: 'job_start 缺少 kind' };
    }
    if (relayJobRequiresApproval(kind)) {
      return { action: 'job', tool: 'job_start', kind, arguments: args };
    }
    return { action: 'forward', tool: 'job_start', arguments: args };
  }

  if (RELAY_FORWARD_TOOLS.has(tool)) {
    return { action: 'forward', tool, arguments: args };
  }

  // 未识别的工具一律 fail-closed（服务端 `/ui/rpc` 与铸造白名单同样拒绝）。
  return { action: 'deny', reason: `unknown native tool for relay-deploy: ${tool || '(empty)'}` };
}

export function parseEdgeTargetUrl(
  raw: string | null | undefined,
): { domain: string; port: number } | null {
  if (!raw || typeof raw !== 'string') return null;
  let s = raw.trim().toLowerCase();
  if (!s) return null;
  s = s.replace(/^(wss|ws|https|http):\/\//, '').split('/')[0];
  if (!s) return null;
  let domain = s;
  let port = 443;
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    if (close < 0) return null;
    domain = s.slice(1, close);
    const rest = s.slice(close + 1);
    if (rest.startsWith(':')) port = Number(rest.slice(1)) || 443;
  } else if (s.includes(':')) {
    const parts = s.split(':');
    domain = parts[0];
    port = Number(parts[1]) || 443;
  }
  domain = domain.trim().replace(/\.$/, '');
  if (!domain || port < 1 || port > 65535) return null;
  return { domain, port };
}

export interface RelayEdgeIpTargetCheck {
  matches: boolean;
  mode: string;
  targetDomain: string;
  targetPort: number;
  currentDomain?: string;
  currentPort?: number;
}

/**
 * Host 侧预检：`relay.edge_ip.apply` 的验证目标 `(targetDomain, port)` 是否与当前 custom 边缘一致。
 * 不一致时不直接写入（由宿主给用户「先切目标域名再应用」的显式确认流程）。
 */
export function checkRelayEdgeIpTargetMatch(
  requestedDomain: string,
  requestedPort: number,
  cfgEdgeMode: string | null | undefined,
  cfgEdgeUrl: string | null | undefined,
): RelayEdgeIpTargetCheck {
  const targetDomain = (requestedDomain || '').trim().toLowerCase();
  const targetPort = requestedPort > 0 ? requestedPort : 443;
  const mode = cfgEdgeMode || 'off';
  const cur = parseEdgeTargetUrl(cfgEdgeUrl);
  if (mode !== 'custom' || !cur) {
    return {
      matches: false,
      mode,
      targetDomain,
      targetPort,
      ...(cur ? { currentDomain: cur.domain, currentPort: cur.port } : {}),
    };
  }
  return {
    matches: targetDomain !== '' && cur.domain === targetDomain && cur.port === targetPort,
    mode,
    targetDomain,
    targetPort,
    currentDomain: cur.domain,
    currentPort: cur.port,
  };
}

/** Phase 6：把一次性揭示返回的 `secret` payload 转成宿主顶层 Modal 的键值行（只在宿主顶层渲染）。 */
export function extractSecretDisplayFields(
  _kind: string,
  label: string | null | undefined,
  payload: unknown,
): Array<{ label: string; value: string }> {
  if (typeof payload === 'string') {
    return [{ label: label && label.trim() ? `${label} · 密码` : '密码 / Password', value: payload }];
  }
  if (payload && typeof payload === 'object' && !Array.isArray(payload)) {
    const obj = payload as Record<string, unknown>;
    const out: Array<{ label: string; value: string }> = [];
    const preferred: Array<[string, string]> = [
      ['monitorPassword', '监测台密码 / Password'],
      ['monitorToken', '监测令牌 / Token'],
      ['endpoint', '面板地址 / Endpoint'],
      ['domain', '域名 / Domain'],
      ['workerName', 'Worker'],
    ];
    const seen = new Set<string>();
    for (const [key, title] of preferred) {
      if (typeof obj[key] === 'string' && (obj[key] as string).length > 0) {
        out.push({ label: title, value: obj[key] as string });
        seen.add(key);
      }
    }
    for (const [key, val] of Object.entries(obj)) {
      if (!seen.has(key) && typeof val === 'string' && val.length > 0 && !['note', 'warning'].includes(key)) {
        out.push({ label: key, value: val });
      }
    }
    if (out.length) return out;
  }
  return [{ label: 'Secret', value: JSON.stringify(payload ?? '') }];
}

export type RelayOperationRunRequest =
  | { kind: 'plan'; planId: string }
  | { kind: 'job'; jobKind: string; payload: Record<string, unknown> }
  | { kind: 'invalid'; reason: string };

/** Phase 6：把 `relay.operation.run` 参数归一为「计划确认执行」或「单次确认作业」。 */
export function normalizeRelayOperationRun(args: unknown): RelayOperationRunRequest {
  if (!args || typeof args !== 'object' || Array.isArray(args)) {
    return { kind: 'invalid', reason: 'args 必须是对象' };
  }
  const raw = args as Record<string, unknown>;
  const planId = typeof raw.planId === 'string' ? raw.planId.trim() : '';
  if (planId) return { kind: 'plan', planId };
  const jobKind = typeof raw.kind === 'string' ? raw.kind.trim() : '';
  if (!jobKind) return { kind: 'invalid', reason: 'relay.operation.run 缺少 planId 或 kind' };
  if (jobKind === 'test_sleep') return { kind: 'invalid', reason: '禁止通过宿主确认运行 test_sleep' };
  const payloadRaw = raw.payload ?? raw.params ?? {};
  if (!payloadRaw || typeof payloadRaw !== 'object' || Array.isArray(payloadRaw)) {
    return { kind: 'invalid', reason: 'payload 必须是对象' };
  }
  const payload = { ...(payloadRaw as Record<string, unknown>) };
  delete payload.approvalId;
  return { kind: 'job', jobKind, payload };
}

export interface RelayUndoSnapshot {
  savedAtMs: number;
  edgeUrl: string | null;
  edgeMode: string;
  edgeConnectIp: string | null;
  edgeConnectIpMode: string;
  relays: Array<{ addr: string; nodeId: string; priority: number; blind: boolean; tcp: boolean }>;
  monitoringEnabled: boolean;
  monitoringEndpoint: string;
  monitoringIntervalSecs: number;
}

/**
 * Phase 6：构造「撤销上次到达点变更」的**纯非秘密**快照。
 * 注意：绝不保存 `monitoringToken` / `relayToken`；恢复时 `monitoringToken` 传 `null`（后端 `None` = 保留原 token）。
 */
export function buildRelayUndoSnapshot(
  snap: {
    edgeUrl?: string | null;
    edgeMode?: string | null;
    edgeConnectIp?: string | null;
    edgeConnectIpMode?: string | null;
    relays?: Array<{ addr: string; nodeId?: string | null; priority?: number | null; blind?: boolean | null; tcp?: boolean | null }>;
    monitoringEnabled?: boolean | null;
    monitoringEndpoint?: string | null;
    monitoringIntervalSecs?: number | null;
  },
  nowMs: number = Date.now(),
): RelayUndoSnapshot {
  return {
    savedAtMs: nowMs,
    edgeUrl: snap.edgeUrl ?? null,
    edgeMode: snap.edgeMode ?? 'off',
    edgeConnectIp: snap.edgeConnectIp ?? null,
    edgeConnectIpMode: snap.edgeConnectIpMode ?? 'autoDns',
    relays: (snap.relays ?? []).map((r) => ({
      addr: String(r.addr || ''),
      nodeId: r.nodeId || '',
      priority: typeof r.priority === 'number' ? r.priority : 0,
      blind: Boolean(r.blind),
      tcp: Boolean(r.tcp),
    })),
    monitoringEnabled: Boolean(snap.monitoringEnabled),
    monitoringEndpoint: snap.monitoringEndpoint ?? '',
    monitoringIntervalSecs: typeof snap.monitoringIntervalSecs === 'number' ? snap.monitoringIntervalSecs : 30,
  };
}

export function parseRelayUndoSnapshot(raw: string | null): RelayUndoSnapshot | null {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw) as Record<string, unknown>;
    if (!v || typeof v !== 'object' || typeof v.savedAtMs !== 'number') return null;
    if (!Array.isArray(v.relays) || typeof v.edgeMode !== 'string') return null;
    const snap = buildRelayUndoSnapshot({
      edgeUrl: typeof v.edgeUrl === 'string' ? v.edgeUrl : null,
      edgeMode: v.edgeMode,
      edgeConnectIp: typeof v.edgeConnectIp === 'string' ? v.edgeConnectIp : null,
      edgeConnectIpMode: typeof v.edgeConnectIpMode === 'string' ? v.edgeConnectIpMode : 'autoDns',
      relays: v.relays as RelayUndoSnapshot['relays'],
      monitoringEnabled: Boolean(v.monitoringEnabled),
      monitoringEndpoint: typeof v.monitoringEndpoint === 'string' ? v.monitoringEndpoint : '',
      monitoringIntervalSecs: typeof v.monitoringIntervalSecs === 'number' ? v.monitoringIntervalSecs : 30,
    }, v.savedAtMs);
    return snap;
  } catch {
    return null;
  }
}

const RELAY_WEBUI_PAGE_WHITELIST = new Set(['plugins', 'network', 'network-profiles']);

/** 只允许插件跳到完整控制台的插件中心或网络管理页（不接受任意 URL/javascript: 字符串）。 */
export function validRelayWebuiPage(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim().toLowerCase().replace(/^#/, '');
  return RELAY_WEBUI_PAGE_WHITELIST.has(trimmed) ? trimmed : null;
}

export function buildEndpointApplyConfirmCopy(opts: {
  kind: string;
  addr: string;
  enableMonitoring?: boolean;
  monitoringIntervalSecs?: number;
  currentEdgeMode?: string | null;
  locale: string;
}): { title: string; summary: string; detail: string; confirmText: string } {
  const isZh = opts.locale !== 'en-US';
  const kind = opts.kind.toLowerCase();
  const secs = typeof opts.monitoringIntervalSecs === 'number' ? opts.monitoringIntervalSecs : 30;
  const monitorText = opts.enableMonitoring === true
    ? (isZh
      ? `同时开启云监测上报：上报到该中继的监测台（周期 ${secs} 秒；上报令牌从本机受限目录自动读取，不在界面回显）。`
      : `Also enables cloud monitor reporting every ${secs}s (token read from local restricted store).`)
    : (isZh ? '不改动当前云监测上报设置。' : 'Leaves current cloud monitoring settings unchanged.');
  if (kind === 'cloudflareedgeroom' || kind === 'cloudflare' || kind === 'edge') {
    const officialNote = opts.currentEdgeMode === 'official'
      ? (isZh ? '注意：当前正在使用官方线路，本次写入会离开官方线路并改用该自建边缘域名。' : 'Note: you are currently on an official line; this leaves it for a custom edge domain.')
      : (isZh ? '若当前已有其它边缘域名，将替换为该地址（原固定连接 IP 会清空）。' : 'Replaces current edge domain if any (old pinned IP cleared).');
    return {
      title: isZh ? '确认替换 WSS 边缘到达点' : 'Confirm replacing WSS endpoint',
      summary: (isZh ? `将把当前 WSS 边缘到达点替换为 ${opts.addr}。` : `Replaces current WSS endpoint with ${opts.addr}.`) + ' ' + officialNote,
      detail: monitorText,
      confirmText: isZh ? '确认替换到达点' : 'Replace endpoint',
    };
  }
  return {
    title: isZh ? '确认添加/更新中继' : 'Confirm adding/updating relay',
    summary: isZh
      ? `将向本机中继列表追加/更新中继 ${opts.addr}（不会替换当前 WSS 边缘房间地址）。`
      : `Adds/updates relay ${opts.addr} in local relay list (does not replace current WSS endpoint).`,
    detail: monitorText + (isZh ? ' 同一地址重复应用会覆盖该条目的参数。' : ' Re-applying the same address updates its entry.'),
    confirmText: isZh ? '确认写入' : 'Confirm',
  };
}
