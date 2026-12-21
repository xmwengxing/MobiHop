import type { NodeConfigApplyInfo, NodeConfigRelay, NodeConfigSeed, NodeConfigSnapshot, NodeConfigUpdate } from './types';

export function configUpdateFromSnapshot(snapshot: NodeConfigSnapshot): NodeConfigUpdate {
  return {
    networkName: snapshot.networkName,
    nodeAlias: snapshot.nodeAlias ?? null,
    listen: snapshot.listen,
    virtualIpv4: snapshot.virtualIpv4Auto ? null : snapshot.virtualIpv4 ?? null,
    virtualIpv4Auto: snapshot.virtualIpv4Auto,
    virtualIpv6: snapshot.virtualIpv6 ?? null,
    seeds: snapshot.seeds,
    confirm: true,
  };
}

const fieldNames: Record<string, string> = {
  networkName: '网络标识', psk: '入网凭据', seeds: 'Seed', relays: '自建中继', edge: '边缘房间',
  listen: 'UDP 监听地址', tcpListen: 'TCP 监听地址', virtualIpv4: '虚拟 IPv4', virtualIpv6: '虚拟 IPv6', nodeAlias: '设备别名',
  mtu: 'MTU', portMapping: '端口映射', interfaceName: '接口名称', gateway: '网关', routes: '路由',
  agentSandbox: '智能体沙箱', control: '控制面注册', agentAllowedCallers: '智能体调用权限', aclCeiling: 'ACL 边界',
  monitoring: '云监测台自动上报',
};

export function describeConfigApply(apply?: NodeConfigApplyInfo | null): string {
  if (!apply) return '节点未报告生效时机，请核对运行状态。';
  const fields = (keys: string[]) => keys.map((key) => fieldNames[key] ?? key).join('、');
  return [apply.note,
    apply.appliedLive && apply.liveFields.length ? `已热加载：${fields(apply.liveFields)}。` : '',
    apply.requiresRestart && apply.restartFields.length ? `待重启：${fields(apply.restartFields)}。` : '',
  ].filter(Boolean).join(' ');
}

export interface NodeConfigDraft {
  networkName: string;
  nodeAlias: string;
  listen: string;
  tcpListen: string;
  virtualIpv4: string;
  virtualIpv4Auto: boolean;
  virtualIpv6: string;
  newPsk: string;
  seeds: NodeConfigSeed[];
  relays: NodeConfigRelay[];
  mtu: string;
  portMapping: string;
  portMappingLeaseSecs: string;
  portMappingGateway: string;
  edgeUrl: string;
  edgeConnectIp: string;
  /** 边缘模式：`off` / `official` / `custom`。 */
  edgeMode: 'off' | 'official' | 'custom';
  /** 固定连接 IP 模式：`autoDns` / `officialAuto` / `custom`。 */
  edgeConnectIpMode: 'autoDns' | 'officialAuto' | 'custom';
  monitoringEnabled: boolean;
  monitoringEndpoint: string;
  monitoringIntervalSecs: string;
  monitoringToken: string;
}

export function configDraft(snapshot: NodeConfigSnapshot): NodeConfigDraft {
  const edgeMode: NodeConfigDraft['edgeMode'] =
    snapshot.edgeMode ?? (snapshot.edgeUrl?.trim() ? 'custom' : 'off');
  const edgeConnectIpMode: NodeConfigDraft['edgeConnectIpMode'] =
    snapshot.edgeConnectIpMode ?? (snapshot.edgeConnectIp?.trim() ? 'custom' : 'autoDns');
  return {
    networkName: snapshot.networkName, nodeAlias: snapshot.nodeAlias ?? '', listen: snapshot.listen,
    tcpListen: snapshot.tcpListen ?? '',
    virtualIpv4: snapshot.virtualIpv4 ?? '', virtualIpv4Auto: snapshot.virtualIpv4Auto, virtualIpv6: snapshot.virtualIpv6 ?? '',
    newPsk: '', seeds: snapshot.seeds, relays: snapshot.relays ?? [], mtu: String(snapshot.mtu ?? 1384),
    portMapping: snapshot.portMapping ?? 'off', portMappingLeaseSecs: String(snapshot.portMappingLeaseSecs ?? ''),
    portMappingGateway: snapshot.portMappingGateway ?? '', edgeUrl: snapshot.edgeUrl ?? '', edgeConnectIp: snapshot.edgeConnectIp ?? '',
    edgeMode, edgeConnectIpMode,
    monitoringEnabled: snapshot.monitoringEnabled ?? false,
    monitoringEndpoint: snapshot.monitoringEndpoint ?? '',
    monitoringIntervalSecs: String(snapshot.monitoringIntervalSecs ?? 30),
    monitoringToken: '',
  };
}

export function updateFromDraft(form: NodeConfigDraft): NodeConfigUpdate {
  const relays = new Map(form.relays.map((relay) => [relay.addr.trim(), { ...relay, addr: relay.addr.trim(), nodeId: relay.nodeId.trim() }]));
  // 官方模式固定回 null（不把明文域名 / IP 带回给节点）；关闭时清空。
  const edgeMode = form.edgeMode;
  const edgeConnectIpMode = edgeMode === 'custom' ? form.edgeConnectIpMode : edgeMode === 'official' ? form.edgeConnectIpMode : 'autoDns';
  const edgeUrl = edgeMode === 'custom' ? form.edgeUrl.trim() : edgeMode === 'official' ? null : '';
  const edgeConnectIp = edgeMode === 'custom' && edgeConnectIpMode === 'custom'
    ? form.edgeConnectIp.trim()
    : edgeMode === 'official' ? null : '';
  return {
    networkName: form.networkName.trim(), nodeAlias: form.nodeAlias.trim() || null, listen: form.listen.trim(),
    tcpListen: form.tcpListen.trim(),
    virtualIpv4: form.virtualIpv4Auto ? null : form.virtualIpv4.trim() || null, virtualIpv4Auto: form.virtualIpv4Auto,
    virtualIpv6: form.virtualIpv6.trim() || null, newPsk: form.newPsk || null, confirm: true,
    seeds: form.seeds.map((seed) => ({ ...seed, addr: seed.addr.trim(), nodeId: seed.nodeId.trim() })), relays: [...relays.values()],
    mtu: form.mtu.trim() ? Number(form.mtu) : null, portMapping: form.portMapping,
    portMappingLeaseSecs: form.portMappingLeaseSecs.trim() ? Number(form.portMappingLeaseSecs) : null,
    portMappingGateway: form.portMappingGateway.trim(),
    edgeUrl,
    edgeConnectIp,
    edgeMode,
    edgeConnectIpMode,
    monitoringEnabled: form.monitoringEnabled,
    monitoringEndpoint: form.monitoringEndpoint.trim(),
    monitoringToken: form.monitoringToken.trim() || null,
    monitoringIntervalSecs: form.monitoringIntervalSecs.trim() ? Number(form.monitoringIntervalSecs) : 30,
  };
}

export function needsRestart(form: NodeConfigDraft, base: NodeConfigSnapshot): boolean {
  const next = updateFromDraft(form);
  const previous = updateFromDraft(configDraft(base));
  const restartKeys = ['nodeAlias', 'listen', 'tcpListen', 'virtualIpv4', 'virtualIpv4Auto', 'virtualIpv6', 'mtu', 'portMapping', 'portMappingGateway', 'portMappingLeaseSecs'] as const;
  return restartKeys.some((key) => next[key] !== previous[key]) ||
    (form.virtualIpv4Auto && (next.networkName !== previous.networkName || !!next.newPsk));
}

/**
 * 字段级三方合并（把草稿重放到节点的新快照上）。
 *
 * `base` 是草稿建立时的节点快照，`edited` 是用户改过的表单，`next` 是节点上的新快照。
 * 规则：
 * - 用户**动过**的字段（`edited !== base`）保留用户版本 —— 用户的意图优先；
 * - 用户**没动过**的字段取节点的新版本（`next`）—— 表单不该继续显示陈旧值
 *   （例如刚激活档案后仍显示旧网络名），保存也不会因为陈旧字段被节点判为非法。
 *
 * 已知取舍：用户若把某个字段**改回**基线值（与 `base` 相同），会被当作「没动过」而采用
 * 节点的新值 —— 该字段会从旧值跳到新值，变化在界面上可见，不会静默覆盖。
 */
export function rebaseConfigDraft(base: NodeConfigDraft, edited: NodeConfigDraft, next: NodeConfigDraft): NodeConfigDraft {
  const merged: NodeConfigDraft = { ...next };
  const target = merged as unknown as Record<string, unknown>;
  for (const key of Object.keys(next) as (keyof NodeConfigDraft)[]) {
    if (JSON.stringify(edited[key]) !== JSON.stringify(base[key])) {
      target[key] = edited[key];
    }
  }
  return merged;
}

export function exportConfig(snapshot: NodeConfigSnapshot) {
  const form = configDraft(snapshot);
  const update = updateFromDraft(form);
  const { newPsk: omittedPsk, monitoringToken: omittedMonToken, confirm: omittedConfirm, ...fields } = update;
  void omittedPsk;
  void omittedMonToken;
  void omittedConfirm;
  return {
    version: 1, kind: 'mobihop.node-config', exportedAt: new Date().toISOString(),
    pskConfigured: snapshot.pskConfigured, relayTokenConfigured: snapshot.relayTokenConfigured,
    config: { ...fields, virtualIpv4: form.virtualIpv4 || null },
  };
}

export function importConfig(text: string): NodeConfigDraft {
  const doc = JSON.parse(text) as { version?: unknown; config?: unknown } | null;
  if (doc?.version !== 1 || !doc.config || typeof doc.config !== 'object') throw new Error('请选择 MobiHop 导出的 version=1 配置 JSON。');
  const data = doc.config as Record<string, unknown>;
  const value = (field: string) => typeof data[field] === 'string' ? data[field] as string : '';
  const num = (field: string) => typeof data[field] === 'number' ? String(data[field]) : '';
  const forbidden = (key: string) => /^(?:psk|newpsk|relaytoken|monitoringtoken|controlenrollmenttoken|privatekey|token|identityprivatekey)$/i.test(key.replaceAll('_', ''));
  const rejectSecrets = (item: unknown) => {
    if (!item || typeof item !== 'object') return;
    for (const [key, child] of Object.entries(item)) {
      if (forbidden(key)) throw new Error('导入文件包含不允许的秘密字段。');
      rejectSecrets(child);
    }
  };
  rejectSecrets(data);
  if (!value('networkName').trim() || !value('listen').trim() || !Array.isArray(data.seeds)) throw new Error('导入配置缺少网络标识、监听地址或 Seed 列表。');
  if (data.relays !== undefined && !Array.isArray(data.relays)) throw new Error('中继列表必须是数组。');
  const seeds: NodeConfigSeed[] = data.seeds.map((seed, index) => {
    if (!seed || typeof seed.addr !== 'string' || typeof seed.nodeId !== 'string') throw new Error(`第 ${index + 1} 个 Seed 缺少地址或节点 ID。`);
    const str = (key: string) => typeof seed[key] === 'string' ? seed[key] as string : null;
    return {
      addr: seed.addr, nodeId: seed.nodeId, identityPubkey: str('identityPubkey'), ws: str('ws'), wsFingerprint: str('wsFingerprint'),
      wsOnly: seed.wsOnly === true, wsConnectIp: str('wsConnectIp'), wsInsecureSkipVerify: seed.wsInsecureSkipVerify === true ? true : null,
      tcp: seed.tcp === true,
    };
  });
  const relays: NodeConfigRelay[] = (data.relays ?? []).map((relay, index) => {
    if (!relay || typeof relay.addr !== 'string') throw new Error(`第 ${index + 1} 个中继缺少地址。`);
    return { addr: relay.addr, nodeId: typeof relay.nodeId === 'string' ? relay.nodeId : '', blind: relay.blind === true, priority: typeof relay.priority === 'number' ? relay.priority : 0, tcp: relay.tcp === true };
  });
  return {
    networkName: value('networkName'), nodeAlias: value('nodeAlias'), listen: value('listen'),
    tcpListen: value('tcpListen'),
    virtualIpv4: value('virtualIpv4'), virtualIpv4Auto: data.virtualIpv4Auto === true, virtualIpv6: value('virtualIpv6'),
    newPsk: '', mtu: num('mtu'), portMapping: value('portMapping') || 'off', portMappingLeaseSecs: num('portMappingLeaseSecs'),
    portMappingGateway: value('portMappingGateway'), edgeUrl: value('edgeUrl'), edgeConnectIp: value('edgeConnectIp'),
    edgeMode: data.edgeMode === 'official' || data.edgeMode === 'custom' || data.edgeMode === 'off'
      ? data.edgeMode
      : (value('edgeUrl').trim() ? 'custom' : 'off'),
    edgeConnectIpMode: data.edgeConnectIpMode === 'autoDns' || data.edgeConnectIpMode === 'officialAuto' || data.edgeConnectIpMode === 'custom'
      ? data.edgeConnectIpMode
      : (value('edgeConnectIp').trim() ? 'custom' : 'autoDns'),
    monitoringEnabled: data.monitoringEnabled === true,
    monitoringEndpoint: value('monitoringEndpoint'),
    monitoringIntervalSecs: num('monitoringIntervalSecs') || '30',
    monitoringToken: '',
    seeds, relays,
  };
}
