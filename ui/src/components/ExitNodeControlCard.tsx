/**
 * 完整 WebUI 的「出口节点配置与授权」（P0-6 + 易用性改进）。
 *
 * 两条不同的写路径，语义必须在界面上讲清楚：
 * - **远端出口节点**（`exit_node`）走节点配置写路径（revision + 原子写 + 快照回滚），
 *   且**热生效** —— 保存后下一包就按新出口解析，不需要重启。
 * - **本机出口能力 / 故障策略 / 代理端点 / 默认配额**只在启动路径装配，
 *   因此**必须重启节点**才生效（按钮文案里写明）。
 * - **出口授权**是内存态：节点重启后需重新授权（审计落盘保留）。
 *
 * 保存配置统一基于 `configUpdateFromSnapshot`：自动派生虚拟 IPv4 时传 `null`，
 * 避免「只改出口却把自动地址固化成显式地址」的旧 bug。
 */

import { useEffect, useMemo, useState } from 'react';
import { Save, ShieldCheck, Trash2 } from 'lucide-react';
import { grantExit, revokeExit, saveNodeConfig } from '../api/client';
import { configUpdateFromSnapshot, describeConfigApply } from '../api/nodeConfig';
import { peerDisplayName } from '../api/peers';
import type {
  ExitGrantRequest,
  ExitGrantView,
  NodeConfigSnapshot,
  NodeConfigUpdate,
  PeerInfo,
  TunnelStatusView,
} from '../api/types';
import { InfoTip } from './InfoTip';
import { useCapabilities } from '../hooks/useCapabilities';
import { useConfirm } from './Modal';
import { formatDateTime, useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 本机出口能力的可选值（与 Rust `ExitCapability` 对齐）。 */
const CAPABILITIES: { value: string; labelKey: NetworkKey; hintKey: NetworkKey }[] = [
  { value: 'off', labelKey: 'net.exit.cap.off.label', hintKey: 'net.exit.cap.off.hint' },
  { value: 'direct', labelKey: 'net.exit.cap.direct.label', hintKey: 'net.exit.cap.direct.hint' },
  { value: 'proxy', labelKey: 'net.exit.cap.proxy.label', hintKey: 'net.exit.cap.proxy.hint' },
];

function parseNonNegInt(raw: string, label: string, errMsg: string): number {
  const trimmed = raw.trim();
  if (!trimmed) return 0;
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(errMsg.replace('{label}', label));
  }
  return value;
}

/** 授权配额：留空 = 沿用节点默认配额；显式填 0 = 不限。 */
function parseOptionalNonNegInt(raw: string, label: string, errMsg: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(errMsg.replace('{label}', label));
  }
  return value;
}

function parsePositiveInt(raw: string, label: string, errMsg: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const value = Number(trimmed);
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(errMsg.replace('{label}', label));
  }
  return value;
}

export function ExitNodeControlCard({
  tunnel,
  config,
  peers,
  canWrite,
  onChanged,
}: {
  tunnel: TunnelStatusView | null;
  config: NodeConfigSnapshot | null;
  peers: PeerInfo[];
  canWrite: boolean;
  /** 写成功后由调用方刷新隧道状态与配置快照。 */
  onChanged: () => void;
}) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const caps = useCapabilities();
  const localExitUnsupported = caps.data?.platform === 'android';
  const [confirm, confirmDialog] = useConfirm();
  const [exitNode, setExitNode] = useState('');
  const [capability, setCapability] = useState('');
  const [failMode, setFailMode] = useState('closed');
  const [proxyEndpoint, setProxyEndpoint] = useState('');
  const [quotaBytes, setQuotaBytes] = useState('');
  const [quotaFlows, setQuotaFlows] = useState('');
  const [grantNode, setGrantNode] = useState('');
  const [grantCapability, setGrantCapability] = useState('');
  const [grantBytes, setGrantBytes] = useState('');
  const [grantFlows, setGrantFlows] = useState('');
  const [grantTtl, setGrantTtl] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!config) return;
    setExitNode(config.exitNode ?? '');
    setCapability(config.exitCapability ?? '');
    setFailMode(config.exitFailMode ?? 'closed');
    setProxyEndpoint(config.exitProxyEndpoint ?? '');
    setQuotaBytes(config.exitQuotaBytes ? String(config.exitQuotaBytes) : '');
    setQuotaFlows(config.exitQuotaFlows ? String(config.exitQuotaFlows) : '');
  }, [config?.revision]);

  const serving = (config?.exitCapability ?? 'off') !== 'off';
  const grants: ExitGrantView[] = tunnel?.exit?.grants ?? [];
  const peerById = useMemo(() => new Map(peers.map((p) => [p.nodeId, p])), [peers]);
  const nodeLabel = (id: string) => {
    const peer = peerById.get(id);
    return peer ? peerDisplayName(peer, id.slice(0, 8)) : id;
  };
  const peerOptionLabel = (peer: PeerInfo) => {
    const name = peerDisplayName(peer, peer.nodeId.slice(0, 8));
    const flags = [
      peer.isGateway ? tn('net.exit.flagGateway') : '',
      peer.direct ? tn('net.exit.flagDirect') : tn('net.exit.flagRelay'),
      peer.up ? tn('net.exit.flagOnline') : tn('net.exit.flagOffline'),
    ].filter(Boolean);
    return `${name} · ${peer.nodeId.slice(0, 8)}…（${flags.join(' / ')}）`;
  };

  async function applyConfig(patch: Partial<NodeConfigUpdate>) {
    if (!config) return;
    setBusy(true);
    setMessage(null);
    setError(null);
    try {
      const base = configUpdateFromSnapshot(config);
      const next = await saveNodeConfig({ ...base, ...patch }, config.revision);
      // 后端会如实报告哪些字段热生效、哪些仍需重启；不要在这里自己判断。
      setMessage(describeConfigApply(next.liveApply));
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitExitNode(clear: boolean) {
    const value = clear ? '' : exitNode.trim();
    if (!clear && !value) {
      setError(tn('net.exit.needExitNode'));
      return;
    }
    setError(null);
    const ok = await confirm({
      title: clear ? tn('net.exit.clearTitle') : tn('net.exit.switchTitle'),
      message: clear
        ? tn('net.exit.clearMsg')
        : tn('net.exit.switchMsg', { label: nodeLabel(value), id: value }),
      detail: tn('net.exit.switchDetail'),
      confirmText: clear ? tn('net.exit.clearBtn') : tn('net.exit.switchBtn'),
      tone: clear ? 'danger' : undefined,
    });
    if (!ok) return;
    await applyConfig({ exitNode: value });
  }

  async function submitCapability() {
    const value = capability.trim();
    if (!value) {
      setError(tn('net.exit.needCap'));
      return;
    }
    setError(null);
    const ok = await confirm({
      title: tn('net.exit.capTitle'),
      message: tn('net.exit.capMsg', { value }),
      detail: tn('net.exit.capDetail'),
      confirmText: tn('net.subnet.confirmBtn'),
    });
    if (!ok) return;
    await applyConfig({ exitCapability: value });
  }

  async function submitAdvanced() {
    setError(null);
    setMessage(null);
    let bytes: number;
    let flows: number;
    try {
      bytes = parseNonNegInt(quotaBytes, tn('net.exit.defaultBytes'), tn('net.exit.errNonNeg'));
      flows = parseNonNegInt(quotaFlows, tn('net.exit.defaultFlows'), tn('net.exit.errNonNeg'));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return;
    }
    const endpoint = proxyEndpoint.trim();
    if (endpoint && !/^[^\s]+:\d+$/.test(endpoint)) {
      setError(tn('net.exit.badProxyAddr'));
      return;
    }
    if (failMode === 'open') {
      const ok = await confirm({
        title: tn('net.exit.failOpenTitle'),
        message: tn('net.exit.failOpenMsg'),
        detail: tn('net.exit.failOpenDetail'),
        confirmText: tn('net.exit.failOpenConfirm'),
        tone: 'danger',
      });
      if (!ok) return;
    }
    await applyConfig({
      exitFailMode: failMode,
      exitProxyEndpoint: endpoint,
      exitQuotaBytes: bytes,
      exitQuotaFlows: flows,
    });
  }

  async function submitGrant() {
    const node = grantNode.trim();
    if (!node) {
      setError(tn('net.exit.needGrantPeer'));
      return;
    }
    setBusy(true);
    setMessage(null);
    setError(null);
    try {
      let bytes: number | undefined;
      let flows: number | undefined;
      let ttlSecs: number | null = null;
      bytes = parseOptionalNonNegInt(grantBytes, tn('net.exit.grantBytes'), tn('net.exit.errOptNonNeg'));
      flows = parseOptionalNonNegInt(grantFlows, tn('net.exit.grantFlows'), tn('net.exit.errOptNonNeg'));
      ttlSecs = parsePositiveInt(grantTtl, tn('net.exit.grantTtl'), tn('net.exit.errPosInt'));
      const request: ExitGrantRequest = { node };
      if (grantCapability) request.capability = grantCapability;
      if (bytes !== undefined) request.bytesLimit = bytes;
      if (flows !== undefined) request.flowsLimit = flows;
      if (ttlSecs != null) request.ttlSecs = ttlSecs;
      const grant = await grantExit(request);
      setMessage(tn('net.exit.grantedNotice', { label: nodeLabel(grant.node) }));
      setGrantNode('');
      setGrantBytes('');
      setGrantFlows('');
      setGrantTtl('');
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitRevoke(node: string) {
    const ok = await confirm({
      title: tn('net.exit.revokeTitle'),
      message: tn('net.exit.revokeMsg', { label: nodeLabel(node) }),
      detail: tn('net.exit.revokeDetail'),
      confirmText: tn('net.exit.revokeConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(true);
    setMessage(null);
    setError(null);
    try {
      await revokeExit(node);
      setMessage(tn('net.exit.revokedNotice', { label: nodeLabel(node) }));
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const limitText = (used: number, limit: number, unit: string) =>
    limit > 0 ? `${used}/${limit} ${unit}` : tn('net.exit.limitUnlimited', { used, unit });

  return (
    <section className="space-y-4 rounded-lg border border-slate-800 bg-slate-950/40 p-3">
      <header className="flex flex-wrap items-center gap-2">
        <ShieldCheck className="h-4 w-4 text-cyan-300" />
        <h3 className="text-sm font-medium text-slate-100">{tn('net.exit.title')}</h3>
        <InfoTip text={tn('net.exit.infoTip')} />
      </header>

      {!canWrite ? (
        <p className="text-[11px] text-slate-500">
          {tn('net.exit.readOnly')}
        </p>
      ) : null}

      {/* 远端出口节点：热生效 */}
      <div className="space-y-2 rounded border border-slate-800 bg-slate-950/50 p-2.5">
        <p className="text-xs font-medium text-slate-200">
          {tn('net.exit.remoteTitle')}
          <span className="ml-2 text-[11px] font-normal text-slate-500">
            {tn('net.exit.remoteMeta', { current: (tunnel?.exitNode ?? config?.exitNode) ? nodeLabel(tunnel?.exitNode ?? config?.exitNode ?? '') : t('common.notConfigured') })}
          </span>
        </p>
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-[18rem] flex-1">
            <label htmlFor="exit-node-id" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.deviceLabel')}
            </label>
            <select
              id="exit-node-id"
              value={exitNode}
              onChange={(e) => setExitNode(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
            >
              <option value="">{tn('net.exit.selectRemote')}</option>
              {exitNode && !peerById.has(exitNode) ? (
                <option value={exitNode}>{tn('net.exit.missingPeerOption', { id: exitNode })}</option>
              ) : null}
              {peers.map((peer) => (
                <option key={peer.nodeId} value={peer.nodeId} disabled={!peer.up}>
                  {peerOptionLabel(peer)}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={() => submitExitNode(false)}
            disabled={!canWrite || busy || !config || !exitNode.trim()}
            className="console-button console-primary"
          >
            {tn('net.exit.switchBtn')}
          </button>
          <button
            type="button"
            onClick={() => submitExitNode(true)}
            disabled={!canWrite || busy || !config || !(tunnel?.exitNode ?? config?.exitNode)}
            className="console-button"
          >
            {tn('net.exit.clearBtn')}
          </button>
        </div>
        {peers.length === 0 ? (
          <p className="text-[11px] text-slate-500">{tn('net.exit.noPeers')}</p>
        ) : null}
      </div>

      {/* 本机出口能力：需重启 */}
      <div className="space-y-2 rounded border border-slate-800 bg-slate-950/50 p-2.5">
        <p className="text-xs font-medium text-slate-200">
          {tn('net.exit.localCapTitle')}
          <span className="ml-2 text-[11px] font-normal text-slate-500">
            {tn('net.exit.localCapMeta', { cap: config?.exitCapability ?? 'off' })}
          </span>
        </p>
        {localExitUnsupported ? (
          <p role="note" className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2.5 py-2 text-[11px] leading-relaxed text-amber-200">
            {tn('net.exit.androidLocalUnsupported')}
          </p>
        ) : null}
        <div className="flex flex-wrap items-end gap-2">
          <div className="min-w-[18rem] flex-1">
            <label htmlFor="exit-capability" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.capLabel')}
            </label>
            <select
              id="exit-capability"
              value={capability}
              disabled={localExitUnsupported}
              onChange={(e) => setCapability(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
            >
              <option value="">{tn('net.exit.selectCap')}</option>
              {CAPABILITIES.map((c) => (
                <option key={c.value} value={c.value}>
                  {tn(c.labelKey)}（{c.value}）— {tn(c.hintKey)}
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            onClick={submitCapability}
            disabled={localExitUnsupported || !canWrite || busy || !config || !capability}
            className="console-button"
          >
            {tn('net.exit.saveCapBtn')}
          </button>
        </div>
      </div>

      {/* 出口高级配置：需重启 */}
      <div className="space-y-2 rounded border border-slate-800 bg-slate-950/50 p-2.5">
        <p className="text-xs font-medium text-slate-200">
          {tn('net.exit.advTitle')}
          <span className="ml-2 text-[11px] font-normal text-slate-500">{tn('net.exit.advRestart')}</span>
        </p>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
          <div>
            <label htmlFor="exit-fail-mode" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.failModeLabel')}
            </label>
            <select
              id="exit-fail-mode"
              value={failMode}
              onChange={(e) => setFailMode(e.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
            >
              <option value="closed">{tn('net.exit.failClosedOpt')}</option>
              <option value="open">{tn('net.exit.failOpenOpt')}</option>
            </select>
          </div>
          <div>
            <label htmlFor="exit-proxy-endpoint" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.proxyEndpointLabel')}
            </label>
            <input
              id="exit-proxy-endpoint"
              type="text"
              value={proxyEndpoint}
              onChange={(e) => setProxyEndpoint(e.target.value)}
              disabled={localExitUnsupported}
              placeholder="127.0.0.1:7893"
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none disabled:cursor-not-allowed disabled:opacity-50"
            />
          </div>
          <div>
            <label htmlFor="exit-quota-bytes" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.defaultBytes')}
            </label>
            <input
              id="exit-quota-bytes"
              type="number"
              min={0}
              value={quotaBytes}
              onChange={(e) => setQuotaBytes(e.target.value)}
              placeholder={tn('net.exit.zeroUnlimited')}
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="exit-quota-flows" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
              {tn('net.exit.defaultFlows')}
            </label>
            <input
              id="exit-quota-flows"
              type="number"
              min={0}
              value={quotaFlows}
              onChange={(e) => setQuotaFlows(e.target.value)}
              placeholder={tn('net.exit.zeroUnlimited')}
              className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={submitAdvanced}
            disabled={localExitUnsupported || !canWrite || busy || !config}
            className="console-button"
          >
            <Save aria-hidden="true" className="h-3.5 w-3.5" />
            {tn('net.exit.saveAdvBtn')}
          </button>
          <span className="text-[11px] text-slate-500">
            {tn('net.exit.advHint')}
          </span>
        </div>
      </div>

      {/* 出口授权 */}
      <div className="space-y-2 rounded border border-slate-800 bg-slate-950/50 p-2.5">
        <p className="text-xs font-medium text-slate-200">
          {tn('net.exit.grantsTitle')}
          <span className="ml-2 text-[11px] font-normal text-slate-500">
            {tn('net.exit.grantsMeta', { count: grants.length })}
          </span>
        </p>
        {serving ? (
          <div className="space-y-2">
            <div className="flex flex-wrap items-end gap-2">
              <div className="min-w-[16rem] flex-1">
                <label htmlFor="exit-grant-node" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {tn('net.exit.grantNodeLabel')}
                </label>
                <select
                  id="exit-grant-node"
                  value={grantNode}
                  onChange={(e) => setGrantNode(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                >
                  <option value="">{tn('net.exit.selectOnlinePeer')}</option>
                  {peers.map((peer) => (
                    <option key={peer.nodeId} value={peer.nodeId} disabled={!peer.up}>
                      {peerOptionLabel(peer)}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label htmlFor="exit-grant-capability" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {tn('net.exit.grantCapOptLabel')}
                </label>
                <select
                  id="exit-grant-capability"
                  value={grantCapability}
                  onChange={(e) => setGrantCapability(e.target.value)}
                  className="rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
                >
                  <option value="">{tn('net.exit.followDefault')}</option>
                  <option value="direct">direct</option>
                  <option value="proxy">proxy</option>
                </select>
              </div>
              <button
                type="button"
                onClick={submitGrant}
                disabled={!canWrite || busy || !grantNode}
                className="console-button console-primary"
              >
                {tn('net.exit.grantBtn')}
              </button>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div>
                <label htmlFor="exit-grant-bytes" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {tn('net.exit.grantBytesLabel')}
                </label>
                <input
                  id="exit-grant-bytes"
                  type="number"
                  min={0}
                  value={grantBytes}
                  onChange={(e) => setGrantBytes(e.target.value)}
                  placeholder={tn('net.exit.grantQuotaPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="exit-grant-flows" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {tn('net.exit.grantFlowsLabel')}
                </label>
                <input
                  id="exit-grant-flows"
                  type="number"
                  min={0}
                  value={grantFlows}
                  onChange={(e) => setGrantFlows(e.target.value)}
                  placeholder={tn('net.exit.grantQuotaPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="exit-grant-ttl" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                  {tn('net.exit.grantTtlLabel')}
                </label>
                <input
                  id="exit-grant-ttl"
                  type="number"
                  min={1}
                  value={grantTtl}
                  onChange={(e) => setGrantTtl(e.target.value)}
                  placeholder={tn('net.exit.grantTtlPlaceholder')}
                  className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
                />
              </div>
            </div>
          </div>
        ) : (
          <p className="text-[11px] text-slate-500">
            {tn('net.exit.capOffHint')}
          </p>
        )}
        {grants.length > 0 ? (
          <ul className="space-y-1.5">
            {grants.map((grant) => (
              <li
                key={grant.node}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 bg-slate-950/40 px-2.5 py-1.5 text-[11px]"
              >
                <span className="text-slate-300">
                  {nodeLabel(grant.node)}
                  <span className="ml-1 font-mono text-slate-500">{grant.node}</span>
                </span>
                <span className="text-slate-500">
                  {tn('net.exit.grantUsage', {
                    cap: grant.capability,
                    bytes: limitText(grant.usedBytes, grant.bytesLimit, tn('net.exit.unitBytes')),
                    flows: limitText(grant.usedFlows, grant.flowsLimit, tn('net.exit.unitFlows')),
                    exp: grant.expiresAtMs
                      ? tn('net.exit.expiresAt', { time: formatDateTime(grant.expiresAtMs, undefined, locale) })
                      : tn('net.exit.noExpiry'),
                  })}
                </span>
                <button
                  type="button"
                  onClick={() => submitRevoke(grant.node)}
                  disabled={!canWrite || busy}
                  aria-label={tn('net.exit.revokeAria', { label: nodeLabel(grant.node) })}
                  className="rounded border border-slate-700 px-2 py-1 text-[11px] text-rose-300 hover:border-rose-500/40"
                >
                  <Trash2 aria-hidden="true" className="mr-1 inline h-3 w-3" />
                  {tn('net.exit.revokeShort')}
                </button>
              </li>
            ))}
          </ul>
        ) : null}
      </div>

      {message ? (
        <p role="status" className="text-xs text-slate-200">
          {message}
        </p>
      ) : null}
      {error ? (
        <p role="alert" className="text-xs text-rose-300">
          {error}
        </p>
      ) : null}
      {confirmDialog}
    </section>
  );
}