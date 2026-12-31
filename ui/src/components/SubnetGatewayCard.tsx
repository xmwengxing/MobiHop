/**
 * 本机子网网关配置卡片（完整 WebUI「路由与子网」）。
 *
 * `advertise_subnets` / `gateway_mode` / `gateway_lan_ip` / `gateway_lan_interface`
 * 与 `routes` 都在节点启动时装配，因此保存后**需要重启节点**才生效。
 * 这里提供与 `PUT /api/v1/node/config` 的受控写入入口，不再要求用户手改 node.toml。
 */

import { useEffect, useState } from 'react';
import { Network, Save } from 'lucide-react';
import { saveNodeConfig } from '../api/client';
import { configUpdateFromSnapshot, describeConfigApply } from '../api/nodeConfig';
import type { NodeConfigSnapshot } from '../api/types';
import { useCapabilities } from '../hooks/useCapabilities';
import { InfoTip } from './InfoTip';
import { Section } from './Section';
import { StateBanner } from './StateBanner';
import { useConfirm } from './Modal';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

function linesOf(raw: string): string[] {
  return raw
    .split(/[\n,]+/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function cidrLooksValid(value: string): boolean {
  return /^[0-9a-fA-F:.]+\/\d{1,3}$/.test(value);
}

export function SubnetGatewayCard({
  config,
  loading,
  error,
  canWrite,
  onRetry,
  onChanged,
}: {
  config: NodeConfigSnapshot | null;
  loading: boolean;
  error: string | null;
  canWrite: boolean;
  onRetry: () => void;
  onChanged: () => void;
}) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const caps = useCapabilities();
  const kernelNatUnsupported = caps.data?.platform === 'android';
  const [confirm, confirmDialog] = useConfirm();
  const [advertiseSubnets, setAdvertiseSubnets] = useState('');
  const [gatewayMode, setGatewayMode] = useState('user-nat');
  const [gatewayLanIp, setGatewayLanIp] = useState('');
  const [gatewayLanInterface, setGatewayLanInterface] = useState('');
  const [staticRoutes, setStaticRoutes] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [localError, setLocalError] = useState<string | null>(null);

  useEffect(() => {
    if (!config) return;
    setAdvertiseSubnets((config.advertiseSubnets ?? []).join('\n'));
    setGatewayMode(config.gatewayMode ?? 'user-nat');
    setGatewayLanIp(config.gatewayLanIp ?? '');
    setGatewayLanInterface(config.gatewayLanInterface ?? '');
    setStaticRoutes((config.staticRoutes ?? []).join('\n'));
    setLocalError(null);
  }, [config?.revision]);

  async function submit() {
    if (!config || !canWrite) return;
    setLocalError(null);
    setMessage(null);
    const adv = linesOf(advertiseSubnets);
    const routes = linesOf(staticRoutes);
    for (const cidr of adv) {
      if (!cidrLooksValid(cidr)) {
        setLocalError(tn('net.subnet.badAdvCidr', { cidr }));
        return;
      }
      if (cidr.includes(':')) {
        setLocalError(tn('net.subnet.noIpv6Adv', { cidr }));
        return;
      }
      if (cidr.endsWith('/0')) {
        setLocalError(tn('net.subnet.noZeroAdv'));
        return;
      }
    }
    for (const cidr of routes) {
      if (!cidrLooksValid(cidr)) {
        setLocalError(tn('net.subnet.badStaticCidr', { cidr }));
        return;
      }
      if (cidr.endsWith('/0')) {
        setLocalError(tn('net.subnet.noZeroStatic'));
        return;
      }
    }
    const mode = gatewayMode.trim() || 'user-nat';
    if (kernelNatUnsupported && mode === 'kernel-nat') {
      setLocalError(tn('net.subnet.androidKernelNatUnsupported'));
      return;
    }
    if (adv.length > 0 && mode === 'user-nat' && !gatewayLanIp.trim()) {
      setLocalError(tn('net.subnet.needLanIp'));
      return;
    }
    if (adv.length > 0 && mode === 'kernel-nat' && !gatewayLanInterface.trim()) {
      setLocalError(tn('net.subnet.needLanIf'));
      return;
    }
    const ok = await confirm({
      title: tn('net.subnet.confirmTitle'),
      message: tn('net.subnet.confirmMsg', { mode, advCount: adv.length, routeCount: routes.length }),
      detail: tn('net.subnet.confirmDetail'),
      confirmText: tn('net.subnet.confirmBtn'),
    });
    if (!ok) return;
    setBusy(true);
    try {
      const next = await saveNodeConfig(
        {
          ...configUpdateFromSnapshot(config),
          advertiseSubnets: adv,
          gatewayMode: mode,
          gatewayLanIp: gatewayLanIp.trim(),
          gatewayLanInterface: gatewayLanInterface.trim(),
          staticRoutes: routes,
        },
        config.revision,
      );
      setMessage(describeConfigApply(next.liveApply));
      onChanged();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  const effectiveMode = gatewayMode || config?.gatewayMode || 'user-nat';

  return (
    <Section
      id="routing-subnet"
      title={tn('net.subnet.title')}
      description={tn('net.subnet.desc')}
      icon={<Network className="h-4 w-4" />}
      actions={
        <button
          type="button"
          onClick={onRetry}
          disabled={loading}
          className="rounded-md border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 disabled:opacity-50"
        >
          {tn('net.subnet.refreshConfig')}
        </button>
      }
    >
      {loading && !config ? (
        <StateBanner kind="loading" message={tn('net.subnet.loading')} />
      ) : error && !config ? (
        <StateBanner kind="error" message={tn('net.subnet.loadErr')} detail={error} onRetry={onRetry} />
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <span className="rounded border border-slate-700 px-1.5 py-0.5">
              {tn('net.subnet.currentMode', { mode: config?.gatewayMode ?? tn('net.subnet.defaultMode') })}
            </span>
            <span className="rounded border border-amber-500/30 bg-amber-500/5 px-1.5 py-0.5 text-amber-200">
              {tn('net.subnet.restartBadge')}
            </span>
            <InfoTip text={tn('net.subnet.infoTip')} />
          </div>

          {kernelNatUnsupported ? (
            <p role="note" className="rounded-md border border-amber-500/30 bg-amber-500/5 px-2.5 py-2 text-[11px] leading-relaxed text-amber-200">
              {tn('net.subnet.androidKernelNatUnsupported')}
            </p>
          ) : null}

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label htmlFor="subnet-advertise" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.subnet.advLabel')}
              </label>
              <textarea
                id="subnet-advertise"
                rows={3}
                value={advertiseSubnets}
                onChange={(e) => setAdvertiseSubnets(e.target.value)}
                placeholder="192.168.50.0/24"
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
              />
              <p className="mt-1 text-[10px] text-slate-500">{tn('net.subnet.advHint')}</p>
            </div>
            <div>
              <label htmlFor="subnet-static-routes" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.subnet.staticLabel')}
              </label>
              <textarea
                id="subnet-static-routes"
                rows={3}
                value={staticRoutes}
                onChange={(e) => setStaticRoutes(e.target.value)}
                placeholder="10.10.0.0/16"
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none"
              />
              <p className="mt-1 text-[10px] text-slate-500">{tn('net.subnet.staticHint')}</p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label htmlFor="subnet-gateway-mode" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.subnet.modeLabel')}
              </label>
              <select
                id="subnet-gateway-mode"
                value={gatewayMode}
                onChange={(e) => setGatewayMode(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 text-xs text-slate-200 focus:border-cyan-500/60 focus:outline-none"
              >
                <option value="user-nat">{tn('net.subnet.modeUserNat')}</option>
                <option value="kernel-nat" disabled={kernelNatUnsupported}>{tn('net.subnet.modeKernelNat')}</option>
              </select>
            </div>
            <div>
              <label htmlFor="subnet-gateway-lan-ip" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.subnet.lanIpLabel')}
              </label>
              <input
                id="subnet-gateway-lan-ip"
                type="text"
                value={gatewayLanIp}
                onChange={(e) => setGatewayLanIp(e.target.value)}
                placeholder="192.168.50.10"
                disabled={effectiveMode !== 'user-nat'}
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none disabled:opacity-50"
              />
            </div>
            <div>
              <label htmlFor="subnet-gateway-lan-if" className="mb-1 block text-[11px] uppercase tracking-wider text-slate-500">
                {tn('net.subnet.lanIfLabel')}
              </label>
              <input
                id="subnet-gateway-lan-if"
                type="text"
                value={gatewayLanInterface}
                onChange={(e) => setGatewayLanInterface(e.target.value)}
                placeholder="eth0"
                disabled={effectiveMode !== 'kernel-nat'}
                className="w-full rounded-md border border-slate-700 bg-slate-950/80 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-600 focus:border-cyan-500/60 focus:outline-none disabled:opacity-50"
              />
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={submit}
              disabled={!canWrite || busy || !config}
              className="console-button console-primary"
            >
              <Save aria-hidden="true" className="h-3.5 w-3.5" />
              {busy ? tn('net.subnet.saving') : tn('net.subnet.saveBtn')}
            </button>
            <span className="text-[10px] text-slate-500">
              {canWrite ? tn('net.subnet.localOnlyHint') : tn('net.subnet.readOnlyHint')}
            </span>
          </div>

          {message ? (
            <p role="status" className="text-xs text-slate-200">
              {message}
            </p>
          ) : null}
          {localError ? (
            <p role="alert" className="text-xs text-rose-300">
              {localError}
            </p>
          ) : null}
        </div>
      )}
      {confirmDialog}
    </Section>
  );
}