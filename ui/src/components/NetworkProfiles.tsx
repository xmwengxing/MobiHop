import { useEffect, useRef, useState } from 'react';
import { Network, Plus } from 'lucide-react';
import { fetchNodeConfig, fetchRelayRegistry, fetchStatus, joinNodeNetwork } from '../api/client';
import { bumpRefreshVersion } from '../api/fallback';
import { describeConfigApply } from '../api/nodeConfig';
import type { NetworkProfile, NetworkProfileUpdateRequest, NodeConfigApplyInfo, NodeConfigRelay, NodeConfigSeed, NodeConfigValidation, NodeRuntimeAction } from '../api/types';
import { PROFILE_COLORS, PROFILE_ICONS, profileIcon } from '../data/profileIcons';
import { useApi } from '../hooks/useApi';
import { useBackendStatus } from '../hooks/useBackendStatus';
import { useCapabilities } from '../hooks/useCapabilities';
import { useNetworkProfiles } from '../hooks/useNetworkProfiles';
import { useNodeRuntime } from '../hooks/useNodeRuntime';
import { CopyText } from './CopyText';
import { ListenPortsSummary } from './ListenPortsSummary';
import { InfoTip } from './InfoTip';
import { Modal, useConfirm } from './Modal';
import { Section } from './Section';
import { StateBanner } from './StateBanner';
import { SurfaceLink } from './SurfaceLink';
import { NetworkKeyRotation, TemporaryAssistBanner } from './TemporaryAssistCard';
import { TemporaryInviteCard } from './TemporaryInviteCard';
import { useI18n } from '../i18n';
import type { MessageParams } from '../i18n/core';
import { tNet, type NetworkKey } from '../i18n/network';

type ProfileTn = (key: NetworkKey, params?: MessageParams) => string;

const PROFILE_ICON_KEYS: Record<string, NetworkKey> = {
  laptop: 'net.profileIcon.laptop',
  desktop: 'net.profileIcon.desktop',
  server: 'net.profileIcon.server',
  phone: 'net.profileIcon.phone',
  tablet: 'net.profileIcon.tablet',
  router: 'net.profileIcon.router',
  nas: 'net.profileIcon.nas',
  home: 'net.profileIcon.home',
  office: 'net.profileIcon.office',
  cloud: 'net.profileIcon.cloud',
  iot: 'net.profileIcon.iot',
  code: 'net.profileIcon.code',
  game: 'net.profileIcon.game',
  shield: 'net.profileIcon.shield',
};

function profileIconLabel(id: string, fallback: string, tn: ProfileTn): string {
  const key = PROFILE_ICON_KEYS[id];
  return key ? tn(key) : fallback;
}

type NetworkTab = 'overview' | 'profiles' | 'invites';
type NetworkDialog = 'create' | 'join' | 'invite' | null;
const restartRequested = Symbol('restart-requested');

export interface ProfileSelectionState {
  selected: NetworkProfile | null;
  active: NetworkProfile | null;
  hasProfiles: boolean;
  resetToActive: () => void;
}

export interface DraftBannerControls {
  dirty: boolean;
  busy: boolean;
  changedElsewhere: boolean;
  /**
   * 节点配置在草稿存续期间变了：草稿已被**重放**到节点的新快照上
   * （用户改过的字段保留，没改过的字段取最新值）。这不是冲突，保存照常可发起。
   */
  rebased?: boolean;
  canWrite: boolean;
  writeDisabledReason?: string | null;
  saveText: string;
  notice: string | null;
  error: string | null;
  validation: NodeConfigValidation | null;
  requiresRestartNote: string | null;
  onValidate: () => void;
  onSave: () => void;
  onDiscard: () => void;
}

export function ProfileAvatar({ profile }: { profile: Pick<NetworkProfile, 'icon' | 'color'> }) {
  const Icon = profileIcon(profile.icon).Icon;
  return <span aria-hidden="true" className="grid h-9 w-9 shrink-0 place-items-center rounded-lg border" style={{ color: profile.color, borderColor: `${profile.color}55`, backgroundColor: `${profile.color}1a` }}><Icon size={17} /></span>;
}

interface CreateDraft {
  name: string;
  scenario: string;
  icon: string;
  color?: string;
  networkName?: string | null;
  psk?: string | null;
  virtualIpv4?: string | null;
  relays?: NodeConfigRelay[] | null;
  edgeUrl?: string | null;
  edgeMode?: 'official' | 'custom' | null;
  edgeConnectIpMode?: 'autoDns' | 'officialAuto' | 'custom' | null;
}

function CreateNetworkForm({ busy, allowed, replacing, hasArrival, showAdvanced, suggestedIpv4, currentListen, tn, onCreate }: {
  busy: boolean;
  allowed: boolean;
  replacing: boolean;
  hasArrival: boolean;
  showAdvanced: boolean;
  suggestedIpv4?: string;
  currentListen?: string;
  tn: ProfileTn;
  onCreate: (draft: CreateDraft, start: boolean) => Promise<void>;
}) {
  const [name, setName] = useState('');
  const [icon, setIcon] = useState<string>('laptop');
  const [color, setColor] = useState<string>(PROFILE_COLORS[0]);
  const [networkName, setNetworkName] = useState('');
  const [psk, setPsk] = useState('');
  const [virtualIpv4, setVirtualIpv4] = useState('');
  const [edgeUrl, setEdgeUrl] = useState('');
  const [edgeMode, setEdgeMode] = useState<'official' | 'custom' | ''>('');
  const [relayAddr, setRelayAddr] = useState('');
  const [relayTcp, setRelayTcp] = useState(true);
  const relayRegistry = useApi(fetchRelayRegistry);
  const edgeOptions = (() => {
    const seen = new Set<string>();
    const out: { addr: string; label: string }[] = [];
    for (const record of relayRegistry.data?.records ?? []) {
      if (record.kind !== 'cloudflareEdgeRoom') continue;
      const domains = record.domains.length ? record.domains : record.addr ? [record.addr] : [];
      for (const domain of domains) {
        const addr = domain.trim();
        const key = addr.toLowerCase();
        if (!key || seen.has(key)) continue;
        seen.add(key);
        out.push({ addr, label: tn('net.profiles.edgeLocal', { addr, name: record.name }) });
      }
    }
    for (const shared of relayRegistry.data?.sharedInstances ?? []) {
      if (shared.kind !== 'cloudflareEdgeRoom') continue;
      const addr = shared.addr.trim();
      const key = addr.toLowerCase();
      if (!key || seen.has(key)) continue;
      seen.add(key);
      out.push({ addr, label: tn('net.profiles.edgeShared', { addr, peers: shared.announcedBy.join(tn('net.topo.listSep')) }) });
    }
    return out;
  })();
  const disabled = busy || !allowed || !name.trim();
  const trimmedRelay = relayAddr.trim();
  const trimmedEdge = edgeUrl.trim();
  const draft: CreateDraft = {
    name: name.trim(),
    scenario: 'default',
    icon,
    color,
    ...(showAdvanced && networkName.trim() ? { networkName: networkName.trim() } : {}),
    ...(showAdvanced && psk.trim() ? { psk: psk.trim() } : {}),
    ...(showAdvanced && virtualIpv4.trim() ? { virtualIpv4: virtualIpv4.trim() } : {}),
    ...(trimmedRelay ? { relays: [{ addr: trimmedRelay, nodeId: '', blind: true, tcp: relayTcp }] } : {}),
    ...(edgeMode === 'official'
      ? { edgeMode: 'official' as const, edgeConnectIpMode: 'officialAuto' as const }
      : trimmedEdge
        ? { edgeUrl: trimmedEdge, edgeMode: 'custom' as const, edgeConnectIpMode: 'autoDns' as const }
        : {}),
  };
  const arrivalFields = <>
    <div className="space-y-2 rounded-lg border border-slate-700/80 bg-slate-950/30 p-2.5">
      <label className="block text-xs text-slate-300">
        {tn('net.profiles.edgeModeLabel')}
        <select
          aria-label={tn('net.profiles.edgeModeAria')}
          className="console-input mt-1 block w-full text-xs"
          value={edgeMode}
          disabled={busy}
          onChange={(event) => setEdgeMode(event.target.value as '' | 'official' | 'custom')}
        >
          <option value="">{tn('net.profiles.edgeModeNone')}</option>
          <option value="official">{tn('net.profiles.edgeModeOfficial')}</option>
          <option value="custom">{tn('net.profiles.edgeModeCustom')}</option>
        </select>
      </label>
      <div className="flex min-w-0 items-center gap-1.5 text-xs text-slate-300">
        <label htmlFor="create-edge-url" className="min-w-0">{tn('net.profiles.createEdgeUrlLabel')}</label>
        <InfoTip label={tn('net.profiles.createEdgeTipAria')} text={tn('net.profiles.createEdgeTip')} />
      </div>
      {edgeOptions.length > 0 ? <select
        aria-label={tn('net.profiles.selectDeployedEdgeAria')}
        className="console-input block w-full text-xs"
        value=""
        disabled={busy}
        onChange={(event) => { if (event.target.value) setEdgeUrl(event.target.value); }}
      >
        <option value="">{tn('net.profiles.selectDeployedEdgePlaceholder')}</option>
        {edgeOptions.map((item) => <option key={item.addr} value={item.addr}>{item.label}</option>)}
      </select> : null}
      {edgeMode !== 'official' ? <input id="create-edge-url" className="console-input block w-full font-mono text-xs" value={edgeUrl} onChange={(event) => { setEdgeUrl(event.target.value); if (event.target.value.trim()) setEdgeMode('custom'); }} disabled={busy} placeholder={tn('net.profiles.edgeUrlPlaceholder')} /> : null}
    </div>
    <div className="space-y-2 rounded-lg border border-slate-700/80 bg-slate-950/30 p-2.5">
      <div className="flex min-w-0 items-center gap-1.5 text-xs text-slate-300">
        <label htmlFor="create-relay-addr" className="min-w-0">{tn('net.profiles.createRelayAddrLabel')}</label>
        <InfoTip label={tn('net.profiles.createRelayTipAria')} text={tn('net.profiles.createRelayTip')} />
      </div>
      <input id="create-relay-addr" className="console-input block w-full font-mono text-xs" value={relayAddr} onChange={(event) => setRelayAddr(event.target.value)} disabled={busy} placeholder={tn('net.profiles.relayAddrPlaceholder')} />
      <label className="flex items-start gap-2 text-xs text-slate-300">
        <input name="create-relay-tcp" type="checkbox" className="mt-0.5" checked={relayTcp} onChange={(event) => setRelayTcp(event.target.checked)} disabled={busy} />
        <span>{tn('net.profiles.createRelayTcp')}</span>
      </label>
    </div>
  </>;
  return <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); if (!disabled) void onCreate(draft, true); }}>
    <div className="block text-sm">
      <div className="flex min-w-0 items-center gap-1.5">
        <label htmlFor="create-network-name" className="min-w-0">{tn('net.profiles.nameLabel')}</label>
        <InfoTip
          label={tn('net.profiles.nameTipAria')}
          text={`${tn('net.profiles.nameTipBase', { listen: currentListen || '0.0.0.0:52018' })}${hasArrival ? '' : tn('net.profiles.nameTipNoArrival')}`}
        />
      </div>
      <input id="create-network-name" className="console-input mt-1 block w-full" data-autofocus autoComplete="off" maxLength={64} required value={name} onChange={(event) => setName(event.target.value)} disabled={busy} />
    </div>
    {replacing ? <p className="text-sm text-amber-200">{tn('net.profiles.replacingWarn')}</p> : null}
    {!showAdvanced ? <div className="space-y-2">
      <p className="text-xs text-slate-400">{tn('net.profiles.crossNetHint')}</p>
      {arrivalFields}
    </div> : null}
    <details className="text-sm">
      <summary className="text-slate-200">{tn('net.profiles.appearanceSummary')}</summary>
      <div className="mt-2.5 px-1">
      <div className="flex flex-wrap gap-1.5" role="group" aria-label={tn('net.profiles.iconGroupAria')}>
        {PROFILE_ICONS.map((option) => {
          const active = icon === option.id;
          const label = profileIconLabel(option.id, option.label, tn);
          return <button
            key={option.id}
            type="button"
            className={`console-button ${active ? 'border-cyan-400 bg-cyan-500/15 ring-2 ring-cyan-400/50' : ''}`}
            style={active ? { color, borderColor: color } : undefined}
            title={label}
            aria-label={label}
            aria-pressed={active}
            onClick={() => setIcon(option.id)}
            disabled={busy}
          >
            <option.Icon size={16} aria-hidden="true" />
          </button>;
        })}
      </div>
      <div className="mt-2.5 flex flex-wrap gap-2" role="group" aria-label={tn('net.profiles.colorGroupAria')}>
        {PROFILE_COLORS.map((option) => {
          const active = color === option;
          return <button
            key={option}
            type="button"
            className={`h-7 w-7 rounded-full border-2 transition-transform ${active ? 'scale-110 border-white ring-2 ring-cyan-400/60' : 'border-slate-500'}`}
            style={{ backgroundColor: option }}
            aria-label={tn('net.profiles.colorAria', { color: option })}
            aria-pressed={active}
            onClick={() => setColor(option)}
            disabled={busy}
          />;
        })}
      </div>
      <button type="button" className="console-link mt-2.5" disabled={disabled} onClick={() => void onCreate(draft, false)}>{tn('net.profiles.saveOnly')}</button>
      </div>
    </details>
    {showAdvanced ? <details className="text-sm">
      <summary className="text-slate-200">{tn('net.profiles.advancedSummary')}</summary>
      <div className="mt-2.5 space-y-2 px-1">
        <label className="block text-xs text-slate-300">{tn('net.profiles.networkIdLabel')}<input className="console-input mt-1 block w-full font-mono" value={networkName} onChange={(event) => setNetworkName(event.target.value)} disabled={busy} placeholder={tn('net.profiles.networkIdPlaceholder')} /></label>
        <label className="block text-xs text-slate-300">{tn('net.profiles.pskOptionalLabel')}<input className="console-input mt-1 block w-full font-mono" type="password" autoComplete="new-password" value={psk} onChange={(event) => setPsk(event.target.value)} disabled={busy} placeholder={tn('net.profiles.pskAutoPlaceholder')} /></label>
        <label className="block text-xs text-slate-300">{tn('net.profiles.v4CidrOptionalLabel')}<input className="console-input mt-1 block w-full font-mono" value={virtualIpv4} onChange={(event) => setVirtualIpv4(event.target.value)} disabled={busy} placeholder={suggestedIpv4 || tn('net.profiles.v4CidrPlaceholder')} /></label>
        <div className="rounded-lg border border-slate-700/80 bg-slate-950/40 px-2.5 py-2 text-xs text-slate-300">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-slate-400">{tn('net.profiles.localListenHint')}</span>
            <InfoTip label={tn('net.profiles.localListenTipAria')} text={tn('net.profiles.localListenTip')} />
          </div>
          <span className="font-mono text-slate-100">{currentListen || '0.0.0.0:52018'}</span>
        </div>
        {arrivalFields}
      </div>
    </details> : null}
    <button className="console-button console-primary" type="submit" disabled={disabled}>{busy ? tn('net.profiles.creating') : replacing ? tn('net.profiles.createAndSwitch') : tn('net.profiles.createAndStart')}</button>
  </form>;
}

function JoinNetworkForm({ busy, allowed, tn, onJoin }: { busy: boolean; allowed: boolean; tn: ProfileTn; onJoin: (link: string) => Promise<void> }) {
  const [input, setInput] = useState('');
  return <form className="space-y-3" onSubmit={(event) => { event.preventDefault(); if (allowed && !busy && input.trim()) void onJoin(input.trim()); }}>
    <div className="block text-sm">
      <div className="flex min-w-0 items-center gap-1.5">
        <label htmlFor="join-invite-link" className="min-w-0">{tn('net.profiles.inviteLinkLabel')}</label>
        <InfoTip label={tn('net.profiles.inviteLinkTipAria')} text={tn('net.profiles.inviteLinkTip')} />
      </div>
      <textarea id="join-invite-link" className="console-input mt-1 block w-full font-mono" data-autofocus rows={3} required autoComplete="off" spellCheck={false} value={input} onChange={(event) => setInput(event.target.value)} disabled={busy} placeholder={tn('net.profiles.inviteLinkPlaceholder')} />
    </div>
    <button type="submit" className="console-button console-primary" disabled={!allowed || busy || !input.trim()}>{busy ? tn('net.profiles.joining') : tn('net.profiles.continue')}</button>
  </form>;
}

/**
 * 编辑档案表单：选中任意档案（激活或未激活）都可用——只改该档案；
 * 激活档案保存时服务端同步写回当前生效配置（`apply` 报告重启需求）。
 * 入网凭据只写不回显：空白 = 保持原凭据（与节点配置编辑同一纪律）。
 * Seed/中继行编辑保留未展示字段（`ws`、证书策略、`priority` 等按原对象透传）。
 */
function ProfileEditForm({ profile, busy, allowed, tn, cancelText, onSave, onCancel }: {
  profile: NetworkProfile;
  busy: boolean;
  allowed: boolean;
  tn: ProfileTn;
  cancelText: string;
  onSave: (request: Omit<NetworkProfileUpdateRequest, 'confirm'>) => Promise<void>;
  onCancel: () => void;
}) {
  const [name, setName] = useState(profile.name);
  const [networkName, setNetworkName] = useState(profile.networkName);
  const [virtualIpv4, setVirtualIpv4] = useState(profile.virtualIpv4);
  const [virtualIpv4Auto, setVirtualIpv4Auto] = useState(profile.virtualIpv4Auto);
  const [newPsk, setNewPsk] = useState('');
  const [icon, setIcon] = useState(profile.icon);
  const [color, setColor] = useState(profile.color);
  const [edgeUrl, setEdgeUrl] = useState(profile.edgeUrl ?? '');
  const [edgeMode, setEdgeMode] = useState<'official' | 'custom'>(
    profile.edgeMode === 'official' ? 'official' : 'custom',
  );
  const [edgeConnectIpMode, setEdgeConnectIpMode] = useState<'autoDns' | 'officialAuto' | 'custom'>(() => (
    profile.edgeConnectIpMode === 'officialAuto'
      ? 'officialAuto'
      : profile.edgeConnectIpMode === 'custom' || profile.edgeConnectIp
        ? 'custom'
        : 'autoDns'
  ));
  const [edgeConnectIp, setEdgeConnectIp] = useState(profile.edgeConnectIp ?? '');
  const [relays, setRelays] = useState<NodeConfigRelay[]>(() => (profile.relays ?? []).map((r) => ({ ...r })));
  const [seeds, setSeeds] = useState<NodeConfigSeed[]>(() => (profile.seeds ?? []).map((s) => ({ ...s })));
  const disabled = busy || !allowed || !name.trim() || !networkName.trim();
  const patchRelay = (index: number, patch: Partial<NodeConfigRelay>) =>
    setRelays((rows) => rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  const patchSeed = (index: number, patch: Partial<NodeConfigSeed>) =>
    setSeeds((rows) => rows.map((row, i) => (i === index ? { ...row, ...patch } : row)));
  return <form className="space-y-3" onSubmit={(event) => {
    event.preventDefault();
    if (disabled) return;
    void onSave({
      name: name.trim(),
      networkName: networkName.trim(),
      icon,
      color,
      ...(newPsk ? { psk: newPsk } : {}),
      virtualIpv4: virtualIpv4.trim(),
      virtualIpv4Auto,
      ...(edgeMode === 'official'
        ? {
            edgeMode: 'official' as const,
            edgeConnectIpMode: edgeConnectIpMode === 'autoDns' ? 'autoDns' as const : 'officialAuto' as const,
            edgeConnectIp: '',
          }
        : {
            edgeUrl: edgeUrl.trim(),
            ...(edgeUrl.trim() ? { edgeMode: 'custom' as const } : {}),
            edgeConnectIpMode: edgeConnectIp.trim() ? 'custom' as const : 'autoDns' as const,
            edgeConnectIp: edgeConnectIp.trim(),
          }),
      relays,
      seeds,
    });
  }}>
    <p className="text-xs text-slate-400">
      {profile.active
        ? tn('net.profiles.editActiveNote')
        : tn('net.profiles.editInactiveNote')}
    </p>
    <div className="grid gap-3 sm:grid-cols-2">
      <label className="block text-sm">{tn('net.profiles.editNameLabel')}
        <input className="console-input mt-1 block w-full" data-autofocus autoComplete="off" maxLength={64} required value={name} onChange={(event) => setName(event.target.value)} disabled={busy} />
      </label>
      <label className="block text-sm">{tn('net.profiles.editNetworkIdLabel')}
        <input className="console-input mt-1 block w-full font-mono" autoComplete="off" required value={networkName} onChange={(event) => setNetworkName(event.target.value)} disabled={busy} />
        <span className="mt-1 block text-xs text-slate-400">{tn('net.profiles.editNetworkIdHint')}</span>
      </label>
      <label className="block text-sm">{tn('net.profiles.editV4Label')}
        <input className="console-input mt-1 block w-full font-mono" autoComplete="off" value={virtualIpv4} onChange={(event) => { setVirtualIpv4(event.target.value); setVirtualIpv4Auto(false); }} disabled={busy} />
        <span className="mt-1 block text-xs text-slate-400">{tn('net.profiles.editV4Hint')}</span>
      </label>
      <label className="block text-sm">{tn('net.profiles.editPskLabel')}
        <input className="console-input mt-1 block w-full font-mono" type="password" autoComplete="new-password" value={newPsk} onChange={(event) => setNewPsk(event.target.value)} disabled={busy} placeholder={profile.pskConfigured ? tn('net.profiles.editPskConfigured') : tn('net.profiles.editPskUnconfigured')} />
      </label>
    </div>
    <label className="flex items-start gap-2 text-sm text-slate-300">
      <input type="checkbox" className="mt-0.5" checked={virtualIpv4Auto} onChange={(event) => setVirtualIpv4Auto(event.target.checked)} disabled={busy} />
      <span>{tn('net.profiles.editV4Auto')}</span>
    </label>
    <details className="text-sm">
      <summary className="text-slate-200">{tn('net.profiles.editAppearanceSummary')}</summary>
      <div className="mt-2.5 space-y-2 px-1">
        <div className="flex flex-wrap gap-1.5" role="group" aria-label={tn('net.profiles.iconGroupAria')}>
          {PROFILE_ICONS.map((option) => {
            const active = icon === option.id;
            const OptionIcon = option.Icon;
            const label = profileIconLabel(option.id, option.label, tn);
            return <button key={option.id} type="button" className={`console-button ${active ? 'border-cyan-400 bg-cyan-500/15 ring-2 ring-cyan-400/50' : ''}`} style={active ? { color, borderColor: color } : undefined} title={label} aria-label={label} aria-pressed={active} onClick={() => setIcon(option.id)} disabled={busy}><OptionIcon size={16} aria-hidden="true" /></button>;
          })}
        </div>
        <div className="flex flex-wrap gap-2" role="group" aria-label={tn('net.profiles.colorGroupAria')}>
          {PROFILE_COLORS.map((option) => {
            const active = color === option;
            return <button key={option} type="button" className={`h-7 w-7 rounded-full border-2 transition-transform ${active ? 'scale-110 border-white ring-2 ring-cyan-400/60' : 'border-slate-500'}`} style={{ backgroundColor: option }} aria-label={tn('net.profiles.colorAria', { color: option })} aria-pressed={active} onClick={() => setColor(option)} disabled={busy} />;
          })}
        </div>
      </div>
    </details>
    <details className="text-sm">
      <summary className="text-slate-200">{tn('net.profiles.editEdgeSummary')}</summary>
      <div className="mt-2.5 space-y-2 px-1">
        <label className="block text-sm">{tn('net.profiles.editEdgeModeLabel')}
          <select
            aria-label={tn('net.profiles.editEdgeModeAria')}
            className="console-input mt-1 block w-full text-xs"
            value={edgeMode}
            disabled={busy}
            onChange={(event) => setEdgeMode(event.target.value as 'official' | 'custom')}
          >
            <option value="official">{tn('net.profiles.edgeModeOfficial')}</option>
            <option value="custom">{tn('net.profiles.edgeModeCustom')}</option>
          </select>
        </label>
        {edgeMode === 'official' ? <>
          <label className="block text-sm">{tn('net.profiles.editConnectIpLabel')}
            <select
              aria-label={tn('net.profiles.editOfficialIpAria')}
              className="console-input mt-1 block w-full text-xs"
              value={edgeConnectIpMode === 'autoDns' ? 'autoDns' : 'officialAuto'}
              disabled={busy}
              onChange={(event) => setEdgeConnectIpMode(event.target.value as 'autoDns' | 'officialAuto')}
            >
              <option value="officialAuto">{tn('net.profiles.editOfficialAuto')}</option>
              <option value="autoDns">{tn('net.profiles.editAutoDns')}</option>
            </select>
          </label>
          <p className="text-xs text-slate-400">{tn('net.profiles.editOfficialIpNote')}</p>
        </> : <>
          <label className="block text-sm">{tn('net.profiles.editEdgeUrlRequired')}
            <input className="console-input mt-1 block w-full font-mono text-xs" autoComplete="off" value={edgeUrl} onChange={(event) => setEdgeUrl(event.target.value)} disabled={busy} placeholder={tn('net.profiles.editEdgeUrlPlaceholder')} />
          </label>
          <label className="block text-sm">{tn('net.profiles.editCustomIpLabel')}
            <input aria-label={tn('net.profiles.editCustomIpAria')} className="console-input mt-1 block w-full font-mono text-xs" autoComplete="off" value={edgeConnectIp} onChange={(event) => setEdgeConnectIp(event.target.value)} disabled={busy} placeholder={tn('net.profiles.editCustomIpPlaceholder')} />
            <span className="mt-1 block text-xs text-slate-400">{tn('net.profiles.editCustomIpHint')}</span>
          </label>
        </>}
      </div>
    </details>
    <details className="text-sm" open={relays.length > 0}>
      <summary className="text-slate-200">{tn('net.profiles.editRelaysSummary', { count: relays.length })}</summary>
      <div className="mt-2.5 space-y-2 px-1">
        {relays.map((relay, index) => <div key={index} className="space-y-2 rounded-lg border border-slate-700 p-2.5">
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={relay.blind === true} onChange={(event) => patchRelay(index, { blind: event.target.checked, nodeId: event.target.checked ? '' : relay.nodeId })} disabled={busy} />{tn('net.profiles.relayBlind')}</label>
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={relay.tcp === true} onChange={(event) => patchRelay(index, { tcp: event.target.checked })} disabled={busy} />{tn('net.profiles.relayTcp')}</label>
            <button type="button" className="console-button console-danger" disabled={busy} onClick={() => setRelays((rows) => rows.filter((_, i) => i !== index))}>{tn('net.profiles.removeRelay', { index: index + 1 })}</button>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <label className="block text-xs text-slate-300">{tn('net.profiles.relayAddr', { index: index + 1 })}<input className="console-input mt-1 block w-full font-mono text-xs" value={relay.addr} onChange={(event) => patchRelay(index, { addr: event.target.value })} disabled={busy} placeholder="203.0.113.10:51820" /></label>
            <label className="block text-xs text-slate-300">{tn('net.profiles.relayNodeId', { index: index + 1 })}<input className="console-input mt-1 block w-full font-mono text-xs" value={relay.nodeId} onChange={(event) => patchRelay(index, { nodeId: event.target.value })} disabled={busy || relay.blind === true} placeholder={relay.blind ? tn('net.profiles.relayNodeIdAuto') : tn('net.profiles.relayNodeIdPlaceholder')} /></label>
          </div>
        </div>)}
        <button type="button" className="console-button" disabled={busy} onClick={() => setRelays((rows) => [...rows, { addr: '', nodeId: '', blind: true }])}>{tn('net.profiles.addRelay')}</button>
      </div>
    </details>
    <details className="text-sm" open={seeds.length > 0}>
      <summary className="text-slate-200">{tn('net.profiles.editSeedsSummary', { count: seeds.length })}</summary>
      <div className="mt-2.5 space-y-2 px-1">
        {seeds.map((seed, index) => <div key={index} className="space-y-2 rounded-lg border border-slate-700 p-2.5">
          <div className="flex flex-wrap items-center gap-3 text-xs text-slate-300">
            {!seed.wsOnly ? <label className="flex items-center gap-1.5"><input type="checkbox" checked={seed.tcp === true} onChange={(event) => patchSeed(index, { tcp: event.target.checked })} disabled={busy} />{tn('net.profiles.seedTcpDirect')}</label> : null}
            {seed.wsOnly ? <span>{tn('net.profiles.seedWsOnly')}</span> : null}
            <button type="button" className="console-button console-danger" disabled={busy} onClick={() => setSeeds((rows) => rows.filter((_, i) => i !== index))}>{tn('net.profiles.removeSeed', { index: index + 1 })}</button>
          </div>
          <div className="grid gap-2 sm:grid-cols-2">
            <label className="block text-xs text-slate-300">{tn('net.profiles.seedAddr', { index: index + 1 })}<input className="console-input mt-1 block w-full font-mono text-xs" value={seed.addr} onChange={(event) => patchSeed(index, { addr: event.target.value })} disabled={busy} placeholder="203.0.113.10:51820" /></label>
            <label className="block text-xs text-slate-300">{tn('net.profiles.seedNodeId', { index: index + 1 })}<input className="console-input mt-1 block w-full font-mono text-xs" value={seed.nodeId} onChange={(event) => patchSeed(index, { nodeId: event.target.value })} disabled={busy} /></label>
          </div>
        </div>)}
        <button type="button" className="console-button" disabled={busy} onClick={() => setSeeds((rows) => [...rows, { addr: '', nodeId: '' }])}>{tn('net.profiles.addSeed')}</button>
      </div>
    </details>
    <div className="flex flex-wrap items-center gap-2 pt-1">
      <button className="console-button console-primary" type="submit" disabled={disabled}>{busy ? tn('net.profiles.saving') : profile.active ? tn('net.profiles.saveAndSync') : tn('net.profiles.saveProfile')}</button>
      <button type="button" className="console-button" disabled={busy} onClick={onCancel}>{cancelText}</button>
      {!allowed ? <span className="text-xs text-slate-400">{tn('net.profiles.noWriteCap')}</span> : null}
    </div>
  </form>;
}

export function NetworkPanel({ surface, tab = 'overview', blocked = false, openCreate = false, onSelectionChange, draftBar }: {
  surface: 'gui' | 'webui';
  tab?: NetworkTab;
  blocked?: boolean;
  /** 托盘「创建网络」深链进入时自动打开创建弹窗（只自动触发一次）。 */
  openCreate?: boolean;
  onSelectionChange?: (state: ProfileSelectionState) => void;
  draftBar?: DraftBannerControls;
}) {
  const { locale, t } = useI18n();
  const tn: ProfileTn = (key, params) => tNet(key, params, locale);
  const backend = useBackendStatus();
  const caps = useCapabilities();
  const profiles = useNetworkProfiles();
  const configQuery = useApi(fetchNodeConfig);
  const statusQuery = useApi(fetchStatus);
  const [confirm, confirmDialog] = useConfirm();
  const [dialog, setDialog] = useState<NetworkDialog>(null);
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | typeof restartRequested | null>(null);
  const mutation = useRef(false);
  const createRequested = useRef(false);
  const runtime = useNodeRuntime();
  const config = configQuery.error || !backend.online ? null : configQuery.data;
  // 目录读取失败/后端离线时保留上次成功的目录（useApi 不清旧数据）：
  // 创建/切换网络触发控制面重启的窗口里，列表应留着并提示「切换中」，
  // 而不是整卡翻成错误banner。无任何成功数据时才走加载/错误态。
  const catalog = profiles.catalog;
  const list = catalog?.profiles ?? [];
  const active = list.find((item) => item.id === catalog?.activeId) ?? list.find((item) => item.active);
  const selected = list.find((item) => item.id === selectedId) ?? active ?? list[0];
  const ready = Boolean(config?.networkName && config.pskConfigured);
  const restarting = runtime.runtime?.state === 'restarting' || runtime.pending === 'restart';
  const runtimeKnown = runtime.runtime !== null && !runtime.query.error;
  const running = runtimeKnown && runtime.runtime?.enabled === true;
  const pendingRestart = config?.liveApply?.requiresRestart === true;
  const canJoin = Boolean(config) && caps.canWrite('node.config.write') && !configQuery.refreshing && !restarting && !blocked;
  const canCreate = Boolean(config && catalog) && profiles.canWrite && !configQuery.refreshing && !restarting && !blocked;
  useEffect(() => {
    if (!openCreate) {
      createRequested.current = false;
      return;
    }
    if (createRequested.current || dialog !== null || editing || !canCreate) return;
    createRequested.current = true;
    setProblem(null);
    setNotice(null);
    profiles.clearMessages();
    setDialog('create');
  }, [openCreate, canCreate, dialog, editing, profiles]);
  const canInvite = ready && running && !restarting && !pendingRestart && caps.canWrite('invite.control') && !blocked;
  // 邀请按钮在暂停时保持可见但禁用（位置稳定、不跳动），禁用原因进 title。
  const inviteBlockedReason = blocked ? tn('net.profiles.inviteBlockDraft') : !ready ? tn('net.profiles.inviteBlockNoNet') : !running || pendingRestart ? tn('net.profiles.inviteBlockPaused') : tn('net.profiles.inviteBlockPerm');
  // 档案目录在创建/切换网络（控制面重启窗口）读取失败时是瞬时现象：
  // 有旧目录先留着显示、没有才显示加载态，不能误报成「档案读取失败」。
  const profilesTransient = busy || restarting || profiles.pending !== null;
  const gui = surface === 'gui';
  const hasArrival = Boolean(config?.seeds.length || config?.relays?.length || config?.edgeUrl?.trim() || config?.edgeMode === 'official');
  const selectionCb = useRef(onSelectionChange);
  selectionCb.current = onSelectionChange;
  useEffect(() => {
    selectionCb.current?.({
      selected: selected ?? null,
      active: active ?? null,
      hasProfiles: list.length > 0,
      resetToActive: () => setSelectedId(active?.id ?? null),
    });
  }, [selected?.id, active?.id, list.length]);

  function changed() {
    bumpRefreshVersion();
  }

  function open(kind: NetworkDialog) {
    setProblem(null);
    setNotice(null);
    profiles.clearMessages();
    setDialog(kind);
  }

  async function mutate(work: () => Promise<void>) {
    if (mutation.current) return;
    mutation.current = true;
    setBusy(true);
    setProblem(null);
    setNotice(null);
    try {
      await work();
    } catch (cause) {
      setProblem(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
      mutation.current = false;
    }
  }

  async function startAfterApply(apply: NodeConfigApplyInfo, wasReady: boolean) {
    const action = apply.requiresRestart || !wasReady ? 'restart' : running ? null : 'start';
    if (!action) return;
    if (!(await runtime.run(action))) {
      throw new Error(action === 'restart' ? tn('net.profiles.applyRestartErr') : tn('net.profiles.applyStartErr'));
    }
    setNotice(action === 'restart' ? restartRequested : tn('net.profiles.trafficStarted'));
  }

  async function create(draft: CreateDraft, start: boolean) {
    if (!canCreate || !config) return;
    await mutate(async () => {
      const created = await profiles.create(draft);
      if (!created) return;
      setDialog(null);
      setSelectedId(created.id);
      if (!start) return;
      const activated = await profiles.activate(created.id, config.revision);
      if (!activated) {
        setProblem(tn('net.profiles.createdNotSwitched', { name: draft.name, error: profiles.error ?? '' }));
        configQuery.reload();
        return;
      }
      try { await startAfterApply(activated.apply, ready); }
      finally { changed(); }
    });
  }

  async function join(link: string) {
    if (!canJoin || pendingRestart) return;
    if (!/^mobihop:\/\/join\/v1\//i.test(link)) {
      setProblem(tn('net.profiles.badInvitePrefix'));
      return;
    }
    await mutate(async () => {
      const approved = await confirm({
        title: tn('net.profiles.joinConfirmTitle'),
        message: tn('net.profiles.joinConfirmMsg'),
        detail: tn('net.profiles.joinConfirmDetail'),
        confirmText: tn('net.profiles.joinConfirmBtn'),
      });
      if (!approved) return;
      const result = await joinNodeNetwork(link);
      setDialog(null);
      setNotice(tn('net.profiles.joinSaved', { name: result.networkName, apply: describeConfigApply(result.apply) }));
      if (result.apply.requiresRestart || !running) {
        try { await startAfterApply(result.apply, ready); }
        finally { changed(); }
      } else {
        changed();
      }
    });
  }

  async function switchProfile(profile: NetworkProfile) {
    if (!canCreate || !config || profile.active) return;
    await mutate(async () => {
      if (!(await confirm({ title: tn('net.profiles.switchTitle', { name: profile.name }), message: tn('net.profiles.switchMsg'), detail: tn('net.profiles.switchDetail'), confirmText: tn('net.profiles.switchConfirm') }))) return;
      const activated = await profiles.activate(profile.id, config.revision);
      if (!activated) { configQuery.reload(); return; }
      try {
        if (activated.apply.requiresRestart || !ready) await startAfterApply(activated.apply, ready);
      } finally { changed(); }
    });
  }

  async function disableNetwork(profile: NetworkProfile) {
    if (!profiles.canWrite || busy) return;
    await mutate(async () => {
      if (!(await confirm({
        title: tn('net.profiles.disableTitle', { name: profile.name }),
        message: tn('net.profiles.disableMsg'),
        detail: tn('net.profiles.disableDetail'),
        confirmText: tn('net.profiles.disableConfirm'),
        tone: 'danger',
      }))) return;
      if (await profiles.disable(profile.id)) changed();
    });
  }

  async function saveEdit(request: Omit<NetworkProfileUpdateRequest, 'confirm'>) {
    if (!selected) return;
    await mutate(async () => {
      const result = await profiles.update(selected.id, request);
      if (!result) return;
      setEditing(false);
      if (result.apply) changed();
    });
  }

  async function run(action: NodeRuntimeAction) {
    if (!runtime.canAct(action) || !config || blocked) return;
    await mutate(async () => {
      if (action === 'start' && !hasArrival) {
        if (!(await confirm({
          title: tn('net.profiles.noArrivalTitle'), message: tn('net.profiles.noArrivalMsg'),
          detail: gui ? <SurfaceLink surface="webui" to="plugins" className="console-link">{tn('net.profiles.goRelayPlugin')}</SurfaceLink> : <a href="#plugins" className="console-link">{tn('net.profiles.goRelayPlugin')}</a>,
          confirmText: tn('net.profiles.startAnyway'),
        }))) return;
      } else if (action !== 'start' && !(await confirm({
        title: action === 'stop' ? tn('net.profiles.stopTitle') : tn('net.profiles.restartTitle'),
        message: action === 'stop' ? tn('net.profiles.stopMsg') : tn('net.profiles.restartMsg'),
        confirmText: action === 'stop' ? tn('net.profiles.pauseTraffic') : tn('net.profiles.restartNode'), tone: action === 'stop' ? 'danger' : 'primary',
      }))) return;
      if (!(await runtime.run(action))) throw new Error(tn('net.profiles.runtimeChanged'));
      setNotice(action === 'restart' ? restartRequested : action === 'stop' ? tn('net.profiles.trafficPaused') : tn('net.profiles.trafficStarted'));
      if (action !== 'restart') changed();
    });
  }

  const error = [problem, profiles.error].filter(Boolean).join(' ');
  const feedback = notice === restartRequested
    ? restarting || !runtimeKnown || !backend.online ? tn('net.profiles.restartPending') : tn('net.profiles.restartDone', { state: running ? tn('net.profiles.runtimeRunningText') : tn('net.profiles.runtimePausedText') })
    : notice ?? profiles.notice;
  const messages = <>
    {error ? <StateBanner kind="error" message={tn('net.profiles.opFailed')} detail={error} /> : null}
    {feedback ? <p role="status" className="rounded-lg border border-teal-800 bg-teal-950/40 p-2.5 text-sm text-teal-100">{feedback}</p> : null}
  </>;
  const joining = <JoinNetworkForm busy={busy} allowed={canJoin && !pendingRestart} tn={tn} onJoin={join} />;
  let stateText = tn('net.profiles.statePaused');
  if (restarting) stateText = tn('net.profiles.stateRestarting');
  else if (!config) stateText = tn('net.profiles.stateUnknownNet');
  else if (!ready) stateText = tn('net.profiles.stateNoNet');
  else if (pendingRestart) stateText = tn('net.profiles.statePendingRestart');
  else if (!runtimeKnown) stateText = tn('net.profiles.stateRuntimeUnreadable');
  else if (running) stateText = tn('net.profiles.stateRunning');

  const restart = <button type="button" className="console-button console-primary" disabled={blocked || busy || !runtime.canAct('restart')} onClick={() => void run('restart')}>{tn('net.profiles.restartToApply')}</button>;
  const invite = <TemporaryInviteCard disabled={!canInvite} disabledReason={inviteBlockedReason} recordsReadOnly={blocked || restarting} networkRevision={config?.revision} />;
  const draftActive = Boolean(draftBar && (draftBar.dirty || draftBar.changedElsewhere));
  const stickyBanner = tab === 'profiles';
  const bannerStateText = draftBar?.changedElsewhere
    ? tn('net.profiles.bannerConflict')
    : draftBar?.dirty
      ? tn('net.profiles.bannerDirty')
      : stateText;
  // 选中任意档案卡片都展示操作条：切换 / 编辑 / 禁用（仅激活档案）/ 删除（完整控制台）。
  const showSelectedBar = Boolean(selected);

  return <div className="space-y-3">
    {(tab === 'overview' || tab === 'profiles') ? <>
      <section
        className={`console-card space-y-2 ${stickyBanner ? 'console-sticky-banner' : ''}`}
        data-dirty={draftActive ? 'true' : undefined}
        aria-label={tn('net.profiles.bannerAria')}
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex min-w-0 items-center gap-3">
            {active ? <ProfileAvatar profile={active} /> : <span className="console-mark"><Network size={17} aria-hidden="true" /></span>}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="break-words text-base font-semibold">{ready ? active?.name ?? config?.networkName : tn('net.profiles.currentNet')}</h2>
                {draftActive ? (
                  <span className="rounded-full border border-cyan-500/50 bg-cyan-500/15 px-2 py-0.5 text-[11px] font-medium text-cyan-200">
                    {draftBar?.changedElsewhere ? tn('net.profiles.badgeConflict') : tn('net.profiles.badgeDirty')}
                  </span>
                ) : ready && !restarting ? (
                  <span className={`rounded-full border px-2 py-0.5 text-[11px] font-medium ${pendingRestart ? 'border-amber-500/50 bg-amber-500/15 text-amber-200' : running ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200' : 'border-slate-600 bg-slate-800/70 text-slate-300'}`}>
                    {pendingRestart ? tn('net.profiles.badgePendingRestart') : running ? tn('net.profiles.badgeRunning') : tn('net.profiles.badgePaused')}
                  </span>
                ) : null}
              </div>
              <p className="text-xs text-slate-400">{bannerStateText}{active?.temporary ? tn('net.profiles.tempAssistSuffix') : ''}</p>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {draftActive && draftBar ? <>
              <button type="button" className="console-button" disabled={draftBar.busy || !draftBar.canWrite} onClick={draftBar.onValidate}>{tn('net.profiles.validateConfig')}</button>
              <button type="button" className="console-button console-primary" disabled={draftBar.busy || !draftBar.canWrite || !draftBar.dirty || draftBar.changedElsewhere} onClick={draftBar.onSave}>{draftBar.busy ? tn('net.profiles.processing') : draftBar.saveText}</button>
              <button type="button" className="console-button" aria-label={tn('net.profiles.discardDraftAria')} disabled={draftBar.busy} onClick={draftBar.onDiscard}>{tn('net.profiles.discardDraft')}</button>
            </> : <>
              {config && !ready && !restarting ? <>
                <button className="console-button console-primary" type="button" disabled={busy || !canCreate} onClick={() => open('create')}><Plus size={15} aria-hidden="true" />{tn('net.profiles.createNetwork')}</button>
                <button className="console-button" type="button" disabled={busy || !canJoin} onClick={() => open('join')}>{tn('net.profiles.joinNetwork')}</button>
              </> : null}
              {ready && !restarting ? <>
                {/* 邀请设备常驻：暂停期间只是禁用而不是消失（按钮位移会误导下一步操作）；
                    恢复后同一位置的按钮即刻可用。例外：快速面板概览页该位置改为「禁用网络」
                    （概览只做启停/退出类动作，邀请仍在网络管理页的「入网与邀请」里）。 */}
                {gui && tab === 'overview'
                  ? (active ? <button className="console-button console-danger" type="button" disabled={busy || !profiles.canWrite} onClick={() => void disableNetwork(active)}>{tn('net.profiles.disableNetwork')}</button> : null)
                  : <button className="console-button console-primary" type="button" disabled={busy || !canInvite} title={canInvite ? undefined : inviteBlockedReason} onClick={() => open('invite')}>{tn('net.profiles.inviteDevice')}</button>}
                {pendingRestart ? restart : null}
                {!pendingRestart && running ? <>
                  {/* 快速面板的「网络管理 · 档案」页不再重复首屏已有的启停按钮，改为提供完整控制台同款的
                      「重启节点」；其余位置（快速面板概览、完整控制台）一律是「暂停业务流量」。
                      注意必须连 tab 一起判：只判 gui 会把快速面板概览页的按钮也换掉。 */}
                  {gui && tab === 'profiles'
                    ? <button className="console-button" type="button" disabled={blocked || busy || !runtime.canAct('restart')} onClick={() => void run('restart')}>{tn('net.profiles.restartNode')}</button>
                    : <button className="console-button" type="button" disabled={blocked || busy || !runtime.canAct('stop')} onClick={() => void run('stop')}>{tn('net.profiles.pauseTraffic')}</button>}
                </> : null}
                {!pendingRestart && runtimeKnown && !running ? <button type="button" className="console-button console-primary" disabled={blocked || busy || !runtime.canAct('start')} onClick={() => void run('start')}>{tn('net.profiles.resumeTraffic')}</button> : null}
              </> : null}
              {tab === 'overview' && (ready || list.length > 0 || selectedId) ? <a className="console-link" href={gui ? '#network' : '#network-profiles'}>{tn('net.profiles.viewProfiles')}</a> : null}
              {tab === 'profiles' && !gui && ready && !pendingRestart && !restarting ? <button className="console-button" type="button" disabled={blocked || busy || !runtime.canAct('restart')} onClick={() => void run('restart')}>{tn('net.profiles.restartNode')}</button> : null}
              {config?.virtualIpv4 && ready && !pendingRestart ? <CopyText value={config.virtualIpv4.split('/')[0]} label={tn('net.profiles.copyLocalV4')} /> : null}
            </>}
          </div>
        </div>
        {config ? <ListenPortsSummary
          className="w-full"
          config={config}
          status={backend.online && !statusQuery.error ? statusQuery.data : null}
        /> : null}
        {configQuery.error && backend.online ? <p className="w-full break-words text-sm text-rose-200">{configQuery.error}</p> : null}
        {runtime.query.error && backend.online ? <p className="w-full break-words text-sm text-rose-200">{tn('net.profiles.runtimeLoadErr', { error: runtime.query.error })}</p> : null}
        {draftBar?.changedElsewhere ? <StateBanner kind="error" message={tn('net.profiles.conflictBanner')} detail={tn('net.profiles.conflictDetail')} /> : null}
        {draftBar?.rebased && !draftBar.changedElsewhere ? <p className="text-xs text-amber-200">{tn('net.profiles.rebasedNotice')}</p> : null}
        {draftBar?.error ? <StateBanner kind="error" message={tn('net.profiles.configOpFailed')} detail={draftBar.error} /> : null}
        {draftBar?.validation && !draftBar.validation.valid ? <ul role="alert" className="list-disc pl-5 text-sm text-rose-200">{draftBar.validation.errors.map((issue, index) => <li key={`${issue.field}-${index}`}>{issue.field}{locale === 'en-US' ? ': ' : '：'}{issue.message}</li>)}</ul> : null}
        {draftBar?.notice ? <p role="status" className="text-sm text-teal-200">{draftBar.notice}</p> : null}
        {draftBar && !draftBar.dirty && draftBar.requiresRestartNote ? <p className="text-sm text-amber-200">{draftBar.requiresRestartNote}</p> : null}
        {draftBar && !draftBar.canWrite && draftBar.writeDisabledReason ? <p className="text-xs text-slate-400">{draftBar.writeDisabledReason}</p> : null}
      </section>
      {catalog && !active && ready && !restarting ? <section className="console-card flex flex-wrap items-center justify-between gap-2 border-amber-500/50 bg-amber-500/10 text-sm text-amber-100">
        <p>{tn('net.profiles.orphanLead')}<strong className="font-mono">{config?.networkName}</strong>{tn('net.profiles.orphanTail')}</p>
        <button
          type="button"
          className="console-button console-danger"
          disabled={busy || !canCreate}
          onClick={() => void mutate(async () => {
            if (await confirm({
              title: tn('net.profiles.orphanConfirmTitle'),
              message: tn('net.profiles.orphanConfirmMsg'),
              confirmText: tn('net.profiles.orphanConfirmBtn'),
              tone: 'danger',
            })) {
              const ok = await profiles.clearOrphan();
              if (ok) changed();
            }
          })}
        >
          {tn('net.profiles.orphanBtn')}
        </button>
      </section> : null}
      {tab === 'overview' && active?.temporary ? <a className="console-link" href="#network-invites">{tn('net.profiles.viewTempRestore')}</a> : null}
    </> : null}

    {tab === 'profiles' ? <Section title={tn('net.profiles.listTitle')} description={tn('net.profiles.listDesc')} actions={ready ? <button type="button" className="console-button" disabled={busy || !canCreate} onClick={() => open('create')}><Plus size={15} aria-hidden="true" />{tn('net.profiles.createNetwork')}</button> : undefined}>
      {profiles.query.error && !catalog && !profilesTransient ? <StateBanner kind="error" message={tn('net.profiles.loadErrTitle')} detail={profiles.query.error} onRetry={profiles.reload} /> : !catalog ? <p role="status" className="text-sm text-slate-400">{profilesTransient || profiles.query.loading || profiles.query.refreshing ? tn('net.profiles.loadingHint') : tn('net.profiles.unknownCatalog')}</p> : list.length === 0 ? <p className="text-sm text-slate-400">{tn('net.profiles.emptyCatalog')}</p> : <>
        {profiles.query.error ? <p role="status" className="mb-2 flex flex-wrap items-center gap-2 text-xs text-amber-200"><span>{profilesTransient ? tn('net.profiles.refreshTransient') : tn('net.profiles.refreshFailed')}</span><button type="button" className="console-link" onClick={() => profiles.reload()}>{t('common.retry')}</button></p> : null}
        <div className={`grid gap-2 ${gui ? 'grid-cols-1' : 'sm:grid-cols-2 lg:grid-cols-3'}`} role="list" aria-label={tn('net.profiles.listAria')}>
          {list.map((entry) => {
            const isSelected = selected?.id === entry.id;
            return <button
              key={entry.id}
              type="button"
              onClick={() => setSelectedId(entry.id)}
              aria-pressed={isSelected}
              className={`flex items-start gap-2.5 rounded-lg border p-2.5 text-left transition-colors ${isSelected ? 'border-cyan-500/60 bg-cyan-500/10' : 'border-slate-700/80 bg-slate-950/40 hover:border-slate-600'}`}
            >
              <ProfileAvatar profile={entry} />
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate text-sm font-medium text-slate-100">{entry.name}</span>
                  {entry.active ? <span className="rounded-full border border-emerald-500/40 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-200">{running ? tn('net.profiles.badgeRunning') : tn('net.profiles.badgeCurrent')}</span> : null}
                  {entry.temporary ? <span className="rounded-full border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">{tn('net.profiles.badgeTemp')}</span> : null}
                </div>
                <p className="mt-0.5 truncate font-mono text-[11px] text-slate-400">{entry.networkName} · {entry.virtualIpv4}</p>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  {[
                    entry.edgeMode === 'official' ? tn('net.profiles.edgeOfficialTag') : entry.edgeUrl ? tn('net.profiles.edgeCustomTag') : null,
                    entry.relayCount > 0 ? tn('net.profiles.udpRelayCount', { count: entry.relayCount }) : null,
                    entry.seedCount > 0 ? tn('net.profiles.seedCount', { count: entry.seedCount }) : null,
                  ].filter(Boolean).join(' · ') || tn('net.profiles.noRelayTag')}
                </p>
              </div>
            </button>;
          })}
        </div>
        {showSelectedBar && selected ? <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-700/80 bg-slate-950/30 px-3 py-2">
          <div className="min-w-0 space-y-0.5">
            <div className="flex flex-wrap items-center gap-2">
              <strong className="text-sm">{selected.name}</strong>
              <span className="text-xs text-slate-400">{selected.active ? tn('net.profiles.selectedActive') : tn('net.profiles.selectedInactive')}</span>
            </div>
            {selected.conflict ? <p className="text-xs text-amber-200">{tn('net.profiles.subnetConflict', { conflict: selected.conflict })}</p> : null}
          </div>
          <div className="flex flex-wrap gap-2">
            {!selected.active ? <button type="button" className="console-button console-primary" disabled={busy || !canCreate} onClick={() => void switchProfile(selected)}>{tn('net.profiles.switchTo')}</button> : null}
            <button type="button" className="console-button" disabled={busy || !profiles.canWrite} onClick={() => setEditing(true)}>{tn('net.profiles.editBtn')}</button>
            {selected.active ? <button type="button" className="console-button console-danger" disabled={busy || !profiles.canWrite} onClick={() => void disableNetwork(selected)}>{tn('net.profiles.disableNetwork')}</button> : null}
            {!gui ? <button type="button" className="console-button console-danger" disabled={busy || !canCreate} onClick={() => void mutate(async () => {
              if (await confirm({
                title: selected.active ? tn('net.profiles.deleteActiveTitle', { name: selected.name }) : tn('net.profiles.deleteInactiveTitle', { name: selected.name }),
                message: selected.active
                  ? tn('net.profiles.deleteActiveMsg')
                  : tn('net.profiles.deleteInactiveMsg'),
                confirmText: selected.active ? tn('net.profiles.deleteActiveConfirm') : tn('net.profiles.deleteInactiveConfirm'),
                tone: 'danger',
              })) {
                const ok = await profiles.remove(selected.id, selected.active);
                if (ok && selected.active) changed();
              }
            })}>{tn('net.profiles.deleteInactiveConfirm')}</button> : null}
          </div>
        </div> : null}
      </>}
    </Section> : null}

    {tab === 'invites' ? <>
      <TemporaryAssistBanner active={active} disabled={blocked || restarting} />
      <div className={`grid gap-3 ${gui ? 'grid-cols-1' : 'lg:grid-cols-2'}`}>
        <Section
          title={tn('net.profiles.joinSectionTitle')}
          description={tn('net.profiles.joinSectionDesc')}
          actions={pendingRestart && !restarting ? restart : ready && !running && !restarting ? <button type="button" className="console-button console-primary" disabled={blocked || busy || !runtime.canAct('start')} onClick={() => void run('start')}>{tn('net.profiles.resumeTraffic')}</button> : undefined}
        >
          {restarting ? <p role="status" className="text-sm text-slate-400">{tn('net.profiles.restartingWait')}</p> : pendingRestart ? <p className="text-sm text-amber-200">{tn('net.profiles.restartBeforeJoin')}</p> : joining}
        </Section>
        <Section title={tn('net.profiles.inviteSectionTitle')} description={tn('net.profiles.inviteSectionDesc')}>
          {invite}
        </Section>
      </div>
      {gui ? null : <NetworkKeyRotation configured={ready && !blocked && !restarting && !pendingRestart} />}
      {/* 准入审批与密码学吊销唯一写入口已收归「安全 → 访问与 ACL」，此处仅留入口指引（杜绝双写）。 */}
      {gui ? null : (
        <Section
          title={locale === 'zh-CN' ? '设备准入与密码学吊销' : 'Device Admission & Revocation'}
          description={locale === 'zh-CN'
            ? '准入策略切换、待批准新设备审批与按设备吊销已统一移至安全中心管理，避免两处修改互相覆盖。'
            : 'Admission policy, device approvals, and cryptographic revocation are now managed in Security to avoid duplicate write entry points.'}
        >
          <a href="#security-access" className="console-link">
            {locale === 'zh-CN' ? '前往「安全 → 访问与 ACL」管理设备准入与吊销 →' : 'Manage device admission & revocation in Security → Access & ACL →'}
          </a>
        </Section>
      )}
      {pendingRestart && !restarting ? restart : null}
    </> : null}

    {pendingRestart && runtime.runtime?.supportsRestart === false ? <p className="text-sm text-amber-200">{tn('net.profiles.noRestartSupport')}</p> : null}

    {!dialog && !editing ? messages : null}
    <Modal open={dialog !== null} onClose={() => { if (!busy) setDialog(null); }} title={dialog === 'create' ? tn('net.profiles.createNetwork') : dialog === 'join' ? tn('net.profiles.joinNetwork') : tn('net.profiles.inviteDevice')} closeOnBackdrop={!busy}>
      {dialog === 'create' ? <CreateNetworkForm busy={busy} allowed={canCreate} replacing={ready} hasArrival={hasArrival} showAdvanced suggestedIpv4={catalog?.suggestedVirtualIpv4} currentListen={config?.listen} tn={tn} onCreate={create} /> : null}
      {dialog === 'join' ? joining : null}
      {dialog === 'invite' ? invite : null}
      <div className="mt-3 space-y-2">{messages}</div>
    </Modal>
    <Modal open={editing && selected !== null} onClose={() => { if (!busy) setEditing(false); }} title={selected ? tn('net.profiles.editModalTitle', { name: selected.name }) : tn('net.profiles.editBtn')} closeOnBackdrop={!busy}>
      {selected ? <ProfileEditForm key={`${selected.id}:${selected.updatedAtMs}`} profile={selected} busy={busy} allowed={profiles.canWrite} tn={tn} cancelText={t('common.cancel')} onSave={saveEdit} onCancel={() => setEditing(false)} /> : null}
      <div className="mt-3 space-y-2">{messages}</div>
    </Modal>
    {confirmDialog}
  </div>;
}
