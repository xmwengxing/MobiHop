/**
 * 快速面板的「邀请设备」：生成链接 + 二维码弹窗 + 受邀设备列表 + 只断开某一台。
 *
 * 与完整 WebUI 的 `TemporaryAssistCard` 共用同一组接口；这里刻意不提供轮换密钥，
 * 避免新手面板出现「永久吊销」这种重决策。链接只存在组件内，不写入 localStorage。
 *
 * 布局约束：快速面板可视面积有限，二维码不再常驻占位，改为按需弹窗；
 * 有效期留空表示永久有效（后端 `ttlSecs = 0`，链接载荷不写 `exp`）。
 */

import { useEffect, useId, useState } from 'react';
import { CheckCircle2, Clock, Link2Off, QrCode, ShieldOff } from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import { createNodeInvite } from '../api/client';
import type { InviteGuestInfo, InviteSessionInfo, NodeInvite } from '../api/types';
import { useInviteSessions } from '../hooks/useInviteSessions';
import { CopyButton } from './CopyButton';
import { InfoTip } from './InfoTip';
import { Modal, useConfirm } from './Modal';
import { formatDateTime, useI18n, type Locale } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

function formatTime(ms: number, locale: Locale): string {
  if (!ms) return '—';
  return formatDateTime(ms, { hour12: false }, locale);
}

function remaining(expiresAtMs: number, locale: Locale): string {
  if (expiresAtMs === 0) return tNet('net.invite.permanent', undefined, locale);
  const diff = expiresAtMs - Date.now();
  if (diff <= 0) return tNet('net.invite.expired', undefined, locale);
  const minutes = Math.ceil(diff / 60_000);
  if (minutes < 60) return tNet('net.invite.remMinutes', { minutes }, locale);
  const hours = Math.floor(minutes / 60);
  const days = Math.ceil(hours / 24);
  if (days > 30) return tNet('net.invite.longTerm', undefined, locale);
  if (hours >= 48) return tNet('net.invite.remDays', { days }, locale);
  const rest = minutes % 60;
  return rest
    ? tNet('net.invite.remHoursMins', { hours, mins: rest }, locale)
    : tNet('net.invite.remHours', { hours }, locale);
}

function GuestRow({
  guest,
  canWrite,
  pending,
  onDisconnect,
  onUnblock,
  tn,
}: {
  guest: InviteGuestInfo;
  canWrite: boolean;
  pending: boolean;
  onDisconnect: () => void;
  onUnblock: () => void;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
}) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-2 rounded border border-slate-800 px-2 py-1.5 text-[11px]">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <span className="truncate text-slate-200">{guest.alias || tn('net.invite.unnamed')}</span>
        <span className="font-mono text-slate-500">{guest.virtualIpv4 || guest.nodeId}</span>
        <span
          className={`rounded-full border px-1.5 py-px text-[10px] ${
            guest.blocked
              ? 'border-rose-500/30 bg-rose-500/10 text-rose-200'
              : guest.online
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                : 'border-slate-700 text-slate-400'
          }`}
        >
          {guest.blocked ? tn('net.invite.blocked') : guest.online ? tn('net.invite.online') : tn('net.invite.offline')}
        </span>
      </div>
      {guest.blocked ? (
        <button
          type="button"
          onClick={onUnblock}
          disabled={!canWrite || pending}
          className="rounded-lg border border-emerald-500/30 px-2 py-1 text-[11px] text-emerald-200 hover:bg-emerald-500/10 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <CheckCircle2 className="mr-1 inline h-3 w-3" /> {tn('net.invite.unblock')}
        </button>
      ) : (
        <button
          type="button"
          onClick={onDisconnect}
          disabled={!canWrite || pending}
          className="rounded-lg border border-rose-500/30 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/10 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <ShieldOff className="mr-1 inline h-3 w-3" /> {tn('net.invite.disconnect')}
        </button>
      )}
    </li>
  );
}

function SessionRow({
  session,
  canWrite,
  pending,
  onDisconnect,
  onUnblock,
  onRevoke,
  locale,
  tn,
}: {
  session: InviteSessionInfo;
  canWrite: boolean;
  pending: boolean;
  onDisconnect: (nodeId: string) => void;
  onUnblock: (nodeId: string) => void;
  onRevoke: () => void;
  locale: Locale;
  tn: (key: NetworkKey, params?: Record<string, string | number>) => string;
}) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/40 p-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2 text-[11px]">
          <Clock className="h-3.5 w-3.5 text-cyan-300" />
          <span className="font-mono text-slate-300">{session.id}</span>
          <span className="text-slate-600">{formatTime(session.createdAtMs, locale)}</span>
          <span
            className={`rounded-full border px-1.5 py-px text-[10px] ${
              session.active
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                : 'border-slate-700 bg-slate-900 text-slate-400'
            }`}
          >
            {session.revoked ? tn('net.invite.revoked') : session.active ? remaining(session.expiresAtMs, locale) : tn('net.invite.ended')}
          </span>
        </div>
        <button
          type="button"
          onClick={onRevoke}
          disabled={!canWrite || session.revoked || pending}
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-rose-500/40 hover:text-rose-200 disabled:cursor-not-allowed disabled:opacity-50"
        >
          <Link2Off className="h-3 w-3" /> {tn('net.invite.revokeSession')}
        </button>
      </div>
      {session.guests.length === 0 ? (
        <p className="mt-2 text-[11px] text-slate-500">{tn('net.invite.noGuests')}</p>
      ) : (
        <ul className="mt-2 space-y-1.5">
          {session.guests.map((guest) => (
            <GuestRow
              key={guest.nodeId}
              guest={guest}
              canWrite={canWrite}
              pending={pending}
              onDisconnect={() => onDisconnect(guest.nodeId)}
              onUnblock={() => onUnblock(guest.nodeId)}
              tn={tn}
            />
          ))}
        </ul>
      )}
    </div>
  );
}

/** 快速面板的邀请面板；只调用真实控制 API。 */
export function TemporaryInviteCard({
  disabled = false,
  disabledReason,
  networkRevision,
  recordsReadOnly = false,
}: {
  disabled?: boolean;
  disabledReason?: string;
  networkRevision?: string;
  recordsReadOnly?: boolean;
} = {}) {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const invites = useInviteSessions();
  const [confirm, confirmDialog] = useConfirm();
  const [invite, setInvite] = useState<NodeInvite | null>(null);
  const [ttlHours, setTtlHours] = useState('2');
  const [qrOpen, setQrOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const ttlId = useId();

  useEffect(() => {
    setInvite(null);
    setQrOpen(false);
  }, [networkRevision]);

  const activeSessions = invites.sessions.filter((session) => session.active);
  const inactiveSessions = invites.sessions.filter((session) => !session.active);
  const canManage = invites.canWrite && !invites.error && !recordsReadOnly;

  /** 解析小时输入：空 = 永久（0）；非法 / 超出 24 小时返回 null。 */
  function parseTtlHours(): number | null {
    const raw = ttlHours.trim();
    if (!raw) return 0;
    const hours = Number(raw);
    if (!Number.isFinite(hours) || hours <= 0 || hours > 24) return null;
    return Math.max(300, Math.round(hours * 3600));
  }

  async function generate() {
    if (busy || disabled || !invites.canWrite) return;
    const ttl = parseTtlHours();
    if (ttl === null) {
      setLocalError(tn('net.invite.badTtl'));
      return;
    }
    const ok = await confirm({
      title: tn('net.invite.genTitle'),
      message: tn('net.invite.genMsg'),
      detail:
        ttl === 0
          ? tn('net.invite.genDetailPerm')
          : tn('net.invite.genDetailTtl', { ttl: remaining(Date.now() + ttl * 1000, locale).replace(tn('net.invite.remPrefix'), '') }),
      confirmText: tn('net.invite.genConfirm'),
    });
    if (!ok) return;
    setBusy(true);
    setLocalError(null);
    try {
      setInvite(await createNodeInvite(ttl));
      invites.reload();
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function revoke(sessionId: string) {
    if (!canManage) return;
    const ok = await confirm({
      title: tn('net.invite.revokeTitle'),
      message: tn('net.invite.revokeMsg'),
      detail: tn('net.invite.revokeDetail'),
      confirmText: tn('net.invite.revokeConfirm'),
      tone: 'danger',
    });
    if (!ok) return;
    if (await invites.revoke(sessionId) && (!invite?.sessionId || invite.sessionId === sessionId)) {
      setInvite(null);
      setQrOpen(false);
    }
  }

  async function disconnect(sessionId: string, nodeId: string) {
    if (!canManage) return;
    const ok = await confirm({
      title: tn('net.invite.disconnectTitle'),
      message: tn('net.invite.disconnectMsg'),
      detail: tn('net.invite.disconnectDetail'),
      confirmText: tn('net.invite.disconnect'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusyId(nodeId);
    try {
      await invites.disconnect(sessionId, nodeId);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-end gap-2">
        <details className="min-w-0">
          <summary className="cursor-pointer text-xs text-slate-300">{tn('net.invite.ttlSummary')}</summary>
          <span className="flex items-center gap-1 text-[10px] uppercase tracking-wider text-slate-500">
            <label htmlFor={ttlId}>{tn('net.invite.ttlLabel')}</label>
            <InfoTip text={tn('net.invite.ttlTip')} />
          </span>
          <input
            id={ttlId}
            value={ttlHours}
            onChange={(event) => setTtlHours(event.target.value)}
            disabled={disabled || busy}
            inputMode="decimal"
            placeholder={tn('net.invite.ttlPlaceholder')}
            aria-label={tn('net.invite.ttlAria')}
            className="mt-1 w-32 rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-2 text-xs text-slate-200 placeholder:text-slate-600 disabled:cursor-not-allowed disabled:opacity-60"
          />
        </details>
        <button
          type="button"
          onClick={() => void generate()}
          disabled={disabled || !invites.canWrite || busy || invites.pending !== null}
          title={
            disabled
              ? disabledReason
              : !invites.canWrite
                ? tn('net.invite.noCapTitle')
                : undefined
          }
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-medium ${
            !invites.canWrite || busy || invites.pending !== null
              ? 'cursor-not-allowed border-slate-700 bg-slate-900 text-slate-500 opacity-60'
              : 'border-cyan-500/40 bg-cyan-500/10 text-cyan-100 hover:bg-cyan-500/20'
          }`}
        >
          <QrCode className="h-3.5 w-3.5" /> {busy ? tn('net.invite.generating') : invite ? tn('net.invite.regenerate') : tn('net.invite.generate')}
        </button>
        {disabled && disabledReason ? <p className="w-full text-xs text-slate-400">{disabledReason}</p> : null}
      </div>

      {invite && !disabled && (invite.expiresAtMs == null || invite.expiresAtMs > Date.now()) ? (
        <div className="rounded-lg border border-cyan-500/20 bg-cyan-500/[0.04] p-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[10px] text-emerald-200">
              {invite.expiresAtMs == null ? tn('net.invite.permanent') : remaining(invite.expiresAtMs, locale)}
            </span>
            <span className="min-w-0 text-[10px] text-slate-500">
              {invite.networkName} · {(() => {
                const parts: string[] = [];
                if ((invite.edgeRoomCount ?? 0) > 0) parts.push(tn('net.invite.partEdge', { count: invite.edgeRoomCount ?? 0 }));
                if (invite.blindRelayCount > 0) parts.push(tn('net.invite.partRelay', { count: invite.blindRelayCount }));
                if (invite.seedCount > 0) parts.push(tn('net.invite.partSeed', { count: invite.seedCount }));
                return parts.length > 0 ? parts.join(' / ') : tn('net.invite.partFallback', { seeds: invite.seedCount, relays: invite.blindRelayCount });
              })()}
            </span>
            <div className="ml-auto flex items-center gap-1.5">
              <CopyButton value={invite.uri} text={tn('net.invite.copyLink')} label={tn('net.invite.copyLinkAria')} size="sm" />
              <button
                type="button"
                onClick={() => setQrOpen(true)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 hover:text-cyan-200"
              >
                <QrCode className="h-3 w-3" /> {tn('net.invite.qrBtn')}
              </button>
            </div>
          </div>
          <p className="mt-1 flex items-center gap-1 text-[10px] text-amber-200/80">
            {tn('net.invite.secretWarning')}
            <InfoTip
              text={invite.warning}
              side="right"
            />
          </p>
        </div>
      ) : null}

      <div className="space-y-2">
        {invites.loading ? <p className="text-xs text-slate-400">{tn('net.invite.loading')}</p> : invites.error ? null : activeSessions.length === 0 ? (
          <p className="rounded-lg border border-dashed border-slate-800 px-3 py-3 text-center text-[11px] text-slate-500">
            {tn('net.invite.emptySessions')}
          </p>
        ) : (
          activeSessions.map((session) => (
            <SessionRow
              key={session.id}
              session={session}
              canWrite={canManage}
              pending={busyId !== null || invites.pending !== null}
              onDisconnect={(nodeId) => void disconnect(session.id, nodeId)}
              onUnblock={(nodeId) => void invites.unblock(session.id, nodeId)}
              onRevoke={() => void revoke(session.id)}
              locale={locale}
              tn={tn}
            />
          ))
        )}
        {inactiveSessions.length > 0 ? (
          <details className="rounded-lg border border-slate-800 bg-slate-950/30 px-2.5 py-2">
            <summary className="cursor-pointer text-[11px] text-slate-500">
              {tn('net.invite.historySummary', { count: inactiveSessions.length })}
            </summary>
            <div className="mt-2 space-y-2">
              {inactiveSessions.map((session) => (
                <SessionRow
                  key={session.id}
                  session={session}
                  canWrite={canManage}
                  pending={busyId !== null || invites.pending !== null}
                  onDisconnect={(nodeId) => void disconnect(session.id, nodeId)}
                  onUnblock={(nodeId) => void invites.unblock(session.id, nodeId)}
                  onRevoke={() => void revoke(session.id)}
                  locale={locale}
                  tn={tn}
                />
              ))}
            </div>
          </details>
        ) : null}
      </div>

      {localError || invites.error || invites.notice ? (
        <p
          className={`rounded-lg border px-2.5 py-1.5 text-[11px] ${
            localError || invites.error
              ? 'border-rose-500/30 bg-rose-500/5 text-rose-200'
              : 'border-emerald-500/30 bg-emerald-500/5 text-emerald-200'
          }`}
        >
          {localError ?? invites.error ?? invites.notice}
        </p>
      ) : null}

      <Modal
        open={qrOpen && !disabled && invite !== null && (invite.expiresAtMs == null || invite.expiresAtMs > Date.now())}
        onClose={() => setQrOpen(false)}
        title={tn('net.invite.qrTitle')}
        description={
          invite
            ? `${invite.networkName} · ${invite.expiresAtMs == null ? tn('net.invite.permanent') : remaining(invite.expiresAtMs, locale)}`
            : undefined
        }
        icon={QrCode}
        size="sm"
        footer={
          <button
            type="button"
            onClick={() => setQrOpen(false)}
            className="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            {t('common.close')}
          </button>
        }
      >
        {invite ? (
          <div className="flex flex-col items-center gap-3">
            <div className="rounded-xl bg-white p-3">
              <QRCodeSVG
                value={invite.uri}
                size={220}
                level="M"
                marginSize={2}
                bgColor="#ffffff"
                fgColor="#0f172a"
                title={tn('net.invite.qrSvgTitle')}
              />
            </div>
            <p className="text-center text-[11px] leading-relaxed text-amber-200/80">
              {tn('net.invite.qrWarning')}
            </p>
          </div>
        ) : null}
      </Modal>

      {confirmDialog}
    </div>
  );
}
