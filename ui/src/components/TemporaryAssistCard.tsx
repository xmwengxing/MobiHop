import { KeyRound, LogOut } from 'lucide-react';
import { bumpRefreshVersion } from '../api/fallback';
import type { NetworkProfile } from '../api/types';
import { useInviteSessions } from '../hooks/useInviteSessions';
import { useConfirm } from './Modal';
import { Section } from './Section';
import { StateBanner } from './StateBanner';
import { formatDateTime, useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

export function NetworkKeyRotation({ configured }: { configured: boolean }) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey) => tNet(key, undefined, locale);
  const invites = useInviteSessions(false);
  const [confirm, confirmDialog] = useConfirm();

  async function rotate() {
    const approved = await confirm({
      title: tn('net.assist.rotateTitle'),
      message: tn('net.assist.rotateMsg'),
      confirmText: tn('net.assist.rotateConfirm'),
      tone: 'danger',
    });
    if (approved && await invites.rotateKey()) bumpRefreshVersion();
  }

  return <Section title={tn('net.assist.rotateSectionTitle')} description={tn('net.assist.rotateSectionDesc')}>
    <button type="button" className="console-button console-danger" disabled={!configured || !invites.canWrite || invites.pending !== null} onClick={() => void rotate()}>
      <KeyRound size={15} aria-hidden="true" />{tn('net.assist.rotateBtn')}
    </button>
    {invites.error ? <StateBanner kind="error" message={tn('net.assist.rotateFailed')} detail={invites.error} /> : null}
    {invites.notice ? <p className="mt-2 text-sm" role="status">{invites.notice}</p> : null}
    {confirmDialog}
  </Section>;
}

export function TemporaryAssistBanner({ active, disabled }: { active?: NetworkProfile; disabled?: boolean }) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const invites = useInviteSessions(false);
  const [confirm, confirmDialog] = useConfirm();
  if (!active?.temporary && !invites.notice && !invites.error) return null;

  async function endTemporary() {
    const approved = await confirm({
      title: tn('net.assist.endTitle'),
      message: tn('net.assist.endMsg'),
      detail: tn('net.assist.endDetail'),
      confirmText: tn('net.assist.endBtn'),
      tone: 'danger',
    });
    if (approved && await invites.endTemporary()) bumpRefreshVersion();
  }

  return <Section
    title={tn('net.assist.tempTitle')}
    description={active?.temporary && active.expiresAtMs ? tn('net.assist.expiresAt', { time: formatDateTime(active.expiresAtMs, undefined, locale) }) : undefined}
  >
    {active?.temporary ? <div className="flex flex-wrap items-center justify-between gap-2">
      <p className="break-words text-sm">{active.name}</p>
      <button type="button" className="console-button" disabled={disabled || !invites.canWrite || invites.pending !== null} onClick={() => void endTemporary()}>
        <LogOut size={15} aria-hidden="true" />{tn('net.assist.endBtn')}
      </button>
    </div> : null}
    {invites.error ? <StateBanner kind="error" message={tn('net.assist.endFailed')} detail={invites.error} /> : null}
    {invites.notice ? <p className="mt-2 text-sm" role="status">{invites.notice}</p> : null}
    {confirmDialog}
  </Section>;
}
