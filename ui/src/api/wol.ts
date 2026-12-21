/**
 * 远程开机（Wake-on-LAN）前端纯函数辅助：状态标签、脱敏与时间格式化。
 *
 * 纪律：`unknown` 一律显示为「未确认」，绝不显示成通过；状态徽章同时带文字，
 * 不只靠颜色传达信息。
 */

import type { WolCheckState, WolOverall } from './types.ts';
import { formatDateTime, readAppliedLocale, type Locale } from '../i18n/core.ts';
import { tNet } from '../i18n/network.ts';

/** MAC 脱敏显示：`AA:BB:**:**:EE:FF`。 */
export function maskMac(mac: string): string {
  const compact = mac.trim().replace(/[:-]/g, '').toUpperCase();
  if (!/^[0-9A-F]{12}$/.test(compact)) return '**';
  return `${compact.slice(0, 2)}:${compact.slice(2, 4)}:**:**:${compact.slice(8, 10)}:${compact.slice(10, 12)}`;
}

export function wolCheckLabel(state: WolCheckState, locale: Locale = readAppliedLocale()): string {
  switch (state) {
    case 'enabled':
      return tNet('net.wol.check.enabled', undefined, locale);
    case 'disabled':
      return tNet('net.wol.check.disabled', undefined, locale);
    case 'unsupported':
      return tNet('net.wol.check.unsupported', undefined, locale);
    default:
      return tNet('net.wol.check.unknown', undefined, locale);
  }
}

export function wolOverallLabel(overall: WolOverall, locale: Locale = readAppliedLocale()): string {
  switch (overall) {
    case 'ready':
      return tNet('net.wol.overall.ready', undefined, locale);
    case 'needs_attention':
      return tNet('net.wol.overall.needs_attention', undefined, locale);
    case 'unsupported':
      return tNet('net.wol.overall.unsupported', undefined, locale);
    default:
      return tNet('net.wol.overall.unknown', undefined, locale);
  }
}

export function wolAttemptLabel(result?: string | null, locale: Locale = readAppliedLocale()): string {
  switch (result) {
    case 'sending':
      return tNet('net.wol.attempt.sending', undefined, locale);
    case 'waiting':
      return tNet('net.wol.attempt.waiting', undefined, locale);
    case 'online':
      return tNet('net.wol.attempt.online', undefined, locale);
    case 'timeout':
      return tNet('net.wol.attempt.timeout', undefined, locale);
    case 'failed':
      return tNet('net.wol.attempt.failed', undefined, locale);
    default:
      return tNet('net.wol.attempt.none', undefined, locale);
  }
}

export function formatWolTime(ms?: number | null, locale: Locale = readAppliedLocale()): string {
  if (!ms) return '—';
  return formatDateTime(ms, { hour12: false }, locale);
}
