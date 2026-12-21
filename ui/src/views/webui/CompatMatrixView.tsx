/**
 * WebUI 兼容项矩阵：第三方面板功能 / 设置的只读映射。
 *
 * 本页不是配置页，不提供任何开关；筛选只影响展示。
 */

import { useMemo, useState } from 'react';
import { Filter, ListChecks, Search } from 'lucide-react';
import type { CapabilityStatus } from '../../api/types';
import { CAPABILITY_STATUS_ORDER } from '../../api/capabilities';
import { CapabilityBadge, Section } from '../../components';
import {
  COMPAT_CATEGORIES,
  COMPAT_ITEMS,
  compatCategoryLabel,
  compatItemName,
  compatItemNote,
  compatScopeLabel,
  compatStatusLabel,
  type CompatibilityItem,
} from '../../data/compatibility';
import { parseWebRoute, webPageInfo, webPageLabelKey, webTabLabelKey, type WebFragment } from '../../navigation';
import { translateFor, useI18n, type Locale } from '../../i18n';
import { tNet, type NetworkKey } from '../../i18n/network.ts';

type StatusFilter = CapabilityStatus | 'all';

const destinations: Record<string, WebFragment> = {
  'network-name': 'network-profiles', 'device-name': 'network-profiles', 'node-id': 'overview-list',
  'initial-peers': 'network-profiles', 'node-lifecycle': 'network-profiles', 'node-restart': 'network-profiles',
  'config-import-export': 'network-revisions', 'config-validate': 'network-revisions', 'config-revision': 'network-revisions',
  topology: 'overview', 'path-explain': 'overview-list', 'virtual-ipv4': 'network-profiles', 'virtual-ipv6': 'network-profiles',
  'subnet-proxy': 'network-profiles', 'route-table': 'routing-table', 'manual-route': 'routing-table', 'exit-node': 'routing-exit',
  'custom-relay': 'network-profiles', transports: 'routing-transport', 'p2p-stun': 'optimize-stun', 'port-forward': 'network-profiles', mtu: 'network-profiles',
  'e2e-encryption': 'security-access', 'key-rotation': 'network-invites', acl: 'security-access', sandbox: 'security-sandbox', approval: 'security-approvals',
  'control-token': 'settings-access', 'plugin-trust': 'plugins', audit: 'security-audit', 'service-mode': 'service-process',
  logs: 'diagnostics-logs', 'cloud-console': 'service-registration', telemetry: 'diagnostics-events', i18n: 'settings-access', theme: 'settings-access',
  'agent-federation': 'agents-tools', 'agent-schedule': 'agents-tasks', plugins: 'plugins',
};

export function CompatMatrixView() {
  const { locale, t } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const [keyword, setKeyword] = useState('');
  const [category, setCategory] = useState<string>('all');
  const [status, setStatus] = useState<StatusFilter>('all');

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return COMPAT_ITEMS.filter((item) => {
      if (category !== 'all' && item.category !== category) return false;
      if (status !== 'all' && item.status !== status) return false;
      if (!kw) return true;
      const locName = compatItemName(item, locale).toLowerCase();
      const locCat = compatCategoryLabel(item.category, locale).toLowerCase();
      const locNote = compatItemNote(item, locale).toLowerCase();
      return (
        locName.includes(kw) ||
        locCat.includes(kw) ||
        locNote.includes(kw) ||
        item.name.toLowerCase().includes(kw) ||
        item.category.toLowerCase().includes(kw) ||
        item.note.toLowerCase().includes(kw)
      );
    });
  }, [keyword, category, status, locale]);

  return (
    <div className="space-y-5">
      <Section
        title={tn('net.compat.view.title')}
        description={tn('net.compat.view.desc')}
        icon={<ListChecks className="h-4 w-4" />}
        actions={
          <span className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 font-mono text-[10px] text-slate-500">
            <Filter aria-hidden="true" className="h-3 w-3" />
            {tn('net.compat.view.count', { count: filtered.length })}
          </span>
        }
      >
        <div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap">
          <label className="relative min-w-0 flex-1 sm:min-w-[220px]">
            <span className="sr-only">{tn('net.compat.view.searchLabel')}</span>
            <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <input
              type="search"
              value={keyword}
              onChange={(event) => setKeyword(event.target.value)}
              placeholder={tn('net.compat.view.searchPlaceholder')}
              className="w-full rounded-md border border-slate-700 bg-slate-950/70 py-1.5 pl-8 pr-2.5 text-xs text-slate-200 placeholder:text-slate-600"
            />
          </label>
          <label className="text-[11px] text-slate-500">
            <span className="sr-only">{tn('net.compat.view.filterCatLabel')}</span>
            <select
              value={category}
              onChange={(event) => setCategory(event.target.value)}
              className="w-full rounded-md border border-slate-700 bg-slate-950/70 px-2 py-1.5 text-xs text-slate-300 sm:w-auto"
            >
              <option value="all">{tn('net.compat.view.allCategories')}</option>
              {COMPAT_CATEGORIES.map((item) => (
                <option key={item} value={item}>
                  {compatCategoryLabel(item, locale)}
                </option>
              ))}
            </select>
          </label>
          <label className="text-[11px] text-slate-500">
            <span className="sr-only">{tn('net.compat.view.filterStatusLabel')}</span>
            <select
              value={status}
              onChange={(event) => setStatus(event.target.value as StatusFilter)}
              className="w-full rounded-md border border-slate-700 bg-slate-950/70 px-2 py-1.5 text-xs text-slate-300 sm:w-auto"
            >
              <option value="all">{tn('net.compat.view.allStatuses')}</option>
              {CAPABILITY_STATUS_ORDER.filter((key) => COMPAT_ITEMS.some((item) => item.status === key)).map((key) => (
                <option key={key} value={key}>
                  {compatStatusLabel(key, locale)}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="mt-4 overflow-x-auto" tabIndex={0} role="region" aria-label={tn('net.compat.view.tableRegion')}>
          <table className="w-full min-w-[680px] border-collapse text-left">
            <caption className="sr-only">{tn('net.compat.view.tableCaption')}</caption>
            <thead>
              <tr className="border-b border-slate-700 text-[10px] uppercase tracking-wider text-slate-500">
                <th scope="col" className="px-2 py-2 font-medium">{tn('net.compat.view.colFeature')}</th>
                <th scope="col" className="px-2 py-2 font-medium">{tn('net.compat.view.colCategory')}</th>
                <th scope="col" className="px-2 py-2 font-medium">{tn('net.compat.view.colEntry')}</th>
                <th scope="col" className="px-2 py-2 font-medium">{tn('net.compat.view.colStatus')}</th>
                <th scope="col" className="px-2 py-2 font-medium">{tn('net.compat.view.colNote')}</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((item) => (
                <MatrixRow key={item.id} item={item} locale={locale} t={t} />
              ))}
            </tbody>
          </table>
          {filtered.length === 0 ? (
            <div className="px-3 py-10 text-center text-xs text-slate-500">
              {tn('net.compat.view.empty')}
            </div>
          ) : null}
        </div>
      </Section>

    </div>
  );
}

function MatrixRow({ item, locale, t }: { item: CompatibilityItem; locale: Locale; t: ReturnType<typeof useI18n>['t'] }) {
  const destination = destinations[item.id];
  const route = destination ? parseWebRoute(destination) : null;
  const page = route ? webPageInfo(route.view) : null;
  const pageLabel = route ? t(webPageLabelKey(route.view)) : page?.label;
  const rawTabLabel = page?.tabs.find(([id]) => id === route?.tab)?.[1];
  const tabKey = route?.tab ? webTabLabelKey(route.view, route.tab) : null;
  const translatedTab = tabKey ? translateFor(locale, tabKey) : null;
  const tabLabel = translatedTab && translatedTab !== tabKey ? translatedTab : rawTabLabel;
  return (
    <tr className="table-row-hover border-b border-slate-800/70 align-top last:border-b-0">
      <td className="px-2 py-2.5">
        <div className="text-xs font-medium text-slate-200">{compatItemName(item, locale)}</div>
      </td>
      <td className="px-2 py-2.5 text-[11px] text-slate-500">{compatCategoryLabel(item.category, locale)}</td>
      <td className="px-2 py-2.5">
        <span className="rounded border border-slate-700 bg-slate-950/60 px-1.5 py-0.5 text-[10px] text-slate-400">
          {item.id === 'auto-update' ? 'CLI' : compatScopeLabel(item.scope, locale)}
        </span>
        {destination && page ? <a className="mt-1 inline-flex items-center text-xs text-cyan-200 hover:underline" href={`#${destination}`}>{pageLabel}{tabLabel ? ` · ${tabLabel}` : ''}</a> : null}
      </td>
      <td className="px-2 py-2.5">
        <CapabilityBadge status={item.status} />
      </td>
      <td className="max-w-[420px] px-2 py-2.5 text-[11px] leading-relaxed text-slate-400">{compatItemNote(item, locale)}</td>
    </tr>
  );
}
