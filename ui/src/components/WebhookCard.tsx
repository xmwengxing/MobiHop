/**
 * 完整 WebUI 的「事件推送出口（Webhook）」配置（P1-5）。
 *
 * 语义边界必须讲清楚，否则会被误读成「事件已经安全送达」：
 * - 这是**把本机事件主动推给外部系统**：事件内容含节点 ID、对端与链路状态，
 *   按本机敏感信息对待，投递前请确认接收方可信。
 * - **密钥只写**：创建时填一次，之后任何读接口都只给掩码；改密钥就是覆盖。
 * - **不保证送达**：队列满会丢弃并计数（绝不反压事件日志），
 *   投递失败按指数退避重试，4xx 视为配置错误立即放弃。
 * - **签名可验证**：接收方须同时校验 `X-MobiHop-Signature` 与 `X-MobiHop-Timestamp`
 *   窗口；只验签名不验时间戳等于没防重放。
 *
 * 只在完整 WebUI 提供（专业操作会向外部发数据；按「专业开关只进 WebUI」纪律
 * 快速面板不重复入口）。
 */

import { useState } from 'react';
import { Send, Trash2, Webhook as WebhookIcon } from 'lucide-react';
import {
  createWebhook,
  deleteWebhook,
  fetchWebhooks,
  testWebhook,
  updateWebhook,
} from '../api/client';
import type {
  ObservabilityEventKind,
  WebhookEndpoint,
  WebhookSeverity,
} from '../api/types';
import { useApi } from '../hooks/useApi';
import { useCapabilities } from '../hooks/useCapabilities';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { CapabilityBadge } from './CapabilityBadge';
import { useConfirm } from './Modal';
import { Section } from './Section';

/** 全部事件类别（与后端 `EventKind::ALL` 一致）。 */
const ALL_KINDS: { id: ObservabilityEventKind; labelKey: AgentsMessageKey }[] = [
  { id: 'peer_up', labelKey: 'webhook.kind.peer_up' },
  { id: 'peer_down', labelKey: 'webhook.kind.peer_down' },
  { id: 'transport_degraded', labelKey: 'webhook.kind.transport_degraded' },
  { id: 'transport_recovered', labelKey: 'webhook.kind.transport_recovered' },
  { id: 'relay_healed', labelKey: 'webhook.kind.relay_healed' },
  { id: 'doctor', labelKey: 'webhook.kind.doctor' },
  { id: 'config', labelKey: 'webhook.kind.config' },
  { id: 'node', labelKey: 'webhook.kind.node' },
  { id: 'agent', labelKey: 'webhook.kind.agent' },
  { id: 'plugin', labelKey: 'webhook.kind.plugin' },
  { id: 'wake', labelKey: 'webhook.kind.wake' },
];

const SEVERITIES: { id: WebhookSeverity; labelKey: AgentsMessageKey }[] = [
  { id: 'info', labelKey: 'webhook.sev.info' },
  { id: 'warn', labelKey: 'webhook.sev.warn' },
  { id: 'error', labelKey: 'webhook.sev.error' },
];

export function WebhookCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const caps = useCapabilities();
  const cap = caps.get('observability.webhook');
  const canWrite = caps.canWrite('observability.webhook');
  const list = useApi(() => fetchWebhooks());
  const [confirm, confirmDialog] = useConfirm();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // 新增表单。
  const [name, setName] = useState('');
  const [url, setUrl] = useState('');
  const [secret, setSecret] = useState('');
  const [kinds, setKinds] = useState<ObservabilityEventKind[]>([]);
  const [minSeverity, setMinSeverity] = useState<WebhookSeverity>('info');

  const endpoints = list.data?.endpoints ?? [];
  const stats = list.data?.stats ?? {};

  function toggleKind(id: ObservabilityEventKind) {
    setKinds((prev) => (prev.includes(id) ? prev.filter((k) => k !== id) : [...prev, id]));
  }

  async function add() {
    setError(null);
    setNotice(null);
    if (!name.trim() || !url.trim()) {
      setError(ta('webhook.missingFields'));
      return;
    }
    setBusy('add');
    try {
      await createWebhook({
        name: name.trim(),
        url: url.trim(),
        kinds,
        minSeverity,
        enabled: true,
        // 留空表示不配置密钥（接收端将收不到签名头）。
        ...(secret ? { secret } : {}),
      });
      setName('');
      setUrl('');
      setSecret('');
      setKinds([]);
      setMinSeverity('info');
      setNotice(ta('webhook.added'));
      list.reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function toggle(ep: WebhookEndpoint) {
    setError(null);
    setNotice(null);
    setBusy(ep.id);
    try {
      await updateWebhook(ep.id, { enabled: !ep.enabled });
      list.reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function remove(ep: WebhookEndpoint) {
    setError(null);
    setNotice(null);
    const ok = await confirm({
      title: ta('webhook.deleteTitle', { name: ep.name }),
      message: ta('webhook.deleteMessage'),
      detail: ta('webhook.deleteDetail'),
      confirmText: ta('common.delete'),
      tone: 'danger',
    });
    if (!ok) return;
    setBusy(ep.id);
    try {
      await deleteWebhook(ep.id);
      setNotice(ta('webhook.deleted', { name: ep.name }));
      list.reload();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  async function sendTest(ep: WebhookEndpoint) {
    setError(null);
    setNotice(null);
    setBusy(ep.id);
    try {
      await testWebhook(ep.id);
      setNotice(ta('webhook.testQueued'));
      // 入队立即返回，统计要等投递循环跑完才有；稍后刷新一次。
      setTimeout(() => list.reload(), 1500);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Section
      title={ta('webhook.title')}
      description={ta('webhook.desc')}
      icon={<WebhookIcon className="h-4 w-4" />}
      actions={<CapabilityBadge status={cap.status} />}
    >
      {confirmDialog}
      {list.error ? (
        <p className="mb-3 rounded border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-100">
          {ta('webhook.loadFailed', { error: list.error })}
        </p>
      ) : null}
      {error ? (
        <p className="mb-3 rounded border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-100">
          {error}
        </p>
      ) : null}
      {notice ? (
        <p role="status" className="mb-3 text-xs text-emerald-300">{notice}</p>
      ) : null}

      {endpoints.length === 0 ? (
        <p className="mb-4 text-xs text-slate-400">
          {list.loading ? ta('webhook.loading') : ta('webhook.empty')}
        </p>
      ) : (
        <ul className="mb-4 space-y-2">
          {endpoints.map((ep) => {
            const st = stats[ep.id];
            const sevMeta = SEVERITIES.find((s) => s.id === ep.minSeverity);
            return (
              <li
                key={ep.id}
                className="rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm text-slate-200">{ep.name}</span>
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[10px] ${
                      ep.enabled
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                        : 'border-slate-700 bg-slate-900 text-slate-400'
                    }`}
                  >
                    {ep.enabled ? ta('webhook.enabled') : ta('webhook.disabled')}
                  </span>
                  <span className="font-mono text-[10px] text-slate-600">{ep.id}</span>
                </div>
                <p className="mt-1 break-all font-mono text-[11px] text-slate-400">{ep.url}</p>
                <p className="mt-1 text-[11px] text-slate-500">
                  {ta('webhook.meta', {
                    kinds: ep.kinds.length === 0 ? ta('common.all') : ep.kinds.join(ta('common.sep')),
                    severity: sevMeta ? ta(sevMeta.labelKey) : ep.minSeverity,
                    secret: ep.secretConfigured ? (ep.secretMasked ?? ta('webhook.secretConfigured')) : ta('webhook.secretUnset'),
                  })}
                </p>
                {st ? (
                  <p className="mt-1 text-[11px] text-slate-500">
                    {ta('webhook.stats', { delivered: st.delivered, failed: st.failed, dropped: st.droppedQueueFull })}
                    {st.lastStatus != null ? ta('webhook.lastStatus', { status: st.lastStatus }) : ''}
                    {st.lastError ? ` · ${st.lastError}` : ''}
                  </p>
                ) : null}
                <div className="mt-2 flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    onClick={() => void sendTest(ep)}
                    disabled={!canWrite || busy !== null}
                    className="inline-flex items-center gap-1 rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    <Send aria-hidden="true" className="h-3 w-3" />{ta('webhook.sendTest')}
                  </button>
                  <button
                    type="button"
                    onClick={() => void toggle(ep)}
                    disabled={!canWrite || busy !== null}
                    className="rounded border border-slate-700 px-2 py-1 text-[11px] text-slate-300 hover:border-cyan-500/40 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    {ep.enabled ? ta('webhook.disable') : ta('webhook.enable')}
                  </button>
                  <button
                    type="button"
                    onClick={() => void remove(ep)}
                    disabled={!canWrite || busy !== null}
                    className="inline-flex items-center gap-1 rounded border border-rose-500/30 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-500/10 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    <Trash2 aria-hidden="true" className="h-3 w-3" /> {ta('common.delete')}
                  </button>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {list.data ? (
        <p className="mb-4 text-[11px] text-slate-500">
          {ta('webhook.queueStats', { queued: list.data.queued, capacity: list.data.queueCapacity, dropped: list.data.dropped })}
        </p>
      ) : null}

      {canWrite ? (
        <div className="space-y-2 border-t border-slate-800 pt-3">
          <div className="flex flex-wrap items-center gap-2">
            <p className="text-xs text-slate-300">{ta('webhook.addHeading')}</p>
            {/* H-7：一键填好「高危调用 / 审批挂起」订阅（agent 类别 + warn 级别）。 */}
            <button
              type="button"
              onClick={() => {
                setName((current) => current || ta('webhook.presetName'));
                setKinds(['agent']);
                setMinSeverity('warn');
              }}
              className="rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-300 hover:border-cyan-500/50"
            >
              {ta('webhook.presetBtn')}
            </button>
          </div>
          <div className="flex flex-wrap gap-2">
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={ta('webhook.namePh')}
              aria-label={ta('webhook.nameAria')}
              className="w-40 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
            />
            <input
              type="url"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://example.com/hook"
              aria-label={ta('webhook.urlAria')}
              className="min-w-56 flex-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
            />
            <input
              type="password"
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              placeholder={ta('webhook.secretPh')}
              aria-label={ta('webhook.secretAria')}
              className="w-56 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="text-[11px] text-slate-400">
              {ta('webhook.minSeverity')}
              <select
                value={minSeverity}
                onChange={(e) => setMinSeverity(e.target.value as WebhookSeverity)}
                aria-label={ta('webhook.minSeverity')}
                className="ml-1.5 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-200"
              >
                {SEVERITIES.map((s) => (
                  <option key={s.id} value={s.id}>{ta(s.labelKey)}</option>
                ))}
              </select>
            </label>
            <span className="text-[11px] text-slate-500">
              {ta('webhook.kindsLabel')}
            </span>
            {ALL_KINDS.map((k) => (
              <label key={k.id} className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                <input
                  type="checkbox"
                  checked={kinds.includes(k.id)}
                  onChange={() => toggleKind(k.id)}
                />
                {ta(k.labelKey)}
              </label>
            ))}
          </div>
          <button
            type="button"
            onClick={() => void add()}
            disabled={busy !== null}
            className="rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:cursor-not-allowed disabled:opacity-45"
          >
            {busy === 'add' ? ta('webhook.saving') : ta('webhook.addHeading')}
          </button>
        </div>
      ) : (
        <p className="text-xs text-slate-500">
          {cap.reason ?? ta('webhook.unavailable')}
        </p>
      )}

      <ul className="mt-3 space-y-1.5 text-[11px] leading-relaxed text-slate-400">
        <li>
          {ta('webhook.note1Before')}<span className="font-mono">https</span>{ta('webhook.note1Mid')}<span className="font-mono">http</span>
          {ta('webhook.note1After')}
        </li>
        <li>
          {ta('webhook.note2Before')}<span className="font-mono">X-MobiHop-Signature: sha256=&lt;hex&gt;</span>{ta('webhook.note2Mid1')}
          <span className="font-mono">X-MobiHop-Timestamp</span>{ta('webhook.note2Mid2')}
          <span className="font-mono">{'{timestamp}.{body}'}</span>{ta('webhook.note2Mid3')}<strong>{ta('webhook.note2Strong')}</strong>{ta('webhook.note2After')}
        </li>
        <li>{ta('webhook.note3')}</li>
        <li>{ta('webhook.note4')}</li>
        <li>{ta('webhook.note5')}</li>
      </ul>
    </Section>
  );
}