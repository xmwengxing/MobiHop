/**
 * Phase D（N6）：ACL 策略模拟卡片。
 *
 * 用户痛点：签了策略后网络断了，却看不出是哪条规则挡的。这里把「源→目的→协议/
 * 端口/标签」交给后端**已安装的** ACL 做一次只读裁决，并指出命中的第几条规则。
 *
 * 纪律：
 * - 结果完全来自后端（同一套匹配函数），前端不本地推断；
 * - 未安装策略时后端返回 `installed=false`（数据面直通），卡片如实显示；
 * - 不改任何策略，也不显示规则详情以外的东西（规则本身不含秘密）。
 */

import { useState } from 'react';
import { ScanSearch } from 'lucide-react';
import { simulateAcl } from '../api/client';
import type { AclSimResponse } from '../api/types';
import { useI18n, type MessageParams } from '../i18n';
import { tAgents, type AgentsMessageKey } from '../i18n/agents';
import { Section } from './index';

const PROTOCOLS = ['tcp', 'udp', 'icmp', 'any', 'other'] as const;

export function AclSimulatorCard() {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [sourceIp, setSourceIp] = useState('10.127.0.2');
  const [destIp, setDestIp] = useState('10.127.0.1');
  const [protocol, setProtocol] = useState<string>('tcp');
  const [destPort, setDestPort] = useState('22');
  const [sourceNode, setSourceNode] = useState('');
  const [result, setResult] = useState<AclSimResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const hasPortProtocol = protocol === 'tcp' || protocol === 'udp';
      const port = !hasPortProtocol || destPort.trim() === '' ? undefined : Number(destPort);
      if (port !== undefined && (!Number.isInteger(port) || port < 0 || port > 65535)) {
        throw new Error(ta('aclSim.badPort'));
      }
      const res = await simulateAcl({
        sourceIp: sourceIp.trim(),
        destIp: destIp.trim(),
        protocol,
        destPort: port,
        sourceNode: sourceNode.trim() || undefined,
      });
      setResult(res);
    } catch (e) {
      setResult(null);
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const allow = result?.action === 'allow';

  return (
    <Section
      title={ta('aclSim.title')}
      description={ta('aclSim.desc')}
      actions={
        <button
          type="button"
          onClick={run}
          disabled={busy}
          className="inline-flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/10 px-3 py-1.5 text-xs text-cyan-200 hover:bg-cyan-500/20 disabled:opacity-60"
        >
          <ScanSearch aria-hidden="true" className="h-3.5 w-3.5" />
          {busy ? ta('aclSim.busy') : ta('aclSim.run')}
        </button>
      }
    >
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6">
        <Field label={ta('aclSim.srcIp')}>
          <input
            value={sourceIp}
            onChange={(e) => setSourceIp(e.target.value)}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
          />
        </Field>
        <Field label={ta('aclSim.dstIp')}>
          <input
            value={destIp}
            onChange={(e) => setDestIp(e.target.value)}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
          />
        </Field>
        <Field label={ta('aclSim.protocol')}>
          <select
            value={protocol}
            onChange={(e) => {
              const next = e.target.value;
              setProtocol(next);
              if (next !== 'tcp' && next !== 'udp') setDestPort('');
            }}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100"
          >
            {PROTOCOLS.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </Field>
        <Field label={ta('aclSim.dstPort')}>
          <input
            value={destPort}
            onChange={(e) => setDestPort(e.target.value)}
            disabled={protocol !== 'tcp' && protocol !== 'udp'}
            placeholder={protocol !== 'tcp' && protocol !== 'udp' ? (locale === 'zh-CN' ? '仅 tcp/udp' : 'tcp/udp only') : undefined}
            inputMode="numeric"
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 disabled:opacity-50"
          />
        </Field>
        <Field label={ta('aclSim.srcNode')}>
          <input
            value={sourceNode}
            onChange={(e) => setSourceNode(e.target.value)}
            placeholder={ta('aclSim.srcNodePh')}
            className="w-full rounded-md border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-slate-100 placeholder:text-slate-600"
          />
        </Field>
        <Field label={ta('aclSim.srcTags')}>
          <p className="text-[11px] leading-4 text-slate-400">
            {locale === 'zh-CN'
              ? '按签名 ACL 的 peer_tags 背书标签裁决（填源 NodeId 匹配），不采信手填自报标签。'
              : 'Uses peer_tags endorsed in the signed ACL (set source NodeId); self-reported tags are ignored.'}
          </p>
        </Field>
      </div>

      {error && (
        <p className="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {error}
        </p>
      )}

      {result && (
        <div className="mt-3 space-y-2">
          <div
            className={`rounded-md border px-3 py-2 text-xs ${
              allow
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
            }`}
          >
            <p className="font-medium">{allow ? ta('aclSim.allow') : ta('aclSim.block')}</p>
            <p className="mt-0.5">{result.reason}</p>
          </div>
          <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-[11px] text-slate-400 sm:grid-cols-4">
            <Row label={ta('aclSim.policyLabel')} value={result.installed ? ta('aclSim.installed', { version: result.aclVersion }) : ta('aclSim.notInstalled')} />
            <Row label={ta('aclSim.matchedRule')} value={result.matchedRule ? ta('aclSim.ruleValue', { index: result.matchedRule.index, priority: result.matchedRule.priority }) : ta('aclSim.noMatch')} />
            <Row label={ta('aclSim.defaultAction')} value={result.defaultAction ?? '—'} />
            <Row label={ta('aclSim.evaluated')} value={`${result.evaluatedRules} / ${result.totalRules}`} />
          </dl>
          <p className="text-[11px] text-slate-500">{result.note}</p>
        </div>
      )}
    </Section>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="text-[11px] text-slate-400">{label}</span>
      {children}
    </label>
  );
}

function Row({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-slate-500">{label}</dt>
      <dd className="text-slate-200">{value}</dd>
    </div>
  );
}
