/**
 * 本机实际监听端口展示（UDP 主通道 + TCP 直连回退）。
 *
 * 用于概览、网络管理：用户在其他设备手动添加本机时，可直接对照这里的
 * 实际端口填写，不必猜测配置值（UDP 端口可能因占用/系统排除段顺延）。
 * 概览拓扑图内只做简易端口标签，避免与上方网络管理卡片重复展示。
 */
import type { NodeConfigSnapshot, StatusSnapshot } from '../api/types';
import { CopyText } from './CopyText';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

/** 从 `host:port` / `[ipv6]:port` 中提取端口部分。 */
function portOf(addr: string): string {
  const trimmed = addr.trim();
  const index = trimmed.lastIndexOf(':');
  return index >= 0 ? trimmed.slice(index + 1) : trimmed;
}

export function ListenPortsSummary({ status, config, className = '', showNote = true }: {
  status?: StatusSnapshot | null;
  config?: NodeConfigSnapshot | null;
  className?: string;
  showNote?: boolean;
}) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey) => tNet(key, undefined, locale);
  // 新后端的 status.udpListen 是运行时实际绑定值；缺失时回退到配置值（旧后端/离线）。
  const hasRuntime = typeof status?.udpListen === 'string' && status.udpListen.length > 0;
  const udpAddr = hasRuntime ? status!.udpListen! : config?.listen ?? null;
  const tcpAddr = hasRuntime ? status?.tcpListen ?? null : config?.tcpListen ?? null;
  const udpPort = udpAddr ? portOf(udpAddr) : null;
  const tcpPort = tcpAddr ? portOf(tcpAddr) : null;

  return <div
    className={`flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs ${className}`}
    aria-label={tn('net.listen.title')}
  >
    <span className="font-medium text-slate-300">{tn('net.listen.title')}</span>
    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-950/40 px-2 py-1">
      <span className="text-slate-400">UDP</span>
      {udpPort
        ? <><CopyText value={udpPort} label={tn('net.listen.copyUdp')} className="font-semibold text-slate-100" /><span className="font-mono text-[10px] text-slate-500" title={udpAddr ?? undefined}>{udpAddr}</span></>
        : <span className="text-slate-500">{tn('net.listen.unreported')}</span>}
    </span>
    <span className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-950/40 px-2 py-1">
      <span className="text-slate-400">TCP</span>
      {tcpPort
        ? <><CopyText value={tcpPort} label={tn('net.listen.copyTcp')} className="font-semibold text-slate-100" /><span className="font-mono text-[10px] text-slate-500" title={tcpAddr ?? undefined}>{tcpAddr}</span></>
        : <span className="text-slate-500">{tn('net.listen.disabled')}</span>}
    </span>
    {showNote ? <span className="text-[11px] text-slate-500">
      {tn('net.listen.note')}
    </span> : null}
  </div>;
}