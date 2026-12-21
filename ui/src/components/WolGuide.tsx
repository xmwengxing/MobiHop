/**
 * `WolGuide` —— 远程开机配置指引（BIOS / 网卡 / 快速启动 / 辅助设备 / 常见失败）。
 *
 * 纯静态内容 + 可选的可复制命令；MobiHop 只检测与引导，不自动修改网卡或 BIOS。
 */

import { CopyButton } from './CopyButton';
import type { WolGuideCommands } from '../api/types';
import { useI18n } from '../i18n';
import { tNet, type NetworkKey } from '../i18n/network.ts';

const STEP_KEYS: { titleKey: NetworkKey; bodyKey: NetworkKey }[] = [
  { titleKey: 'net.wol.guide.step1.title', bodyKey: 'net.wol.guide.step1.body' },
  { titleKey: 'net.wol.guide.step2.title', bodyKey: 'net.wol.guide.step2.body' },
  { titleKey: 'net.wol.guide.step3.title', bodyKey: 'net.wol.guide.step3.body' },
  { titleKey: 'net.wol.guide.step4.title', bodyKey: 'net.wol.guide.step4.body' },
  { titleKey: 'net.wol.guide.step5.title', bodyKey: 'net.wol.guide.step5.body' },
  { titleKey: 'net.wol.guide.step6.title', bodyKey: 'net.wol.guide.step6.body' },
  { titleKey: 'net.wol.guide.step7.title', bodyKey: 'net.wol.guide.step7.body' },
];

export function WolGuide({ commands }: { commands?: WolGuideCommands | null }) {
  const { locale } = useI18n();
  const tn = (key: NetworkKey, params?: Record<string, string | number>) => tNet(key, params, locale);
  const copyText = tn('net.wol.guide.copyCommand');
  return <details className="rounded-lg border border-slate-700/70 bg-slate-950/40 px-3 py-2 text-sm">
    <summary className="cursor-pointer select-none font-medium text-cyan-200">{tn('net.wol.guide.summary')}</summary>
    <div className="mt-3 space-y-3 text-xs leading-relaxed text-slate-300">
      {STEP_KEYS.map((item) => <div key={item.titleKey}>
        <p className="font-semibold text-slate-200">{tn(item.titleKey)}</p>
        <p className="mt-0.5 text-slate-400">{tn(item.bodyKey)}</p>
      </div>)}
      {commands ? <div className="space-y-2 border-t border-slate-800 pt-3">
        <p className="font-semibold text-slate-200">{tn('net.wol.guide.commandsTitle')}</p>
        <CommandBlock label={tn('net.wol.guide.cmd.inspect')} value={commands.inspect} copyText={copyText} copyAria={tn('net.wol.guide.copyCommandAria', { label: tn('net.wol.guide.cmd.inspect') })} />
        <CommandBlock label={tn('net.wol.guide.cmd.powercfg')} value={commands.fixPowercfg} copyText={copyText} copyAria={tn('net.wol.guide.copyCommandAria', { label: tn('net.wol.guide.cmd.powercfg') })} />
        <CommandBlock label={tn('net.wol.guide.cmd.magicPacket')} value={commands.fixMagicPacket} copyText={copyText} copyAria={tn('net.wol.guide.copyCommandAria', { label: tn('net.wol.guide.cmd.magicPacket') })} />
        <CommandBlock label={tn('net.wol.guide.cmd.fastStartup')} value={commands.fixFastStartup} copyText={copyText} copyAria={tn('net.wol.guide.copyCommandAria', { label: tn('net.wol.guide.cmd.fastStartup') })} />
      </div> : null}
    </div>
  </details>;
}

function CommandBlock({ label, value, copyText, copyAria }: { label: string; value: string; copyText: string; copyAria: string }) {
  return <div className="rounded-md border border-slate-800 bg-slate-900/60 p-2">
    <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
      <span className="text-slate-300">{label}</span>
      <CopyButton value={value} text={copyText} label={copyAria} size="sm" />
    </div>
    <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-slate-300">{value}</pre>
  </div>;
}
