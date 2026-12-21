/**
 * `RuntimeLogPanel` —— 本机服务运行日志（`GET /api/v1/logs`）。
 *
 * 背景：0.1.0 的面板只有一个「事件时间线」，节点启动失败（TUN / 控制面 / 服务）
 * 的真实原因只写在 `service.log` 里，用户看不到（真机反馈「日志没有接口」）。
 * 这个面板直接读控制面的日志尾部接口，并提供刷新与错误提示。
 */

import { useCallback, useEffect, useRef, useState } from "react";
import { FileText, RefreshCw } from "lucide-react";
import { fetchLogLevel, fetchLogTail } from "../api/client";
import type { LogLevelView, LogTail } from "../api/types";
import { useI18n, type MessageParams } from "../i18n";
import { tAgents, type AgentsMessageKey } from "../i18n/agents";

export interface RuntimeLogPanelProps {
  className?: string;
  /** 拉取行数（有界，节点侧还会再截断）。 */
  limit?: number;
}

export function RuntimeLogPanel({ className = "", limit = 200 }: RuntimeLogPanelProps) {
  const { locale } = useI18n();
  const ta = (key: AgentsMessageKey, params?: MessageParams) => tAgents(key, params, locale);
  const [tail, setTail] = useState<LogTail | null>(null);
  const [level, setLevel] = useState<LogLevelView | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const bodyRef = useRef<HTMLPreElement | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    const [tailResult, levelResult] = await Promise.allSettled([
      fetchLogTail(limit),
      fetchLogLevel(),
    ]);
    if (tailResult.status === "fulfilled") {
      setTail(tailResult.value);
    } else {
      const reason = tailResult.reason;
      setError(reason instanceof Error ? reason.message : String(reason));
    }
    setLevel(levelResult.status === "fulfilled" ? levelResult.value : null);
    setLoading(false);
  }, [limit]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const node = bodyRef.current;
    if (node) node.scrollTop = node.scrollHeight;
  }, [tail]);

  return (
    <section className={`rounded-xl border border-slate-800 bg-slate-900/60 p-3 ${className}`}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h3 className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
            <FileText aria-hidden="true" className="h-3.5 w-3.5 text-cyan-300" />
            {ta("runtimeLog.title")}
          </h3>
          <p className="mt-0.5 break-all font-mono text-[10px] text-slate-500">
            {tail?.path ?? level?.note ?? ta("runtimeLog.readingPath")}
          </p>
        </div>
        <button
          type="button"
          onClick={() => void load()}
          disabled={loading}
          className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2 py-1 text-[10px] text-slate-300 hover:text-cyan-200 disabled:opacity-50"
        >
          <RefreshCw aria-hidden="true" className={`h-3 w-3 ${loading ? "animate-spin" : ""}`} />
          {ta("common.refresh")}
        </button>
      </div>

      {error ? (
        <div className="mt-2 rounded-lg border border-rose-500/25 bg-rose-500/5 px-2.5 py-2 text-[11px] text-rose-100/90">
          <p className="font-semibold">{ta("runtimeLog.loadFailed")}</p>
          <p className="mt-0.5 break-words font-mono text-[10px]">{error}</p>
          <button
            type="button"
            onClick={() => void load()}
            className="mt-1.5 rounded border border-rose-400/40 px-2 py-0.5 text-[10px] text-rose-100 hover:bg-rose-500/10"
          >
            {ta("common.retry")}
          </button>
        </div>
      ) : null}

      {!error && tail && tail.lines.length === 0 ? (
        <p className="mt-2 rounded-lg border border-dashed border-slate-800 px-2.5 py-2 text-[11px] text-slate-500">
          {tail.note || ta("runtimeLog.empty")}
        </p>
      ) : null}

      {tail && tail.lines.length > 0 ? (
        <>
          <pre
            ref={bodyRef}
            className="mt-2 max-h-64 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-slate-800 bg-slate-950/70 p-2 font-mono text-[10px] leading-relaxed text-slate-300"
          >
            {tail.lines.join("\n")}
          </pre>
          <div className="mt-1 flex flex-wrap items-center justify-between gap-1 text-[10px] text-slate-600">
            <span>
              {ta("runtimeLog.stats", { lines: tail.lineCount, kb: (tail.sizeBytes / 1024).toFixed(1) })}
              {tail.truncated ? ta("runtimeLog.truncated") : ""}
            </span>
            {level?.level ? <span className="font-mono">{ta("runtimeLog.level", { level: level.level })}</span> : null}
          </div>
        </>
      ) : null}

      <p className="mt-1.5 text-[10px] leading-relaxed text-slate-600">
        {ta("runtimeLog.footer")}
      </p>
    </section>
  );
}
