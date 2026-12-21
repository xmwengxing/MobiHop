/**
 * WebSocket 事件规范化。
 *
 * ## 契约现状
 *
 * Rust 侧 `crates/mhop-rpc/src/model.rs` 的 `WsEvent` 枚举**已于 M8 统一为 camelCase**：
 *
 * ```rust
 * #[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
 * pub enum WsEvent { Stats { tx_bps, rx_bps, peers_up, peers_down }, … }
 * ```
 *
 * 现在真实帧形如：
 * ```json
 * {"type":"stats","txBps":184320,"rxBps":2411520,"peersUp":2,"peersDown":0}
 * {"type":"agentCall","nodeAlias":"home_win11","toolName":"fs_read","argsSummary":"…","atMs":…,"state":"done"}
 * {"type":"approval","requestId":"r-1","nodeAlias":"home_win11","command":"rm -rf /","atMs":42}
 * {"type":"peerState","nodeId":"0ad1…","up":true}
 * ```
 *
 * ## 为什么还保留归一化
 *
 * ⚠️ **后端已于 M8 统一为 camelCase；此处保留兼容逻辑以防后端回退。**
 *
 * 历史上 `WsEvent` 用的是 `#[serde(tag = "type", rename_all = "camelCase")]`，
 * 而 `rename_all` 只作用于**变体名**（即 `type` 标签），**变体内部字段仍是
 * snake_case** —— 导致 REST 用 camelCase 而 WS 用 snake_case 的两套风格。
 * 真机联调时正是这个不一致让前端被迫额外做归一化。
 *
 * 本模块把 WS 原始帧统一规范化为前端内部使用的 **camelCase** 结构，
 * 并且**同时兼容两种写法**：
 * - 主路径：后端已统一的 camelCase；
 * - 兜底路径：万一后端回退到旧的 snake_case 样式（或引入其他实现），
 *   前端无需改动即可继续工作。
 *
 * 另外，REST 侧结构体用的是 `#[serde(rename_all = "camelCase")]`（作用于字段），
 * 一直是 camelCase。
 */

import type { WsEvent, WsStatsEvent } from './types';

/** 原始帧（字段名不确定）。 */
type RawRecord = Record<string, unknown>;

/** 读取字符串字段（兼容 camel / snake 两种命名）。 */
function pickString(raw: RawRecord, camel: string, snake: string): string {
  const v = raw[camel] ?? raw[snake];
  return typeof v === 'string' ? v : '';
}

/** 读取数字字段（兼容 camel / snake 两种命名）。 */
function pickNumber(raw: RawRecord, camel: string, snake: string): number {
  const v = raw[camel] ?? raw[snake];
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}

/** 读取布尔字段。 */
function pickBoolean(raw: RawRecord, camel: string, snake: string): boolean {
  const v = raw[camel] ?? raw[snake];
  return typeof v === 'boolean' ? v : false;
}

/**
 * 读取**可选字符串**字段（P3.3）。
 *
 * 与 `pickString` 的区别：字段缺失 / 为 `null` 时返回 `undefined` / `null`，
 * **绝不**回退成 `''` 或 `0` 之类的假值 —— 这样 UI 才能区分「暂无实测数据」
 * 与「真实空值」。兼容 camel / snake 两种键名。
 */
function pickOptionalString(
  raw: RawRecord,
  camel: string,
  snake: string,
): string | null | undefined {
  if (!(camel in raw) && !(snake in raw)) return undefined;
  const v = raw[camel] ?? raw[snake];
  if (typeof v === 'string') return v;
  if (v === null) return null;
  return undefined;
}

/** 读取**可选数字**字段（P3.3）；缺失 / null / 非有限数一律返回 undefined。 */
function pickOptionalNumber(
  raw: RawRecord,
  camel: string,
  snake: string,
): number | null | undefined {
  if (!(camel in raw) && !(snake in raw)) return undefined;
  const v = raw[camel] ?? raw[snake];
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (v === null) return null;
  return undefined;
}

/** 读取路径档位（只接受契约内的枚举值，其余按缺省处理）。 */
function pickPathTier(raw: RawRecord): WsStatsEvent['pathTier'] | undefined {
  const v = raw.pathTier ?? raw.path_tier;
  if (v === 'direct' || v === 'peer-relay' || v === 'relay' || v === 'unknown') return v;
  return undefined;
}

/** 读取逐对端速率表（T1，兼容 camel / snake 两种命名；缺省或空对象返回 undefined）。 */
function pickPeerRates(raw: RawRecord): WsStatsEvent['peerRates'] | undefined {
  const src = raw.peerRates ?? raw.peer_rates;
  if (!src || typeof src !== 'object' || Array.isArray(src)) return undefined;
  const out: Record<string, { txBps: number; rxBps: number }> = {};
  let count = 0;
  for (const [nodeId, entry] of Object.entries(src as RawRecord)) {
    if (!entry || typeof entry !== 'object') continue;
    const rec = entry as RawRecord;
    const txBps = pickNumber(rec, 'txBps', 'tx_bps');
    const rxBps = pickNumber(rec, 'rxBps', 'rx_bps');
    out[nodeId] = { txBps, rxBps };
    count += 1;
  }
  return count > 0 ? out : undefined;
}

/**
 * 把一帧原始 JSON 文本解析为规范化的 `WsEvent`。
 *
 * @param text WebSocket 文本帧
 * @returns 规范化后的事件；无法识别时返回 `null`
 */
export function normalizeWsEvent(text: string): WsEvent | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const raw = parsed as RawRecord;

  // `type` 标签同样兼容两种写法（`agentCall` / `agent_call`）。
  const type = String(raw.type ?? '');

  switch (type) {
    case 'stats':
      return {
        type: 'stats',
        txBps: pickNumber(raw, 'txBps', 'tx_bps'),
        rxBps: pickNumber(raw, 'rxBps', 'rx_bps'),
        peersUp: pickNumber(raw, 'peersUp', 'peers_up'),
        peersDown: pickNumber(raw, 'peersDown', 'peers_down'),
        // P3.3 可选字段：旧后端 / 演示模式无这些键时保持 undefined，
        // 由「连接质量」卡片统一降级为「暂无实测数据」，不编造数值。
        natTypeDetected: pickOptionalString(raw, 'natTypeDetected', 'nat_type_detected'),
        natTypeDeclared: pickOptionalString(raw, 'natTypeDeclared', 'nat_type_declared'),
        pathTier: pickPathTier(raw),
        rttMs: pickOptionalNumber(raw, 'rttMs', 'rtt_ms'),
        lossRate: pickOptionalNumber(raw, 'lossRate', 'loss_rate'),
        relayName: pickOptionalString(raw, 'relayName', 'relay_name'),
        // U-26/U-32：盲中继房间限速（等效 Mbps）。缺省时卡片不显示该行。
        relayLimitMbps: pickOptionalNumber(raw, 'relayLimitMbps', 'relay_limit_mbps'),
        // T1：逐对端实时速率（bit/s）。旧后端缺省时返回 undefined。
        peerRates: pickPeerRates(raw),
      };

    case 'agentCall':
    case 'agent_call':
      return {
        type: 'agentCall',
        nodeAlias: pickString(raw, 'nodeAlias', 'node_alias'),
        toolName: pickString(raw, 'toolName', 'tool_name'),
        argsSummary: pickString(raw, 'argsSummary', 'args_summary'),
        atMs: pickNumber(raw, 'atMs', 'at_ms'),
        state: normalizeState(pickString(raw, 'state', 'state')),
      };

    case 'approval':
      return {
        type: 'approval',
        requestId: pickString(raw, 'requestId', 'request_id'),
        nodeAlias: pickString(raw, 'nodeAlias', 'node_alias'),
        command: pickString(raw, 'command', 'command'),
        atMs: pickNumber(raw, 'atMs', 'at_ms'),
        // A-7：决定事件与挂起事件同类型；旧服务端无该字段 ⇒ pending。
        state: normalizeApprovalState(pickString(raw, 'state', 'state')),
      };

    case 'peerState':
    case 'peer_state':
      return {
        type: 'peerState',
        nodeId: pickString(raw, 'nodeId', 'node_id'),
        up: pickBoolean(raw, 'up', 'up'),
      };

    case 'plugin':
      return {
        type: 'plugin',
        action: pickString(raw, 'action', 'action'),
        pluginId: pickString(raw, 'pluginId', 'plugin_id'),
        version: pickString(raw, 'version', 'version'),
        state: pickString(raw, 'state', 'state'),
        trust: pickString(raw, 'trust', 'trust'),
        atMs: pickNumber(raw, 'atMs', 'at_ms'),
      };

    default:
      return null;
  }
}

/** 归一化调用状态（后端用字符串，未知值按 `done` 处理）。 */
function normalizeState(state: string): 'running' | 'done' | 'denied' {
  if (state === 'running' || state === 'denied' || state === 'done') return state;
  return 'done';
}

/** 归一化审批状态（未知 / 缺省按 `pending` 处理：旧服务端只发挂起事件）。 */
function normalizeApprovalState(state: string): 'pending' | 'approved' | 'denied' {
  if (state === 'approved' || state === 'denied') return state;
  return 'pending';
}
