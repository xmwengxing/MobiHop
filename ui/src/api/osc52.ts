/**
 * 终端 OSC 52 剪贴板序列解析器。
 *
 * 序列可能跨分片到达，必须缓存未完成片段；解析出的普通文本继续交给 xterm，
 * 剪贴板内容通过 copies 返回，由终端视图调用剪贴板 API 写入。
 */

const MARKER = '\x1b]52;';
/** 单条 OSC 序列（含 base64 文本）的最大字符数：64 KiB 已远超正常剪贴板文本。 */
export const MAX_OSC_BYTES = 64 * 1024;
/** 单次 feed 最多产出的剪贴板条数，防止单帧洪泛写入剪贴板。 */
export const MAX_COPIES_PER_FEED = 4;

/**
 * 串行剪贴板写入队列：按序 await 每次写入、限制队列长度并做最小间隔节流，
 * 避免远端连发多条 OSC 52 时并发写入乱序覆盖本机剪贴板。
 * 用法（TerminalViewer）：用 useRef 持有 createClipboardWriteQueue(copyFromTerminal) 返回的函数，
 * 将 `void copyFromTerminal(text)` 换成入队调用。
 */
export function createClipboardWriteQueue(
  write: (text: string) => Promise<void> | void,
  options: { minGapMs?: number; maxPending?: number } = {},
): (text: string) => void {
  const minGapMs = options.minGapMs ?? 400;
  const maxPending = options.maxPending ?? 8;
  let pending = 0;
  let tail: Promise<void> = Promise.resolve();
  return (text: string) => {
    if (!text || pending >= maxPending) return;
    pending += 1;
    tail = tail
      .catch(() => undefined)
      .then(async () => {
        await write(text);
        if (minGapMs > 0) {
          await new Promise<void>((resolve) => {
            globalThis.setTimeout(resolve, minGapMs);
          });
        }
      })
      .catch(() => undefined)
      .finally(() => {
        pending -= 1;
      });
  };
}

export interface Osc52FeedResult {
  /** 去掉 OSC 52 控制序列后的可见文本。 */
  visible: string;
  /** 本分片解析出的剪贴板文本（按出现顺序）。 */
  copies: string[];
}

function decodePayload(selection: string, payload: string): string | null {
  if (!/^[cps0-7]*$/.test(selection)) return null;
  if (!payload || payload === '?') return null;
  if (payload.length > MAX_OSC_BYTES) return null;
  const compact = payload.replace(/\s+/g, '');
  if (!compact || compact.length % 4 === 1 || !/^[A-Za-z0-9+/]*={0,2}$/.test(compact)) {
    return null;
  }
  try {
    const binary = atob(compact);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  } catch {
    return null;
  }
}

export class Osc52Parser {
  private carry = '';
  private discarding = false;

  reset(): void {
    this.carry = '';
    this.discarding = false;
  }

  feed(chunk: string): Osc52FeedResult {
    let buf = this.carry + chunk;
    this.carry = '';
    let visible = '';
    const copies: string[] = [];

    while (buf.length > 0) {
      if (this.discarding) {
        const bell = buf.indexOf('\x07');
        const st = buf.indexOf('\x1b\\');
        let end = -1;
        let termLen = 0;
        if (bell >= 0 && (st < 0 || bell < st)) {
          end = bell;
          termLen = 1;
        } else if (st >= 0) {
          end = st;
          termLen = 2;
        }
        if (end >= 0) {
          this.discarding = false;
          buf = buf.slice(end + termLen);
          continue;
        }
        // 丢弃超大 OSC 52 直到 BEL/ST 终止符，避免 base64 尾部泄漏进终端可见文本；
        // 仅保留末尾可能是 ST 一半的 ESC，防止跨分片 ST 丢失导致永久丢弃。
        this.carry = buf.endsWith('\x1b') ? '\x1b' : '';
        buf = '';
        break;
      }
      const start = buf.indexOf(MARKER);
      if (start < 0) {
        // 保留末尾可能是 MARKER 前缀的片段，避免序列刚好跨分片时丢失。
        let keep = 0;
        const maxKeep = Math.min(MARKER.length - 1, buf.length);
        for (let len = maxKeep; len > 0; len -= 1) {
          if (MARKER.startsWith(buf.slice(buf.length - len))) {
            keep = len;
            break;
          }
        }
        visible += buf.slice(0, buf.length - keep);
        if (keep > 0) this.carry = buf.slice(buf.length - keep);
        buf = '';
        break;
      }
      visible += buf.slice(0, start);
      const after = buf.slice(start + MARKER.length);
      const bell = after.indexOf('\x07');
      const st = after.indexOf('\x1b\\');
      let end = -1;
      let termLen = 0;
      if (bell >= 0 && (st < 0 || bell < st)) {
        end = bell;
        termLen = 1;
      } else if (st >= 0) {
        end = st;
        termLen = 2;
      }
      if (end < 0) {
        if (after.length + MARKER.length <= MAX_OSC_BYTES) {
          this.carry = buf.slice(start);
        } else {
          this.discarding = true;
          this.carry = after.endsWith('\x1b') ? '\x1b' : '';
        }
        buf = '';
        break;
      }
      const body = after.slice(0, end);
      const sep = body.indexOf(';');
      if (sep >= 0 && body.length <= MAX_OSC_BYTES && copies.length < MAX_COPIES_PER_FEED) {
        const decoded = decodePayload(body.slice(0, sep), body.slice(sep + 1));
        if (decoded !== null) copies.push(decoded);
      }
      buf = after.slice(end + termLen);
    }

    return { visible, copies };
  }
}
