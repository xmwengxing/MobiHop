/**
 * 终端 OSC 52 剪贴板序列解析器。
 *
 * 序列可能跨分片到达，必须缓存未完成片段；解析出的普通文本继续交给 xterm，
 * 剪贴板内容通过 copies 返回，由终端视图调用剪贴板 API 写入。
 */

const MARKER = '\x1b]52;';
const MAX_OSC_BYTES = 1024 * 1024;

export interface Osc52FeedResult {
  /** 去掉 OSC 52 控制序列后的可见文本。 */
  visible: string;
  /** 本分片解析出的剪贴板文本（按出现顺序）。 */
  copies: string[];
}

function decodePayload(selection: string, payload: string): string | null {
  if (!/^[cps0-7]*$/.test(selection)) return null;
  if (!payload || payload === '?') return null;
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

  reset(): void {
    this.carry = '';
  }

  feed(chunk: string): Osc52FeedResult {
    let buf = this.carry + chunk;
    this.carry = '';
    let visible = '';
    const copies: string[] = [];

    while (buf.length > 0) {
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
        const remainder = buf.slice(start);
        if (remainder.length <= MAX_OSC_BYTES) this.carry = remainder;
        buf = '';
        break;
      }
      const body = after.slice(0, end);
      const sep = body.indexOf(';');
      if (sep >= 0) {
        const decoded = decodePayload(body.slice(0, sep), body.slice(sep + 1));
        if (decoded !== null) copies.push(decoded);
      }
      buf = after.slice(end + termLen);
    }

    return { visible, copies };
  }
}