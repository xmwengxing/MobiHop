/**
 * 开发期调试脚本：连接真实 mhop-rpc WebSocket，打印原始帧。
 *
 * 用法：node scripts/ws-probe.mjs <wsUrl> <token>
 */
const url = process.argv[2] ?? 'ws://127.0.0.1:19900/api/v1/ws';
const token = process.argv[3] ?? 'dev-token-123';

const crypto = await import('node:crypto');
const digest = crypto.createHash('sha256').update(token.trim()).digest('hex');

const full = `${url}?token=${digest}`;
console.log(`connecting: ${full}`);

const ws = new WebSocket(full);
let count = 0;

ws.onopen = () => console.log('OPEN');
ws.onmessage = (ev) => {
  count += 1;
  console.log(`FRAME ${count}: ${String(ev.data).slice(0, 400)}`);
  if (count >= 3) {
    ws.close();
    process.exit(0);
  }
};
ws.onerror = (e) => {
  console.log('ERROR', e.message ?? e.type);
};
ws.onclose = (e) => {
  console.log('CLOSED', e.code, e.reason);
  process.exit(0);
};

setTimeout(() => {
  console.log(`timeout after ${count} frames`);
  process.exit(0);
}, 8000);
