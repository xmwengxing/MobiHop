/* MobiHop Phase 6 示例插件前端。
 *
 * 安全约定：
 * - 不读取 location / cookie / localStorage；
 * - 只通过 window.parent.postMessage 发 JSON-RPC host.call；
 * - 父窗口校验 event.source 后，用控制面 Token 代理请求；
 * - 本文件没有网络权限，connect-src 也被 CSP 禁用。
 *
 * 握手（Phase B-5）：父窗口加载后先发 `plugin.hello`；本文件收到后回一条
 * `plugin.hello`，父窗口据此发送 `host.ready`。这样父窗口不会在插件页面还没
 * 跑起来（404 / 空文档）时就宣布就绪。
 *
 * 协议 v2（资源治理）：必须回应 `plugin.ping`（`plugin.pong`）。控制台连续 3 次
 * 收不到 pong 会判定界面卡死并卸载 iframe —— 这是浏览器内唯一可靠的「停掉
 * 失控插件 UI」手段。
 */

const output = document.getElementById('output');
const refresh = document.getElementById('refresh');
const peers = document.getElementById('peers');
const pending = new Map();
let nextId = 1;

function display(value) {
  output.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
}

function call(api) {
  const id = nextId++;
  const request = {
    jsonrpc: '2.0',
    id,
    method: 'host.call',
    params: { api, args: {} },
  };
  display('请求 ' + api + ' …');
  window.parent.postMessage(request, '*');
  const timer = setTimeout(() => {
    pending.delete(id);
    display('Host API 超时：' + api);
  }, 8000);
  pending.set(id, timer);
}

window.addEventListener('message', (event) => {
  // 插件侧也只接受父窗口的消息，避免其他 frame 注入。
  if (event.source !== window.parent) return;
  const message = event.data;
  if (!message || typeof message !== 'object') return;

  if (message.jsonrpc === '2.0' && message.method === 'plugin.hello') {
    // 回应握手：父窗口收到后才发 `host.ready`。
    window.parent.postMessage(
      { jsonrpc: '2.0', method: 'plugin.hello', params: { protocolVersion: 2 } },
      '*',
    );
    return;
  }

  if (message.jsonrpc === '2.0' && message.method === 'plugin.ping') {
    // 协议 v2 心跳：必须尽快回 pong，否则控制台会按「界面无响应」卸载 iframe。
    window.parent.postMessage({ jsonrpc: '2.0', method: 'plugin.pong' }, '*');
    return;
  }

  if (message.jsonrpc === '2.0' && message.method === 'host.ready') {
    call('network.connection_status.get');
    return;
  }

  if (message.jsonrpc !== '2.0' || !Object.prototype.hasOwnProperty.call(message, 'id')) return;
  const timer = pending.get(message.id);
  if (timer) {
    clearTimeout(timer);
    pending.delete(message.id);
  }
  if (message.error) {
    display({ error: message.error });
  } else {
    display(message.result);
  }
});

refresh.addEventListener('click', () => call('network.connection_status.get'));
peers.addEventListener('click', () => call('network.node_discovery.list_peers'));