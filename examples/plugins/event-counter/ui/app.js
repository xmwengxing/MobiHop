// 最小 UI 客户端：握手、心跳、host.call。生产插件可换用 @mobihop/plugin-ui-sdk。
(() => {
  'use strict';
  const pending = new Map();
  let nextId = 1;
  const output = document.getElementById('output');
  const parentOrigin = (() => {
    try { return new URL(document.referrer).origin; } catch { return null; }
  })();

  function show(value) {
    output.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
  }

  function call(api, args) {
    return new Promise((resolve, reject) => {
      const id = nextId++;
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error('host.call timeout'));
      }, 8000);
      pending.set(id, { resolve, reject, timer });
      window.parent.postMessage({ jsonrpc: '2.0', id, method: 'host.call', params: { api, args } }, '*');
    });
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window.parent) return;
    if (parentOrigin ? event.origin !== parentOrigin : event.origin !== 'null') return;
    const message = event.data;
    if (!message || message.jsonrpc !== '2.0') return;

    if (message.method === 'plugin.ping') {
      window.parent.postMessage({ jsonrpc: '2.0', method: 'plugin.pong' }, '*');
      return;
    }
    if (message.method === 'host.ready') {
      show('已连接 ' + message.params.pluginId + '，点击按钮调用 Host API');
      return;
    }
    if (typeof message.id !== 'number') return;
    const entry = pending.get(message.id);
    if (!entry) return;
    pending.delete(message.id);
    clearTimeout(entry.timer);
    if (message.error) entry.reject(new Error(message.error.message || 'host error'));
    else entry.resolve(message.result);
  });

  document.getElementById('refresh').addEventListener('click', async () => {
    try { show(await call('network.connection_status.get')); }
    catch (error) { show('调用失败：' + error.message); }
  });

  // 协议 v2：先声明就绪，控制台收到后会回 host.ready。
  window.parent.postMessage({
    jsonrpc: '2.0',
    method: 'plugin.hello',
    params: { protocolVersion: 2 },
  }, '*');
})();
