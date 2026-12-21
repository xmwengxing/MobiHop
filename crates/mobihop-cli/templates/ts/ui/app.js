const pending = new Map();
let nextId = 1;
function call(api, args) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    window.parent.postMessage({ jsonrpc: "2.0", id, method: "host.call", params: { api, args } }, "*");
    setTimeout(() => { if (pending.delete(id)) reject(new Error("timeout")); }, 8000);
  });
}
window.addEventListener("message", (event) => {
  if (event.source !== window.parent || event.origin !== "null") return;
  const msg = event.data;
  if (!msg || msg.jsonrpc !== "2.0") return;
  if (msg.method === "plugin.ping") { window.parent.postMessage({ jsonrpc: "2.0", method: "plugin.pong" }, "*"); return; }
  if (msg.method === "host.ready") return;
  const entry = pending.get(msg.id); if (!entry) return;
  pending.delete(msg.id);
  msg.error ? entry.reject(new Error(msg.error.message)) : entry.resolve(msg.result);
});
window.parent.postMessage({ jsonrpc: "2.0", method: "plugin.hello", params: { protocolVersion: 2 } }, "*");
