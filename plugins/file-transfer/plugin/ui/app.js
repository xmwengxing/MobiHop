/* MobiHop file transfer plugin entry.
 * This page is only a launch splash inside the host's sandbox frame. As soon as
 * the host bridge is ready it starts the companion daemon and asks the host to
 * navigate straight into the single unified transfer page (dual-pane browser
 * with send/receive, sync and history tabs). No intermediate dashboard.
 */
(() => {
  "use strict";
  const parent = window.parent;
  const pending = new Map();
  let nextId = 1;
  let connected = false;
  let opening = false;
  let finished = false;
  let retryCount = 0;
  const $ = (id) => document.getElementById(id);

  let currentTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  function applyTheme(theme) {
    currentTheme = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.mhopTheme = currentTheme;
    document.documentElement.style.colorScheme = currentTheme;
  }
  function withTheme(url) {
    try {
      const target = new URL(String(url), location.href);
      target.searchParams.set("theme", currentTheme);
      return target.toString();
    } catch (_) {
      const sep = String(url).includes("?") ? "&" : "?";
      return String(url) + sep + "theme=" + currentTheme;
    }
  }
  applyTheme(currentTheme);

  function post(message) { parent.postMessage(message, "*"); }
  function rpcCall(api, args, timeoutMs) {
    return new Promise((resolve, reject) => {
      const id = "ft-" + nextId++;
      const timer = window.setTimeout(() => { pending.delete(id); reject(new Error("宿主响应超时：" + api)); }, timeoutMs || 20000);
      pending.set(id, { resolve, reject, timer });
      post({ jsonrpc: "2.0", id, method: "host.call", params: { api, args: args || {} } });
    });
  }
  function nativeCall(tool, args, timeoutMs) {
    return rpcCall("native.call", { tool, arguments: args || {} }, timeoutMs);
  }
  function hostOpenUrl(url, title) {
    return new Promise((resolve) => {
      const id = "ft-open-" + nextId++;
      const timer = window.setTimeout(() => { pending.delete(id); resolve({ opened: false, reason: "timeout" }); }, 5000);
      pending.set(id, { resolve, reject: () => resolve({ opened: false, reason: "error" }), timer });
      post({ jsonrpc: "2.0", id, method: "host.open.url", params: { url, title } });
    });
  }
  function setLoading(text) {
    $("loading-text").textContent = text;
  }
  function showError(message, hint, url) {
    finished = false;
    $("loading").classList.add("hidden");
    $("error-box").classList.remove("hidden");
    $("error-text").textContent = message || "无法打开文件传输面板";
    $("error-hint").textContent = hint || "";
    $("error-hint").classList.toggle("hidden", !hint);
    $("error-url").textContent = url || "";
    $("error-url").classList.toggle("hidden", !url);
    $("btn-retry").disabled = false;
  }
  function showLoading() {
    $("error-box").classList.add("hidden");
    $("loading").classList.remove("hidden");
  }
  function withTimeout(promise, ms, fallback) {
    return Promise.race([
      promise.catch(() => fallback),
      new Promise((resolve) => window.setTimeout(() => resolve(fallback), ms))
    ]);
  }
  function explain(code, message) {
    const map = {
      daemon_spawn_failed: "后台服务启动失败：" + (message || "未知错误"),
      port_in_use: "接收端口被占用：" + (message || "请关闭占用端口的程序后重试"),
      panel_bind_failed: "本地面板端口绑定失败：" + (message || "请重试"),
      permission_denied: "数据目录不可写：" + (message || "请检查目录权限")
    };
    return map[code] || (message || "无法启动文件传输后台服务");
  }
  function sleep(ms) { return new Promise((resolve) => window.setTimeout(resolve, ms)); }

  async function openPanel() {
    if (opening) return;
    opening = true;
    retryCount = 0;
    showLoading();
    setLoading("正在读取设备网络信息…");
    try {
      const [vipRes, peersRes] = await Promise.all([
        withTimeout(rpcCall("device.identity.get_virtual_ip", {}), 2500, { virtualIp: null }),
        withTimeout(rpcCall("network.node_discovery.list_peers", {}), 2500, { peers: [] })
      ]);
      const selfIp = (vipRes && vipRes.virtualIp) || "";
      const peers = (((peersRes && peersRes.peers) || [])).map((peer) => ({
        nodeId: peer.nodeId,
        alias: peer.alias || null,
        virtualIp: peer.virtualIpv4 || peer.virtualIpv6 || null
      })).filter((peer) => peer.virtualIp && !peer.isSelf && peer.online !== false);
      setLoading("正在启动文件传输服务…");
      let result = null;
      for (let attempt = 0; attempt < 25; attempt++) {
        result = await nativeCall("open_ui", { selfIp, peers }, 20000);
        if (result && result.ok === false && result.starting) {
          setLoading("后台服务正在启动…");
          await sleep(650);
          continue;
        }
        break;
      }
      if (!result || result.ok === false) {
        showError(explain(result && result.code, result && result.message), "请确认已安装最新版插件后重试。", result && result.logTail ? result.logTail : "");
        return;
      }
      const rawUrl = result.url;
      if (!rawUrl) { showError("后台服务未返回面板地址", "请重试。"); return; }
      const url = withTheme(rawUrl);
      setLoading("正在进入文件传输面板…");
      const opened = await hostOpenUrl(url, "MobiHop 文件传输");
      if (opened && opened.opened) { finished = true; return; }
      try {
        const panel = await nativeCall("open_panel", { view: "panel" }, 8000);
        if (panel && panel.ok) { finished = true; return; }
        showError((panel && panel.message) || "无法自动打开窗口", "请重试，或把下面的地址复制到浏览器打开。", panel && panel.url ? withTheme(panel.url) : url);
      } catch (error) {
        showError(String((error && error.message) || error), "请重试，或把下面的地址复制到浏览器打开。", url);
      }
    } catch (error) {
      showError(String((error && error.message) || error), "请稍后重试。");
    } finally {
      opening = false;
      retryCount += 1;
      if (finished) return;
    }
  }

  $("btn-retry").addEventListener("click", () => {
    if (!connected) { showError("尚未连接 MobiHop 宿主页面", "请从 MobiHop 控制台重新打开文件传输插件。"); return; }
    void openPanel();
  });

  function onReady() {
    if (connected) return;
    connected = true;
    void openPanel();
  }

  window.addEventListener("message", (event) => {
    if (event.source !== parent) return;
    const data = event.data;
    if (!data || typeof data !== "object" || Array.isArray(data)) return;
    if (data.method === "plugin.hello") { post({ jsonrpc: "2.0", method: "plugin.hello", params: { protocolVersion: 2 } }); return; }
    if (data.method === "plugin.ping") { post({ jsonrpc: "2.0", method: "plugin.pong", params: { seq: data.params && data.params.seq } }); return; }
    if (data.method === "host.ready") { onReady(); return; }
    if (data.method === "host.theme") { applyTheme(data.params && data.params.theme); return; }
    if (data.id === undefined || data.id === null) return;
    const waiter = pending.get(data.id);
    if (!waiter) return;
    pending.delete(data.id);
    window.clearTimeout(waiter.timer);
    if (data.error) waiter.reject(new Error(String((data.error && data.error.message) || "host.call failed")));
    else waiter.resolve(data.result);
  });

  window.setTimeout(() => {
    if (!connected) {
      showError("未收到 MobiHop 宿主响应", "请关闭此窗口，从控制台插件页重新点击“打开界面”。");
    }
  }, 5000);
})();