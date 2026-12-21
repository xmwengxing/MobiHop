/* MobiHop 中继部署插件 UI（Phase 3）。
 *
 * 沙箱 iframe：只通过 postMessage JSON-RPC 调宿主 host.call：
 * - `native.call` 调 Companion 的异步作业（job_start / job_status / job_cancel / job_list）；
 * - `relay.endpoint.apply` / `relay.edge_ip.apply` 由宿主弹原生确认框后走 Core 唯一写路径；
 * - 只读 device/network 信息用于状态展示。
 * 部署/测速一律用异步作业轮询，绝不让单次 RPC 等 30s+。
 */
(() => {
  "use strict";
  const parent = window.parent;
  const pending = new Map();
  let nextId = 1;
  const $ = (id) => document.getElementById(id);

  const state = {
    connected: false,
    protocol: 0,
    nodeRunning: false,
    nodeState: "unknown",
    accounts: [],
    instances: [],
    registry: [],
    cfResult: null,
    vpsParsed: null,
    edgeStore: null,
    edgeSources: [],
    activeTab: "instances",
    jobs: new Map(),
    error: null,
  };

  function post(message) { parent.postMessage(message, "*"); }
  function rpcCall(api, args) {
    return new Promise((resolve, reject) => {
      const id = "rd-" + nextId++;
      const timer = window.setTimeout(() => {
        pending.delete(id);
        reject(new Error("host.call 超时: " + api));
      }, 15000);
      pending.set(id, { resolve, reject, timer });
      post({ jsonrpc: "2.0", id, method: "host.call", params: { api, args: args || {} } });
    });
  }
  function nativeCall(tool, args) {
    return rpcCall("native.call", { tool, arguments: args || {} });
  }
  function showOk(text) {
    $("notice").textContent = text || "";
    $("notice").classList.toggle("hidden", !text);
    if (text) { $("error").textContent = ""; $("error").classList.add("hidden"); }
  }
  function showError(text) {
    $("error").textContent = text || "";
    $("error").classList.toggle("hidden", !text);
    if (text) { $("notice").textContent = ""; $("notice").classList.add("hidden"); }
  }
  function errorText(e) { return String((e && e.message) || e); }
  function text(id) { return ($(id).value || "").trim(); }
  function num(id, fallback) {
    const raw = $(id).value;
    if (raw === "" || raw === null || raw === undefined) return fallback;
    const value = Number(raw);
    return Number.isFinite(value) ? value : fallback;
  }
  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  /* 自绘确认 / 输入框：沙箱 iframe 没有 allow-modals，window.confirm/prompt 会被静默拦截。 */
  function askConfirm(message, title) {
    return new Promise((resolve) => {
      const mask = $("confirm-dialog");
      $("confirm-title").textContent = title || "确认操作";
      $("confirm-message").textContent = message || "";
      const onOk = () => cleanup(true);
      const onCancel = () => cleanup(false);
      const cleanup = (value) => {
        mask.classList.add("hidden");
        $("confirm-ok").removeEventListener("click", onOk);
        $("confirm-cancel").removeEventListener("click", onCancel);
        resolve(value);
      };
      $("confirm-ok").addEventListener("click", onOk);
      $("confirm-cancel").addEventListener("click", onCancel);
      mask.classList.remove("hidden");
      $("confirm-ok").focus();
    });
  }
  function askPrompt(message, title, initial) {
    return new Promise((resolve) => {
      const mask = $("prompt-dialog");
      $("prompt-title").textContent = title || "输入";
      $("prompt-message").textContent = message || "";
      $("prompt-input").value = initial || "";
      const onOk = () => cleanup($("prompt-input").value.trim());
      const onCancel = () => cleanup(null);
      const cleanup = (value) => {
        mask.classList.add("hidden");
        $("prompt-ok").removeEventListener("click", onOk);
        $("prompt-cancel").removeEventListener("click", onCancel);
        resolve(value);
      };
      $("prompt-ok").addEventListener("click", onOk);
      $("prompt-cancel").addEventListener("click", onCancel);
      mask.classList.remove("hidden");
      $("prompt-input").focus();
    });
  }

  /* ---------------- 宿主状态 ---------------- */
  function renderHost() {
    $("host-state").textContent = state.connected
      ? "宿主已连接 · 协议 v" + state.protocol + (state.nodeRunning ? " · 节点运行中" : " · 节点未运行")
      : "等待宿主握手…";
    const dot = $("host-dot");
    dot.className = "dot " + (state.connected && state.nodeRunning ? "ok" : "warn");
    $("host-badge").className = "badge " + (state.connected && state.nodeRunning ? "ok" : "warn");
  }

  async function refreshHost() {
    if (!state.connected) return;
    try {
      const [connection, native] = await Promise.allSettled([
        rpcCall("network.connection_status.get", {}),
        nativeCall("job_list", {}),
      ]);
      if (connection.status === "fulfilled") {
        state.nodeRunning = !!connection.value.nodeRunning;
        state.nodeState = String(connection.value.nodeState || "unknown");
      }
      if (native.status === "fulfilled") {
        $("native-badge").textContent = "Companion: 已就绪";
        $("native-badge").className = "badge ok";
      } else {
        $("native-badge").textContent = "Companion: 不可用";
        $("native-badge").className = "badge warn";
      }
    } finally {
      renderHost();
    }
  }

  /* ---------------- 异步作业轮询 ---------------- */
  async function runJob(kind, payload, onProgress) {
    const started = await nativeCall("job_start", { kind, payload: payload || {} });
    const jobId = started && started.jobId;
    if (!jobId) throw new Error("Companion 未返回 jobId");
    if (onProgress) onProgress(jobId, "running");
    const deadline = Date.now() + 15 * 60 * 1000;
    for (;;) {
      await new Promise((resolve) => window.setTimeout(resolve, 700));
      if (Date.now() > deadline) throw new Error("作业超时（15 分钟）");
      const job = await nativeCall("job_status", { jobId });
      if (onProgress) onProgress(jobId, job.state, job.progress);
      if (job.state === "succeeded") return job.result;
      if (job.state === "failed") {
        const err = job.error || {};
        throw new Error((err.code ? "[" + err.code + "] " : "") + (err.message || "作业失败"));
      }
      if (job.state === "cancelled") throw new Error("作业已取消");
    }
  }

  /* ---------------- 页签 ---------------- */
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll("nav button").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tab);
    });
    document.querySelectorAll("section.panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "panel-" + tab);
    });
  }
  document.querySelectorAll("nav button").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  /* ---------------- 账号管理 ---------------- */
  function renderAccounts() {
    const body = $("accounts-table").querySelector("tbody");
    if (!state.accounts.length) {
      body.innerHTML = '<tr><td colspan="6" class="muted">暂无已保存账号</td></tr>';
      return;
    }
    body.innerHTML = state.accounts.map((acc) => {
      const zones = (acc.zones || []).map((z) => esc(z.name)).join("、") || "—";
      return `<tr>
        <td>${esc(acc.label || "—")}</td>
        <td><code>${esc(acc.accountMasked || acc.accountId || "—")}</code></td>
        <td><code>${esc(acc.tokenMasked || "—")}</code></td>
        <td>${zones}</td>
        <td>${acc.lastSyncedAtMs ? new Date(acc.lastSyncedAtMs).toLocaleString() : "—"}</td>
        <td>
          <button type="button" class="ghost" data-acc-sync="${esc(acc.id)}">同步</button>
          <button type="button" class="danger" data-acc-del="${esc(acc.id)}">删除</button>
        </td>
      </tr>`;
    }).join("");
    body.querySelectorAll("[data-acc-sync]").forEach((btn) => {
      btn.addEventListener("click", () => void syncAccount(btn.dataset.accSync));
    });
    body.querySelectorAll("[data-acc-del]").forEach((btn) => {
      btn.addEventListener("click", () => void deleteAccount(btn.dataset.accDel));
    });
  }

  async function loadAccounts() {
    try {
      const result = await runJob("cf_accounts_list", {}, () => {});
      state.accounts = Array.isArray(result) ? result : [];
      renderAccounts();
    } catch (e) { showError("读取账号失败：" + errorText(e)); }
  }

  async function saveAccount() {
    const token = text("acc-token");
    if (!token) { showError("请填写 Cloudflare API Token"); return; }
    showError(""); showOk("正在校验并保存账号…");
    try {
      const result = await runJob("cf_account_save", {
        confirm: true,
        apiToken: token,
        accountId: text("acc-id") || null,
        label: text("acc-label") || null,
      }, () => {});
      $("acc-token").value = "";
      showOk("账号已保存：" + ((result.account && (result.account.label || result.account.accountMasked)) || ""));
      await loadAccounts();
    } catch (e) { showError("保存账号失败：" + errorText(e)); }
  }

  async function syncAccount(accountRef) {
    try {
      await runJob("cf_account_sync", { accountRef }, () => {});
      showOk("账号已同步");
      await loadAccounts();
    } catch (e) { showError("同步账号失败：" + errorText(e)); }
  }

  async function deleteAccount(accountRef) {
    if (!(await askConfirm("确认删除本机保存的账号 " + accountRef + "？（不会删除 Cloudflare 上的资源）", "删除账号"))) return;
    try {
      await runJob("cf_account_delete", { accountRef }, () => {});
      showOk("账号已删除");
      await loadAccounts();
    } catch (e) { showError("删除账号失败：" + errorText(e)); }
  }

  /* ---------------- 实例管理 ---------------- */
  function renderInstances() {
    const body = $("instances-table").querySelector("tbody");
    if (!state.instances.length) {
      body.innerHTML = '<tr><td colspan="4" class="muted">暂无实例</td></tr>';
      return;
    }
    body.innerHTML = state.instances.map((inst) => `<tr>
      <td><code>${esc(inst.workerName)}</code></td>
      <td>${(inst.domains || []).map(esc).join("、") || "—"}</td>
      <td>${inst.hasMonitorDb ? "有" : "—"}</td>
      <td><button type="button" class="ghost" data-inst-pick="${esc(inst.workerName)}">填入名称</button></td>
    </tr>`).join("");
    body.querySelectorAll("[data-inst-pick]").forEach((btn) => {
      btn.addEventListener("click", () => { $("inst-worker").value = btn.dataset.instPick; });
    });
  }

  async function loadInstances() {
    try {
      const result = await runJob("cf_instances", {
        accountRef: text("inst-account") || null,
        apiToken: text("inst-token"),
        accountId: text("inst-account-id"),
      }, () => {});
      state.instances = (result && result.instances) || [];
      renderInstances();
      showOk("已刷新实例（" + state.instances.length + " 个）");
    } catch (e) { showError("读取实例失败：" + errorText(e)); }
  }

  async function rollbackWorker() {
    const workerName = text("inst-worker") || "mobihop-edge-relay";
    const versionNumber = num("inst-version", null);
    if (!(await askConfirm("确认把 Worker " + workerName + " 回滚到" + (versionNumber ? "版本 " + versionNumber : "上一版本") + "？", "回滚 Worker"))) return;
    try {
      showOk("正在回滚…");
      const result = await runJob("cf_rollback", {
        confirm: true,
        accountRef: text("inst-account") || null,
        apiToken: text("inst-token"),
        accountId: text("inst-account-id"),
        workerName,
        versionNumber,
      }, () => {});
      showOk("已回滚到版本 " + result.rolledBackTo);
    } catch (e) { showError("回滚失败：" + errorText(e)); }
  }

  async function deleteWorker() {
    const workerName = text("inst-worker") || "mobihop-edge-relay";
    if (!(await askConfirm("确认删除 Cloudflare 账号下的 Worker " + workerName + "？此操作不可撤销！", "删除 Worker"))) return;
    try {
      showOk("正在删除…");
      const result = await runJob("cf_worker_delete", {
        confirm: true,
        accountRef: text("inst-account") || null,
        apiToken: text("inst-token"),
        accountId: text("inst-account-id"),
        workerName,
      }, () => {});
      showOk(result.message || "Worker 已删除");
      await loadInstances();
    } catch (e) { showError("删除失败：" + errorText(e)); }
  }

  /* ---------------- 注册表 ---------------- */
  function renderRegistry() {
    const body = $("registry-table").querySelector("tbody");
    if (!state.registry.length) {
      body.innerHTML = '<tr><td colspan="5" class="muted">暂无本机实例记录</td></tr>';
      return;
    }
    body.innerHTML = state.registry.map((rec) => `<tr>
      <td>${esc(rec.name)}</td>
      <td>${esc(rec.kind)}</td>
      <td><code>${esc(rec.addr)}</code></td>
      <td>${rec.monitorSecretAvailable ? "可用" : "—"}</td>
      <td>
        <button type="button" class="primary" data-reg-apply="${esc(rec.addr)}" data-reg-kind="${esc(rec.kind)}" data-reg-worker="${esc(rec.workerName || "")}">应用为当前到达点</button>
        <button type="button" class="danger" data-reg-del="${esc(rec.id)}">删除</button>
      </td>
    </tr>`).join("");
    body.querySelectorAll("[data-reg-apply]").forEach((btn) => {
      btn.addEventListener("click", () => void applyEndpoint(btn.dataset.regKind, btn.dataset.regApply, {
        enableMonitoring: !!btn.dataset.regWorker,
        monitoringWorkerName: btn.dataset.regWorker || null,
      }));
    });
    body.querySelectorAll("[data-reg-del]").forEach((btn) => {
      btn.addEventListener("click", () => void deleteRecord(btn.dataset.regDel));
    });
  }

  async function loadRegistry() {
    try {
      const records = await runJob("registry_list", {}, () => {});
      state.registry = Array.isArray(records) ? records : [];
      renderRegistry();
    } catch (e) { showError("读取注册表失败：" + errorText(e)); }
  }

  async function deleteRecord(recordId) {
    if (!(await askConfirm("确认从本机实例清单移除该记录？", "移除实例记录"))) return;
    try {
      await runJob("registry_delete", { recordId }, () => {});
      showOk("记录已移除");
      await loadRegistry();
    } catch (e) { showError("移除失败：" + errorText(e)); }
  }

  /* ---------------- 应用到达点（宿主二次确认） ---------------- */
  async function applyEndpoint(kind, addr, extra) {
    showError("");
    try {
      const result = await rpcCall("relay.endpoint.apply", {
        kind, addr,
        ...(extra || {}),
      });
      showOk("已写入本机配置（" + ((result && result.appliedFields) || []).join("、") + "）");
    } catch (e) { showError("应用到达点失败：" + errorText(e)); }
  }

  /* ---------------- Cloudflare 部署 ---------------- */
  async function deployCloudflare() {
    const domain = text("cf-domain");
    if (!domain) { showError("请填写自定义域名"); return; }
    const payload = {
      confirm: true,
      accountRef: text("cf-account-ref") || null,
      apiToken: text("cf-token"),
      accountId: text("cf-account-id"),
      domain,
      workerName: text("cf-worker") || "mobihop-edge-relay",
      d1Name: text("cf-d1"),
      monitorPassword: text("cf-mon-pass") || null,
      monitorToken: text("cf-mon-token") || null,
      signalingOnly: $("cf-signaling-only").checked,
      saveAccount: $("cf-save-account").checked,
      accountLabel: text("cf-save-label") || null,
    };
    showError("");
    $("cf-result").classList.add("hidden");
    $("cf-progress").classList.remove("hidden");
    try {
      const result = await runJob("cf_deploy", payload, (jobId, jobState, progress) => {
        $("cf-job").textContent = "作业 " + jobId + " · " + jobState + (progress ? " · " + progress : "");
      });
      state.cfResult = result;
      $("cf-result-json").textContent = JSON.stringify(result, null, 2);
      $("cf-result").classList.remove("hidden");
      showOk("部署完成" + (result.signalingOnly ? "（纯信令）" : "") + "：" + (result.wssEndpoint || result.domain || ""));
      await loadRegistry();
    } catch (e) { showError("部署失败：" + errorText(e)); }
    finally { $("cf-progress").classList.add("hidden"); }
  }

  /* ---------------- VPS ---------------- */
  async function prepareVps() {
    const publicAddr = text("vps-addr");
    if (!publicAddr) { showError("请填写服务器公网地址"); return; }
    showError("");
    try {
      const result = await runJob("self_hosted_prepare", {
        confirm: true,
        publicAddr,
        port: num("vps-port", null),
        blind: $("vps-blind").checked,
      }, () => {});
      $("vps-command").textContent = result.installCommand || "";
      $("vps-command").classList.remove("hidden");
      showOk("安装命令已生成（在服务器上执行后把 --init 输出粘贴回来）");
    } catch (e) { showError("生成命令失败：" + errorText(e)); }
  }

  async function parseVps() {
    const output = text("vps-output");
    if (!output) { showError("请粘贴部署输出"); return; }
    try {
      const parsed = await runJob("parse_output", { output }, () => {});
      state.vpsParsed = parsed;
      $("vps-parsed").textContent = JSON.stringify(parsed, null, 2);
      if (!parsed.ok) showError(parsed.message || "未能解析部署输出");
      else showOk("已解析到达点：" + (parsed.addr || "（无地址）"));
    } catch (e) { showError("解析失败：" + errorText(e)); }
  }

  async function saveVpsRecord() {
    const parsed = state.vpsParsed;
    if (!parsed || !parsed.ok || !parsed.addr) { showError("请先解析有效的部署输出"); return; }
    try {
      const name = (await askPrompt("实例名称（可选）", "登记实例", "vps-relay")) || "vps-relay";
      await runJob("registry_save_self_hosted", {
        confirm: true,
        name,
        addr: parsed.addr,
        blind: parsed.blind,
        nodeId: parsed.nodeId || null,
      }, () => {});
      showOk("已登记到本机实例清单");
      await loadRegistry();
    } catch (e) { showError("登记失败：" + errorText(e)); }
  }

  function applyVps() {
    const parsed = state.vpsParsed;
    if (!parsed || !parsed.ok || !parsed.addr) { showError("请先解析有效的部署输出"); return; }
    void applyEndpoint("selfHosted", parsed.addr, { blind: parsed.blind, nodeId: parsed.nodeId || null });
  }

  /* ---------------- 边缘优选 IP ---------------- */
  function renderEdgeSources() {
    const grid = $("edge-sources-grid");
    if (!state.edgeSources.length) {
      grid.innerHTML = '<div class="muted">尚未加载数据源</div>';
      return;
    }
    grid.innerHTML = state.edgeSources.map((src) => `
      <label class="check" title="${esc(src.url)}">
        <input type="checkbox" data-src-id="${esc(src.id)}" ${src.category === "ip" ? "checked" : ""}>
        <span>${esc(src.name)}</span>
      </label>`).join("");
    updateSourceCount();
    grid.querySelectorAll("input").forEach((box) => box.addEventListener("change", updateSourceCount));
  }

  function updateSourceCount() {
    const boxes = Array.from(document.querySelectorAll("#edge-sources-grid input[data-src-id]"));
    const checked = boxes.filter((box) => box.checked).length;
    $("edge-sources-count").textContent = "已选 " + checked + " / " + boxes.length + " 个数据源";
  }

  async function loadEdgeSources() {
    try {
      const sources = await runJob("edge_sources", {}, () => {});
      state.edgeSources = Array.isArray(sources) ? sources : [];
      renderEdgeSources();
      showOk("已加载 " + state.edgeSources.length + " 个内置数据源");
    } catch (e) { showError("加载数据源失败：" + errorText(e)); }
  }

  function selectedSourceIds() {
    return Array.from(document.querySelectorAll("#edge-sources-grid input[data-src-id]:checked"))
      .map((box) => box.dataset.srcId);
  }

  function renderEdgeStore() {
    const body = $("edge-table").querySelector("tbody");
    const entries = (state.edgeStore && state.edgeStore.entries) || [];
    if (!entries.length) {
      body.innerHTML = '<tr><td colspan="9" class="muted">本机优选清单为空</td></tr>';
      return;
    }
    body.innerHTML = entries.map((entry) => `<tr>
      <td><code>${esc(entry.ip)}</code></td>
      <td>${esc(entry.port)}</td>
      <td>${esc(entry.colo || "—")}</td>
      <td>${entry.tcpMs !== undefined && entry.tcpMs !== null ? esc(entry.tcpMs) + " ms" : "—"}</td>
      <td>${entry.httpMs !== undefined && entry.httpMs !== null ? esc(entry.httpMs) + " ms" : "—"}</td>
      <td>${entry.steadyMbps !== undefined && entry.steadyMbps !== null ? esc(entry.steadyMbps.toFixed ? entry.steadyMbps.toFixed(2) : entry.steadyMbps) : "—"}</td>
      <td>${esc(entry.source || "—")}</td>
      <td>${entry.pinned ? "是" : "—"}</td>
      <td>
        <button type="button" class="primary" data-edge-apply="${esc(entry.ip)}">设为固定连接 IP</button>
        <button type="button" class="danger" data-edge-del="${esc(entry.ip)}">删除</button>
      </td>
    </tr>`).join("");
    body.querySelectorAll("[data-edge-apply]").forEach((btn) => {
      btn.addEventListener("click", () => void applyEdgeIp(btn.dataset.edgeApply));
    });
    body.querySelectorAll("[data-edge-del]").forEach((btn) => {
      btn.addEventListener("click", () => void deleteEdgeIp(btn.dataset.edgeDel));
    });
    if (state.edgeStore && state.edgeStore.policy) {
      $("edge-policy-max").value = state.edgeStore.policy.maxEntries;
      $("edge-policy-rule").value = state.edgeStore.policy.overwriteRule || "mergeFastest";
    }
  }

  async function loadEdgeStore() {
    try {
      state.edgeStore = await runJob("edge_get", {}, () => {});
      renderEdgeStore();
    } catch (e) { showError("读取优选清单失败：" + errorText(e)); }
  }

  async function applyEdgeIp(ip) {
    showError("");
    try {
      const result = await rpcCall("relay.edge_ip.apply", { ip });
      showOk("已将本机 WSS 边缘房间固定连接 IP 设为 " + ((result && result.edgeConnectIp) || ip));
    } catch (e) { showError("设置固定连接 IP 失败：" + errorText(e)); }
  }

  async function deleteEdgeIp(ip) {
    try {
      state.edgeStore = await runJob("edge_delete", { ip }, () => {});
      renderEdgeStore();
      showOk("已删除 " + ip);
    } catch (e) { showError("删除失败：" + errorText(e)); }
  }

  async function probeEdge() {
    const targetDomain = text("edge-domain");
    if (!targetDomain) { showError("请填写目标边缘域名（TLS SNI）"); return; }
    const payload = {
      confirm: true,
      targetDomain,
      port: num("edge-port", 443),
      sourceIds: selectedSourceIds(),
      customSourceUrls: text("edge-sources").split(/\s+/).filter(Boolean),
      customCandidates: text("edge-custom"),
      maxCandidates: num("edge-max", 120),
      concurrency: num("edge-conc", 24),
      save: $("edge-save").checked,
      speedTest: $("edge-speed").checked,
      speedTopN: num("edge-speed-top", 6),
      speedConnections: num("edge-speed-conns", 4),
      speedDurationMs: num("edge-speed-ms", 5000),
    };
    const rule = text("edge-rule");
    if (rule) payload.overwriteRule = rule;
    showError("");
    $("edge-result").classList.add("hidden");
    $("edge-progress").classList.remove("hidden");
    try {
      const result = await runJob("edge_probe", payload, (jobId, jobState, progress) => {
        $("edge-job").textContent = "作业 " + jobId + " · " + jobState + (progress ? " · " + progress : "");
      });
      $("edge-result-json").textContent = JSON.stringify(result, null, 2);
      $("edge-result").classList.remove("hidden");
      if (result.store) state.edgeStore = result.store;
      renderEdgeStore();
      showOk("探测完成：HTTP 通过 " + result.httpPassed + " / " + result.rawCandidates +
        (result.speedPassed ? "，压测通过 " + result.speedPassed : ""));
    } catch (e) { showError("探测失败：" + errorText(e)); }
    finally { $("edge-progress").classList.add("hidden"); }
  }

  async function saveEdgePolicy() {
    try {
      state.edgeStore = await runJob("edge_policy_update", {
        confirm: true,
        maxEntries: num("edge-policy-max", 20),
        overwriteRule: text("edge-policy-rule") || "mergeFastest",
      }, () => {});
      renderEdgeStore();
      showOk("策略已保存");
    } catch (e) { showError("保存策略失败：" + errorText(e)); }
  }

  async function addEdgeEntry() {
    const ip = text("edge-manual-ip");
    if (!ip) { showError("请填写 IP"); return; }
    try {
      state.edgeStore = await runJob("edge_upsert", {
        confirm: true,
        ip,
        note: text("edge-manual-note") || null,
        pinned: $("edge-manual-pinned").checked,
      }, () => {});
      $("edge-manual-ip").value = "";
      $("edge-manual-note").value = "";
      renderEdgeStore();
      showOk("已保存 " + ip);
    } catch (e) { showError("保存 IP 失败：" + errorText(e)); }
  }

  async function clearEdgeEntries() {
    if (!(await askConfirm("确认清空本机优选清单中的非置顶条目？", "清空优选清单"))) return;
    try {
      state.edgeStore = await runJob("edge_clear", { confirm: true, keepPinned: true }, () => {});
      renderEdgeStore();
      showOk("已清空非置顶条目");
    } catch (e) { showError("清空失败：" + errorText(e)); }
  }

  /* ---------------- 事件绑定 ---------------- */
  $("btn-acc-save").addEventListener("click", () => void saveAccount());
  $("btn-inst-load").addEventListener("click", () => void loadInstances());
  $("btn-inst-rollback").addEventListener("click", () => void rollbackWorker());
  $("btn-inst-delete").addEventListener("click", () => void deleteWorker());
  $("btn-registry").addEventListener("click", () => void loadRegistry());
  $("btn-cf-deploy").addEventListener("click", () => void deployCloudflare());
  $("btn-cf-apply").addEventListener("click", () => {
    const result = state.cfResult;
    if (!result || !result.endpoint) { showError("尚无部署结果"); return; }
    void applyEndpoint("cloudflareEdgeRoom", result.endpoint.addr, {
      enableMonitoring: $("cf-apply-monitor").checked,
      monitoringIntervalSecs: 30,
      monitoringWorkerName: result.workerName || null,
    });
  });
  $("btn-vps-prepare").addEventListener("click", () => void prepareVps());
  $("btn-vps-parse").addEventListener("click", () => void parseVps());
  $("btn-vps-save").addEventListener("click", () => void saveVpsRecord());
  $("btn-vps-apply").addEventListener("click", applyVps);
  $("btn-edge-sources-load").addEventListener("click", () => void loadEdgeSources());
  $("btn-edge-sources-all").addEventListener("click", () => {
    document.querySelectorAll("#edge-sources-grid input[data-src-id]").forEach((box) => { box.checked = true; });
    updateSourceCount();
  });
  $("btn-edge-sources-none").addEventListener("click", () => {
    document.querySelectorAll("#edge-sources-grid input[data-src-id]").forEach((box) => { box.checked = false; });
    updateSourceCount();
  });
  $("btn-edge-probe").addEventListener("click", () => void probeEdge());
  $("btn-edge-get").addEventListener("click", () => void loadEdgeStore());
  $("btn-edge-policy").addEventListener("click", () => void saveEdgePolicy());
  $("btn-edge-add").addEventListener("click", () => void addEdgeEntry());
  $("btn-edge-clear").addEventListener("click", () => void clearEdgeEntries());

  /* ---------------- 宿主握手 ---------------- */
  function onReady(protocolVersion) {
    if (state.connected) return;
    state.connected = true;
    state.protocol = Number(protocolVersion) || 0;
    renderHost();
    void refreshHost();
    void loadAccounts();
    void loadRegistry();
    void loadEdgeStore();
  }

  window.addEventListener("message", (event) => {
    if (event.source !== parent) return;
    const data = event.data;
    if (!data || typeof data !== "object" || Array.isArray(data)) return;
    if (data.method === "plugin.hello") {
      post({ jsonrpc: "2.0", method: "plugin.hello", params: { protocolVersion: 2 } });
      return;
    }
    if (data.method === "plugin.ping") {
      post({ jsonrpc: "2.0", method: "plugin.pong", params: { seq: data.params && data.params.seq } });
      return;
    }
    if (data.method === "host.ready") { onReady(data.params && data.params.protocolVersion); return; }
    if (data.id === undefined || data.id === null) return;
    const waiter = pending.get(data.id);
    if (!waiter) return;
    pending.delete(data.id);
    window.clearTimeout(waiter.timer);
    if (data.error) waiter.reject(new Error(String(data.error.message || "host.call failed")));
    else waiter.resolve(data.result);
  });

  window.setTimeout(() => {
    if (!state.connected) {
      $("host-state").textContent = "未收到 host.ready";
      $("host-dot").className = "dot warn";
    }
  }, 4000);
  renderHost();
})();
