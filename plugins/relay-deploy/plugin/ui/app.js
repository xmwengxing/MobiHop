/*
 * MobiHop 中继部署插件 UI（Phase 6 重写）。
 *
 * 边界与安全原则：
 * - 沙箱 iframe（opaque origin）只通过 postMessage JSON-RPC 与宿主通信；
 * - 非只读作业/计划执行由宿主 `PluginFrame` 弹唯一一次原生确认并注入服务端签发的 `approvalId`，
 *   本页面不自填 `confirm: true` 直通写接口，也不持有 Bearer Token；
 * - 新密码/重置密码/导出凭据只返回一次性 `secretHandle`，明文由宿主顶层 Modal 展示（`relay.secret.reveal`），
 *   绝不进入本插件页面 DOM；
 * - `surface === "gui"` 时彻底移除 WebUI 表单 DOM，只保留只读摘要、已有中继切换与完整控制台跳转；
 * - 轮询采用单一定时器 + `job_batch_status` 批量查询，瞬时查询失败指数退避恢复（不误报部署失败），
 *   重进页面通过 `job_list` 接管后台作业，超时主动 `job_cancel` 并跟踪到终态（如实展示补偿与残留差异）。
 */
(() => {
  "use strict";

  const L = window.RelayLogic;
  const parent = window.parent;
  const pending = new Map();
  let nextId = 1;
  const $ = (id) => document.getElementById(id);

  const initialTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";

  const state = {
    connected: false,
    protocol: 0,
    surface: "webui",
    locale: "zh-CN",
    theme: initialTheme,
    nodeRunning: false,
    nodeState: "unknown",
    activeTab: "overview",
    accounts: [],
    instances: [],
    registry: [],
    edgeConfig: null,
    edgeStore: null,
    edgeSources: [],
    sourceChecked: null,
    wizard: { path: "cf", step: 0 },
    cfResult: null,
    vpsParsed: null,
    lastSecretHandle: null,
    lastAppliedTarget: null,
    guiRelays: [],
    tracked: new Map(),
    recentJobs: [],
    pollTimer: null,
    pollInFlight: false,
    pollFailures: 0,
    pollFirstFailureAt: 0,
    pollNextDelayMs: L.POLL_BASE_MS,
    actionLocks: new Set(),
  };

  const tr = (key) => L.t(state.locale, key);
  function post(message) { parent.postMessage(message, "*"); }

  function rpcMethod(method, params, timeoutMs) {
    return new Promise((resolve, reject) => {
      const id = "rd-" + nextId++;
      const timer = window.setTimeout(() => {
        pending.delete(id);
        reject(new Error("RPC 超时: " + method));
      }, timeoutMs || 40_000);
      pending.set(id, { resolve, reject, timer });
      post({ jsonrpc: "2.0", id, method, params: params || {} });
    });
  }

  function rpcCall(api, args) {
    // 单次 RPC 上界与宿主 `callPluginHost`（40s）对齐，避免 15s 提前误杀长工具。
    return rpcMethod("host.call", { api, args: args || {} }, 40_000);
  }

  function nativeCall(tool, args) {
    return rpcCall("native.call", { tool, arguments: args || {} });
  }

  function esc(value) {
    return String(value === null || value === undefined ? "" : value)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }
  function text(id) { const el = $(id); return el ? String(el.value || "").trim() : ""; }
  function num(id, fallback) {
    const el = $(id);
    const raw = el ? el.value : "";
    if (raw === "" || raw === null || raw === undefined) return fallback;
    const n = Number(raw);
    return Number.isFinite(n) ? n : fallback;
  }
  function setHidden(id, hidden) {
    const el = $(id);
    if (el) el.classList.toggle("hidden", !!hidden);
  }

  function showOk(message) {
    const el = $("notice");
    el.textContent = message || "";
    el.classList.toggle("hidden", !message);
    if (message) { $("error").textContent = ""; $("error").classList.add("hidden"); }
  }
  function showError(message) {
    const el = $("error");
    el.textContent = message || "";
    el.classList.toggle("hidden", !message);
    if (message) { $("notice").textContent = ""; $("notice").classList.add("hidden"); }
  }
  function errorText(e) { return String((e && e.message) || e); }

  /* ---------------- 防双击操作锁 ---------------- */
  function updateLockButtons() {
    const ids = [
      "btn-gui-apply", "btn-ov-refresh", "btn-ov-undo", "btn-ov-monitor-export",
      "btn-wiz-run-cf", "btn-wiz-run-existing", "btn-vps-prepare", "btn-vps-save",
      "btn-edge-probe", "btn-edge-policy", "btn-edge-add", "btn-edge-clear",
      "btn-acc-save", "btn-inst-rollback", "btn-inst-delete", "btn-inst-reset-pw",
    ];
    for (const id of ids) {
      const b = $(id);
      if (b) b.disabled = state.actionLocks.size > 0;
    }
    document.querySelectorAll("[data-lock-btn]").forEach((b) => { b.disabled = state.actionLocks.size > 0; });
  }

  function runWithLock(key, fn) {
    if (state.actionLocks.has(key) || state.actionLocks.size > 0) return Promise.resolve();
    state.actionLocks.add(key);
    updateLockButtons();
    return Promise.resolve()
      .then(fn)
      .catch((err) => showError(errorText(err)))
      .finally(() => {
        state.actionLocks.delete(key);
        updateLockButtons();
      });
  }

  /* ---------------- 单定时器批量作业跟踪（退避恢复 / 重进接管 / 超时主动取消） ---------------- */
  function ensurePollTimer() {
    if (state.pollTimer !== null || state.tracked.size === 0) return;
    const loop = async () => {
      if (state.tracked.size === 0) {
        state.pollTimer = null;
        return;
      }
      const delay = await pollActiveBatchOnce();
      state.pollTimer = window.setTimeout(loop, delay);
    };
    state.pollTimer = window.setTimeout(loop, 120);
  }

  function trackJobPromise(jobId, kind, onProgress) {
    return new Promise((resolve, reject) => {
      state.tracked.set(jobId, {
        jobId,
        kind: kind || "job",
        resolve,
        reject,
        onProgress: onProgress || null,
        startedAtMs: Date.now(),
        cancelRequested: false,
        missingCount: 0,
      });
      renderJobs();
      ensurePollTimer();
    });
  }

  async function pollActiveBatchOnce() {
    if (state.pollInFlight || !state.connected || state.tracked.size === 0) return L.POLL_BASE_MS;
    state.pollInFlight = true;
    try {
      const ids = Array.from(state.tracked.keys()).slice(0, 100);
      const batch = await nativeCall("job_batch_status", { jobIds: ids });
      // 查询成功：重置瞬时失败退避与提示。
      state.pollFailures = 0;
      state.pollFirstFailureAt = 0;
      state.pollNextDelayMs = L.POLL_BASE_MS;
      $("ov-job-note").textContent = "";

      const { stillActive, finished, missing } = L.applyJobStatuses(ids, batch);
      for (const item of stillActive) {
        const entry = state.tracked.get(item.jobId);
        if (!entry) continue;
        entry.missingCount = 0;
        const job = item.job;
        // 超时主动取消并继续跟踪到终态（不在超时后直接丢弃跟踪）。
        if (Date.now() - entry.startedAtMs > L.JOB_DEADLINE_MS && !entry.cancelRequested) {
          entry.cancelRequested = true;
          nativeCall("job_cancel", { jobId: item.jobId }).catch(() => {});
          $("ov-job-note").textContent = "有作业已达时间上限，已主动请求取消并继续跟踪补偿结果…";
        }
        if (entry.onProgress) entry.onProgress(item.jobId, job.state, job.percent ?? job.progress, job);
      }

      for (const item of finished) {
        const entry = state.tracked.get(item.jobId);
        if (!entry) continue;
        state.tracked.delete(item.jobId);
        const job = item.job;
        pushRecentJob(job);
        if (job.state === "succeeded") {
          entry.resolve(job.result !== undefined ? job.result : null);
        } else {
          const err = new Error(L.formatJobError(job, state.locale));
          err.jobState = job.state;
          err.partialChanges = job.partialChanges || [];
          entry.reject(err);
        }
      }

      for (const id of missing) {
        const entry = state.tracked.get(id);
        if (!entry) continue;
        entry.missingCount = (entry.missingCount || 0) + 1;
        if (entry.missingCount >= 4) {
          state.tracked.delete(id);
          pushRecentJob({ jobId: id, kind: entry.kind, state: "interrupted" });
          entry.reject(new Error("作业记录已不在 Companion 中（可能因重启或历史清理），未能确认最终结果；请刷新实例列表核实实际状态"));
        }
      }
      renderJobs();
      return state.pollNextDelayMs;
    } catch (err) {
      // 查询瞬时失败：指数退避 + 30s/次数双阈值判断，绝不直接报「部署失败」。
      state.pollFailures += 1;
      if (!state.pollFirstFailureAt) state.pollFirstFailureAt = Date.now();
      const windowMs = Date.now() - state.pollFirstFailureAt;
      const delay = L.computeBackoffDelay(state.pollFailures, L.POLL_BASE_MS, L.POLL_MAX_BACKOFF_MS);
      state.pollNextDelayMs = delay;
      const secs = Math.round(delay / 100) / 10;
      if (L.shouldGiveUpPolling(state.pollFailures, windowMs)) {
        $("ov-job-note").textContent = "作业状态查询持续异常超过 30 秒（后台作业可能仍在运行，并非判定部署失败）；将尝试重新同步后台作业列表。";
        const tracked = Array.from(state.tracked.values());
        state.tracked.clear();
        state.pollFailures = 0;
        state.pollFirstFailureAt = 0;
        state.pollNextDelayMs = L.POLL_BASE_MS;
        for (const entry of tracked) {
          entry.reject(new Error("状态查询中断超过 30 秒（后台作业可能仍在运行）：请稍后点「刷新状态」重新接管作业，当前不以查询异常判定部署失败"));
        }
        void resumeActiveJobs({ silent: true }).catch(() => {});
        renderJobs();
        return L.POLL_BASE_MS * 3;
      }
      $("ov-job-note").textContent = "状态查询暂时中断，正在尝试恢复连接（后台作业可能仍在运行，" + secs + " 秒后重试）…";
      renderJobs();
      return delay;
    } finally {
      state.pollInFlight = false;
    }
  }

  function pushRecentJob(job) {
    if (!job || !job.jobId) return;
    state.recentJobs = [
      {
        jobId: job.jobId,
        kind: job.kind || "",
        state: job.state || "unknown",
        progress: job.progress || "",
        resultNote: job.resultNote || "",
        resultSummary: job.state === "succeeded" && job.result ? L.buildPlanDisplaySummary(job.result).slice(0, 2).join(" · ") : "",
      },
      ...state.recentJobs.filter((j) => j.jobId !== job.jobId),
    ].slice(0, 12);
  }

  async function resumeActiveJobs(opts) {
    const silent = opts && opts.silent;
    try {
      const resp = await nativeCall("job_list", {});
      const jobs = Array.isArray(resp && resp.jobs) ? resp.jobs : [];
      const active = L.extractActiveJobs(jobs);
      let added = 0;
      for (const j of active) {
        if (!state.tracked.has(j.jobId)) {
          state.tracked.set(j.jobId, {
            jobId: j.jobId,
            kind: j.kind || "job",
            resolve: () => {},
            reject: () => {},
            onProgress: null,
            startedAtMs: Date.now(),
            cancelRequested: Boolean(j.cancelRequested),
            missingCount: 0,
            resumed: true,
          });
          added += 1;
        }
      }
      for (const j of jobs) {
        if (!L.jobNeedsPolling(j.state) && j.jobId) pushRecentJob(j);
      }
      state.recentJobs = state.recentJobs.slice(0, 12);
      if (!silent && added > 0) showOk("已重新接管 " + added + " 个后台作业");
      renderJobs();
      ensurePollTimer();
    } catch (e) {
      if (!silent) showError("读取作业列表失败：" + errorText(e));
    }
  }

  async function cancelJob(jobId) {
    try {
      const r = await nativeCall("job_cancel", { jobId });
      const entry = state.tracked.get(jobId);
      if (entry) entry.cancelRequested = true;
      if (r && r.cancelled === false && r.reason === "not_running") {
        showOk("该作业已结束，正在同步最终状态与补偿结果…");
      } else {
        showOk("已请求取消作业 " + jobId + "（等待安全点收敛与补偿结果）");
      }
      renderJobs();
    } catch (e) {
      showError("取消请求失败：" + errorText(e));
    }
  }

  function statusLabel(stateName) {
    const map = {
      queued: "statusQueued",
      running: "statusRunning",
      cancelling: "statusCancelling",
      succeeded: "statusSucceeded",
      failed: "statusFailed",
      cancelled: "statusCancelled",
      interrupted: "statusInterrupted",
    };
    return map[stateName] ? tr(map[stateName]) : String(stateName || "");
  }

  function renderJobs() {
    if (state.surface === "gui") {
      $("gui-jobs-text").textContent = String(state.tracked.size);
      return;
    }
    const activeBox = $("ov-active-jobs");
    const entries = Array.from(state.tracked.values());
    if (!entries.length) {
      activeBox.innerHTML = '<div class="muted">' + esc(tr("noActiveJobs")) + "</div>";
    } else {
      activeBox.innerHTML = entries.map((entry) => {
        const pct = entry.percentValue ? Math.min(100, Math.max(0, entry.percentValue)) : 25;
        return '<div class="card" style="padding:8px 10px;margin-bottom:6px">' +
          '<div class="job">' + esc(entry.kind) + " · " + esc(entry.jobId.slice(0, 28)) + " · " + esc(entry.progressText || statusLabel("running")) + "</div>" +
          '<div class="progress"><div style="width:' + pct + '%"></div></div>' +
          '<button type="button" class="danger" data-cancel-job="' + esc(entry.jobId) + '">' + esc(entry.cancelRequested ? tr("statusCancelling") : tr("btnCancelJob")) + "</button>" +
          "</div>";
      }).join("");
      activeBox.querySelectorAll("[data-cancel-job]").forEach((btn) => {
        btn.addEventListener("click", () => void cancelJob(btn.dataset.cancelJob));
      });
    }
    const recent = $("ov-recent-jobs");
    if (!state.recentJobs.length) {
      recent.textContent = "—";
    } else {
      recent.innerHTML = state.recentJobs.map((j) =>
        '<div style="margin-bottom:6px"><span class="badge ' + (j.state === "succeeded" ? "ok" : "warn") + '">' + esc(statusLabel(j.state)) + "</span> " +
        "<code>" + esc(j.kind) + "</code> <span class='muted'>" + esc(j.resultSummary || j.progress || j.resultNote || "") + "</span></div>",
      ).join("");
    }
  }

  function runJob(kind, payload, onProgress) {
    return nativeCall("job_start", { kind, payload: payload || {} }).then((started) => {
      const jobId = started && started.jobId;
      if (!jobId) throw new Error("Companion 未返回 jobId");
      return trackJobPromise(jobId, kind, (id, st, prog, job) => {
        const entry = state.tracked.get(id);
        if (entry) {
          entry.progressText = String(prog || statusLabel(st) || "");
          if (typeof job.percent === "number") entry.percentValue = job.percent;
        }
        renderJobs();
        if (onProgress) onProgress(id, st, prog);
      });
    });
  }

  // 计划流：cf_plan 只读预检 -> plan_execute 由宿主拉取权威 plan_get 摘要弹唯一一次原生确认 -> 批量轮询作业。
  async function runPlanFlow(kind, params, onProgress) {
    const cleanParams = L.buildPlanParams(kind, params || {});
    const plan = await nativeCall("cf_plan", { kind, params: cleanParams });
    const planId = plan && plan.planId;
    if (!planId) throw new Error("预检未返回 planId");
    const started = await nativeCall("plan_execute", { planId });
    const jobId = started && started.jobId;
    if (!jobId) throw new Error("计划执行未返回 jobId");
    return trackJobPromise(jobId, kind, (id, st, prog, job) => {
      const entry = state.tracked.get(id);
      if (entry) {
        entry.progressText = String(job.stage ? job.stage + " · " + (job.percent ?? "") + "%" : (prog || st));
        if (typeof job.percent === "number") entry.percentValue = job.percent;
      }
      renderJobs();
      if (onProgress) onProgress(id, st, prog);
    });
  }

  /* ---------------- 页签与语言 / 主题 ---------------- */
  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll("#webui-tabs button").forEach((btn) => {
      const active = btn.dataset.tab === tab;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll("section.panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "panel-" + tab);
    });
  }

  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    state.theme = t;
    document.documentElement.dataset.theme = t;
    document.documentElement.style.colorScheme = t;
  }

  function applyI18n() {
    document.documentElement.lang = state.locale;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      el.textContent = tr(el.getAttribute("data-i18n"));
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
      el.placeholder = tr(el.getAttribute("data-i18n-placeholder"));
    });
    renderHost();
    renderOverview();
    renderAccounts();
    renderInstances();
    renderRegistry();
    renderWizard();
    renderEdgeSources();
    renderEdgeStore();
    renderJobs();
  }

  /* ---------------- 输入名称提示框（Esc 关闭 + 焦点恢复 + 简单焦点圈） ---------------- */
  let promptCleanupActive = null;
  function askPrompt(message, title, initial) {
    return new Promise((resolve) => {
      const mask = $("prompt-dialog");
      const prevFocus = document.activeElement;
      let done = false;
      const cleanup = (val) => {
        if (done) return;
        done = true;
        mask.classList.add("hidden");
        $("prompt-ok").removeEventListener("click", onOk);
        $("prompt-cancel").removeEventListener("click", onCancel);
        mask.removeEventListener("keydown", onKeydown);
        promptCleanupActive = null;
        if (prevFocus && typeof prevFocus.focus === "function") prevFocus.focus();
        resolve(val);
      };
      const onOk = () => cleanup(text("prompt-input").trim());
      const onCancel = () => cleanup(null);
      const onKeydown = (ev) => {
        if (ev.key === "Escape") {
          ev.preventDefault();
          cleanup(null);
        } else if (ev.key === "Tab") {
          const focusables = [$("prompt-input"), $("prompt-cancel"), $("prompt-ok")];
          const idx = focusables.indexOf(document.activeElement);
          const nextIdx = ev.shiftKey ? (idx <= 0 ? focusables.length - 1 : idx - 1) : (idx >= focusables.length - 1 ? 0 : idx + 1);
          ev.preventDefault();
          focusables[nextIdx].focus();
        }
      };
      $("prompt-title").textContent = title || tr("dlgPromptTitle");
      $("prompt-message").textContent = message || "";
      $("prompt-input").value = initial || "";
      $("prompt-ok").addEventListener("click", onOk);
      $("prompt-cancel").addEventListener("click", onCancel);
      mask.addEventListener("keydown", onKeydown);
      promptCleanupActive = () => cleanup(null);
      mask.classList.remove("hidden");
      $("prompt-input").focus();
    });
  }

  /* ---------------- 宿主握手与只读配置摘要 ---------------- */
  function renderHost() {
    $("host-state").textContent = state.connected
      ? tr("hostConnected") + " v" + state.protocol + (state.nodeRunning ? tr("hostRunningSuffix") : tr("hostStoppedSuffix"))
      : tr("hostWait");
    $("host-dot").className = "dot " + (state.connected && state.nodeRunning ? "ok" : "warn");
    $("host-badge").className = "badge " + (state.connected && state.nodeRunning ? "ok" : "warn");
  }

  async function refreshHost() {
    if (!state.connected) return;
    try {
      const [conn, native] = await Promise.allSettled([
        rpcCall("network.connection_status.get", {}),
        nativeCall("job_list", {}),
      ]);
      if (conn.status === "fulfilled") {
        state.nodeRunning = Boolean(conn.value && conn.value.nodeRunning);
        state.nodeState = String((conn.value && conn.value.nodeState) || "unknown");
      }
      $("native-badge").textContent = native.status === "fulfilled" ? tr("companionReady") : tr("companionOffline");
      $("native-badge").className = "badge " + (native.status === "fulfilled" ? "ok" : "warn");
    } finally {
      renderHost();
    }
  }

  async function loadEdgeSummary() {
    try {
      const cfg = await rpcCall("relay.edge_config.get", {});
      state.edgeConfig = cfg;
      if ($("ov-edge-text")) {
        $("ov-edge-text").textContent = cfg && cfg.isCustom
          ? (cfg.edgeUrl || cfg.targetDomain) + (cfg.edgeConnectIp ? "（固定 IP " + cfg.edgeConnectIp + "）" : "")
          : cfg && cfg.mode === "official"
            ? tr("edgeModeOfficial")
            : tr("edgeModeOff");
      }
      if ($("edge-target-mode-hint")) {
        if (cfg && cfg.isCustom && cfg.targetDomain) {
          if (!text("edge-domain")) {
            $("edge-domain").value = cfg.targetDomain;
            $("edge-port").value = String(cfg.port || 443);
          }
          $("edge-target-mode-hint").textContent = "当前自建边缘：" + (cfg.edgeUrl || cfg.targetDomain) + "（优选结果按目标域名与端口隔离）";
        } else {
          $("edge-target-mode-hint").textContent = "当前边缘模式：" + ((cfg && cfg.mode) || "off") + "（官方模式不回显域名/IP；请填写你自建的验证域名）";
        }
      }
      if ($("gui-edge-text") && state.surface === "gui") {
        // GUI 只显示模式文字；自建模式可显示自建 edgeUrl，官方模式零域名/IP。
        $("gui-edge-text").textContent = cfg && cfg.isCustom
          ? tr("edgeModeCustom") + "（" + (cfg.edgeUrl || cfg.targetDomain || "") + "）"
          : cfg && cfg.mode === "official"
            ? tr("edgeModeOfficial")
            : tr("edgeModeOff");
      }
    } catch (e) {
      if ($("ov-edge-text")) $("ov-edge-text").textContent = "读取失败：" + errorText(e);
    }
  }

  /* ---------------- 概览 / 注册表 / 撤销 ---------------- */
  function relayRowsSource() {
    return state.registry.length ? state.registry : [];
  }

  function renderOverview() {
    if (state.surface === "gui") return;
    const body = $("ov-relays-body");
    const rows = relayRowsSource();
    if (!rows.length) {
      body.innerHTML = '<tr><td colspan="5" class="muted">' + esc(tr("noSavedRelays")) + "</td></tr>";
    } else {
      body.innerHTML = rows.map((r, idx) => {
        const kindLabel = r.kind === "cloudflareEdgeRoom" ? "CF 边缘房间" : "自建中继";
        return "<tr><td>" + esc(r.name || "—") + "</td><td><code>" + esc(r.addr || "—") + "</code></td><td>" + esc(kindLabel) +
          "</td><td>" + (r.monitorSecretAvailable ? "可管理" : "—") + "</td><td>" +
          '<button type="button" class="primary" data-ov-apply="' + idx + '">' + esc(tr("btnApply")) + "</button></td></tr>";
      }).join("");
      body.querySelectorAll("[data-ov-apply]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const rec = rows[Number(btn.dataset.ovApply)];
          if (rec) void applyEndpoint(rec.kind, rec.addr, { blind: rec.blind, nodeId: rec.nodeId || null, ...(rec.workerName ? { monitoringWorkerName: rec.workerName } : {}) });
        });
      });
    }
    renderJobs();
  }

  async function loadRegistry() {
    try {
      const records = await runJob("registry_list", {}, () => {});
      state.registry = Array.isArray(records) ? records : [];
      renderRegistry();
      renderOverview();
    } catch (e) { showError("读取中继清单失败：" + errorText(e)); }
  }

  function renderRegistry() {
    if (state.surface === "gui") return;
    const body = $("reg-table-body");
    if (!state.registry.length) {
      body.innerHTML = '<tr><td colspan="4" class="muted">暂无记录</td></tr>';
      return;
    }
    body.innerHTML = state.registry.map((r, idx) =>
      "<tr><td>" + esc(r.name || "—") + "</td><td><code>" + esc(r.addr || "") + "</code></td><td>" + esc(r.kind || "") + "</td><td>" +
      '<button type="button" class="primary" data-reg-apply="' + idx + '">' + esc(tr("btnApply")) + "</button> " +
      '<button type="button" class="danger" data-reg-del="' + idx + '">' + esc(tr("btnDelAcc")) + "</button></td></tr>",
    ).join("");
    body.querySelectorAll("[data-reg-apply]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const r = state.registry[Number(btn.dataset.regApply)];
        if (r) void applyEndpoint(r.kind, r.addr, { blind: r.blind, nodeId: r.nodeId || null });
      });
    });
    body.querySelectorAll("[data-reg-del]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const r = state.registry[Number(btn.dataset.regDel)];
        if (!r || !r.id) return;
        void runWithLock("reg-del", async () => {
          await runJob("registry_delete", { recordId: r.id }, () => {});
          await loadRegistry();
          showOk("已移除该本机记录");
        });
      });
    });
  }

  async function applyEndpoint(kind, addr, extra) {
    if (!kind || !addr) return;
    return runWithLock("apply-endpoint", async () => {
      showError("");
      const result = await rpcCall("relay.endpoint.apply", Object.assign({ kind, addr }, extra || {}));
      state.lastAppliedTarget = { kind, addr };
      const fields = Array.isArray(result && result.appliedFields) ? result.appliedFields.join("、") : "";
      const restartMsg = result && result.requiresRestart ? "；注意：部分字段需重启节点后生效" : "";
      const warnMsg = result && Array.isArray(result.warnings) && result.warnings.length ? "\n提示：" + result.warnings.join("\n") : "";
      showOk("已写入本机配置（" + fields + "）" + restartMsg + "。如需回退可点「撤销上次到达点变更」。\n" + warnMsg);
      await loadEdgeSummary();
    });
  }

  async function undoLastChange() {
    return runWithLock("undo-endpoint", async () => {
      const r = await rpcCall("relay.endpoint.undo", {});
      if (r && r.cancelled) {
        showOk("已取消撤销操作，本机配置未改动");
      } else if (r && r.undone) {
        showOk("已撤销上次到达点变更（恢复非秘密字段，原监测令牌保持不变）");
        await loadEdgeSummary();
        await loadRegistry();
      } else {
        showOk("当前没有可撤销的上次到达点快照（或尚未发生经宿主确认的应用）");
      }
    });
  }

  /* ---------------- 账号与实例（高级设置） ---------------- */
  function fillAccountDropdowns() {
    const savedOpts = state.accounts.map((a) =>
      '<option value="' + esc(a.id) + '">' + esc((a.label || a.accountMasked || a.id) + " · " + (a.tokenMasked || "")) + "</option>",
    ).join("");
    const cfSel = $("cf-account-select");
    if (cfSel) {
      const prev = cfSel.value;
      cfSel.innerHTML = savedOpts || '<option value="">（暂无已保存账号）</option>';
      if (prev) cfSel.value = prev;
    }
    const instSel = $("inst-account");
    if (instSel) {
      const prev = instSel.value;
      instSel.innerHTML = '<option value="">留空（手填或本机账号）</option>' + savedOpts;
      if (prev) instSel.value = prev;
    }
    const dl = $("cf-domain-datalist");
    if (dl) {
      const domains = new Set();
      for (const a of state.accounts) {
        for (const z of (a.zones || [])) {
          if (z && z.name) domains.add(String(z.name).toLowerCase());
        }
      }
      if (state.edgeConfig && state.edgeConfig.isCustom && state.edgeConfig.targetDomain) domains.add(state.edgeConfig.targetDomain);
      dl.innerHTML = Array.from(domains).map((d) => '<option value="' + esc(d) + '"></option>').join("");
      if (!text("cf-domain") && domains.size) {
        const first = Array.from(domains)[0];
        $("cf-domain").value = first;
      }
    }
    syncWizardAccountMode();
  }

  function syncWizardAccountMode() {
    const mode = text("cf-account-mode") || "token";
    setHidden("cf-account-wrap", mode !== "saved");
    setHidden("cf-token-wrap", mode === "saved");
  }

  function renderAccounts() {
    if (state.surface === "gui") return;
    const body = $("acc-table-body");
    if (!state.accounts.length) {
      body.innerHTML = '<tr><td colspan="4" class="muted">暂无已保存账号</td></tr>';
    } else {
      body.innerHTML = state.accounts.map((a, idx) => {
        const zones = (a.zones || []).map((z) => esc(z.name)).join("、") || "—";
        return "<tr><td>" + esc(a.label || a.accountMasked || a.id) + "</td><td><code>" + esc(a.tokenMasked || "—") + "</code></td><td>" + zones + "</td><td>" +
          '<button type="button" class="ghost" data-acc-sync="' + idx + '">' + esc(tr("btnSyncAcc")) + "</button> " +
          '<button type="button" class="danger" data-acc-del="' + idx + '">' + esc(tr("btnDelAcc")) + "</button></td></tr>";
      }).join("");
      body.querySelectorAll("[data-acc-sync]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const a = state.accounts[Number(btn.dataset.accSync)];
          if (a) void runWithLock("acc-sync", async () => {
            const r = await runJob("cf_account_sync", { accountRef: a.id }, () => {});
            showOk("账号已同步" + (r && r.warnings && r.warnings.length ? "（" + r.warnings.join("；") + "）" : ""));
            await Promise.all([loadAccounts(), loadRegistry()]);
          });
        });
      });
      body.querySelectorAll("[data-acc-del]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const a = state.accounts[Number(btn.dataset.accDel)];
          if (a) void runWithLock("acc-del", async () => {
            await runJob("cf_account_delete", { accountRef: a.id }, () => {});
            showOk("已删除本机账号记录（不会删除 Cloudflare 资源）");
            await loadAccounts();
          });
        });
      });
    }
    fillAccountDropdowns();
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
    await runWithLock("acc-save", async () => {
      const result = await runJob("cf_account_save", {
        apiToken: token,
        accountId: text("acc-id") || null,
        label: text("acc-label") || null,
      }, () => {});
      $("acc-token").value = "";
      showOk("账号已保存：" + ((result && result.account && (result.account.label || result.account.accountMasked)) || ""));
      await loadAccounts();
      await loadRegistry();
    });
  }

  function renderInstances() {
    if (state.surface === "gui") return;
    const body = $("inst-table-body");
    if (!state.instances.length) {
      body.innerHTML = '<tr><td colspan="4" class="muted">暂无已加载实例（点「加载实例列表」获取）</td></tr>';
    } else {
      body.innerHTML = state.instances.map((inst) => {
        const verified = inst.verifiedRelay !== false;
        return "<tr><td><code>" + esc(inst.workerName) + "</code></td><td>" + esc((inst.domains || []).join("、") || "—") + "</td><td>" +
          (inst.hasMonitorDb ? "有" : "—") + "</td><td>" +
          (verified
            ? '<button type="button" class="ghost" data-inst-pick="' + esc(inst.workerName) + '" data-inst-dom="' + esc((inst.domains || [])[0] || "") + '">填入下方</button>'
            : '<span class="muted">未确认中继身份</span>') +
          "</td></tr>";
      }).join("");
      body.querySelectorAll("[data-inst-pick]").forEach((btn) => {
        btn.addEventListener("click", () => {
          $("inst-worker").value = btn.dataset.instPick || "";
          $("inst-domain").value = btn.dataset.instDom || "";
          if (state.instancesAccountRef) $("inst-account").value = state.instancesAccountRef;
        });
      });
    }
    const dl = $("inst-worker-datalist");
    if (dl) {
      const names = new Set(state.instances.map((i) => i.workerName).filter(Boolean));
      names.add("mobihop-edge-relay");
      dl.innerHTML = Array.from(names).map((n) => '<option value="' + esc(n) + '"></option>').join("");
    }
  }

  async function loadInstances() {
    await runWithLock("inst-load", async () => {
      const accountRef = text("inst-account") || null;
      const result = await runJob("cf_instances", {
        accountRef,
        apiToken: text("inst-token"),
        accountId: text("inst-account-id"),
      }, () => {});
      state.instances = (result && result.instances) || [];
      state.instancesAccountRef = accountRef;
      renderInstances();
      showOk("已加载 " + state.instances.length + " 个实例");
    });
  }

  function instCredentialParams() {
    return {
      accountRef: text("inst-account") || null,
      apiToken: text("inst-token"),
      accountId: text("inst-account-id"),
      workerName: text("inst-worker") || "mobihop-edge-relay",
    };
  }

  async function rollbackWorker() {
    await runWithLock("inst-rb", async () => {
      const params = Object.assign(instCredentialParams(), { versionNumber: num("inst-version", null) });
      const result = await runPlanFlow("cf_rollback", params, () => {});
      showOk("已回滚到版本 " + (result && result.rolledBackTo !== undefined ? result.rolledBackTo : "目标版本"));
      await loadInstances();
    });
  }

  async function deleteWorker() {
    await runWithLock("inst-del", async () => {
      const result = await runPlanFlow("cf_worker_delete", instCredentialParams(), () => {});
      showOk((result && result.message) || "Worker 已删除");
      await loadInstances();
      await loadRegistry();
    });
  }

  async function resetMonitorPassword() {
    await runWithLock("inst-reset-pw", async () => {
      const params = Object.assign(instCredentialParams(), { domain: text("inst-domain") || null });
      const result = await runPlanFlow("cf_password_reset", params, () => {});
      state.lastSecretHandle = (result && result.secretHandle) || null;
      renderWizardResult(result);
      showOk("监测台密码已重置。新密码已生成一次性凭据句柄，请点击「在宿主安全窗口查看密码」由宿主展示。");
    });
  }

  /* ---------------- 向导 ---------------- */
  function renderWizard() {
    if (state.surface === "gui") return;
    const { path, step } = state.wizard;
    document.querySelectorAll(".btn-wiz-method").forEach((btn) => {
      const on = btn.dataset.wizMethod === path;
      btn.classList.toggle("primary", on);
      btn.classList.toggle("ghost", !on);
    });
    for (let i = 0; i < 3; i++) {
      $("wiz-pill-" + i).classList.toggle("active", i === step);
      document.querySelector('[data-wiz-step="' + i + '"]').classList.toggle("hidden", i !== step);
    }
    setHidden("wiz-cf-source", path !== "cf");
    setHidden("wiz-vps-source", path !== "vps");
    setHidden("wiz-existing-source", path !== "existing");
    setHidden("wiz-cf-options", path !== "cf");
    setHidden("wiz-vps-options", path !== "vps");
    setHidden("wiz-existing-options", path !== "existing");

    setHidden("btn-wiz-run-cf", !(step === 2 && path === "cf"));
    setHidden("btn-wiz-run-existing", !(step === 2 && path === "existing"));
    setHidden("wiz-vps-actions", !(step === 2 && path === "vps"));
    $("btn-wiz-back").disabled = step === 0;
    $("btn-wiz-next").disabled = step === 2;
    syncWizardAccountMode();

    const lines = [];
    if (path === "cf") {
      lines.push("方式：Cloudflare 盲中继计划（cf_plan 预检 + 宿主确认票据）");
      lines.push("账号：" + (text("cf-account-mode") === "saved" ? ("已保存账号 " + text("cf-account-select")) : "本次输入的新 Token（不落盘明文）"));
      lines.push("域名：" + (text("cf-domain") || "（请在第 2 步确认）"));
      lines.push("Worker：" + (text("cf-worker") || "mobihop-edge-relay") + " · 模式：" + ($("cf-signaling-only").checked ? "纯信令（保留云监测台）" : "标准中继 + 云监测"));
      if ($("cf-override").checked) lines.push("注意：已勾选允许改绑被其它 Worker 占用的域名");
    } else if (path === "vps") {
      lines.push("方式：VPS 自建中继（零知识盲中继：" + ($("vps-blind").checked ? "是" : "否（令牌准入）") + "）");
      lines.push("公网地址：" + (text("vps-addr") || "—") + " : " + num("vps-port", 52018));
      lines.push("操作顺序：1) 生成脚本并在服务器执行；2) 把服务器末尾输出粘贴到下方框；3) 点「解析输出」；4) 点下方「应用到本机到达点」。");
    } else {
      lines.push("方式：解析已有中继输出并回填到本机");
      const parsed = state.vpsParsed;
      lines.push(parsed && parsed.ok ? ("已解析到达点：" + parsed.addr + "（blind=" + parsed.blind + "）") : "将在点击「应用到本机到达点」时先在本地解析第 1 步文本");
    }
    $("wiz-summary").textContent = lines.join("\n");
  }

  function renderWizardResult(result) {
    const lines = L.buildPlanDisplaySummary(result);
    $("wiz-result-summary").textContent = lines.length ? lines.join("\n") : (result && Object.keys(result).length ? "作业已完成" : "");
    state.lastSecretHandle = result && result.secretHandle ? result.secretHandle : state.lastSecretHandle;
    setHidden("btn-wiz-reveal", !state.lastSecretHandle);
    const ep = result && result.endpoint;
    state.lastAppliedTarget = ep && ep.addr ? { kind: ep.kind || "cloudflareEdgeRoom", addr: ep.addr, blind: ep.blind, endpoint: ep } : state.lastAppliedTarget;
    setHidden("btn-wiz-apply", !state.lastAppliedTarget || !state.lastAppliedTarget.addr);
  }

  function setWizardPath(path) {
    state.wizard.path = path;
    state.wizard.step = 0;
    renderWizard();
  }

  function wizardNext() {
    const { path, step } = state.wizard;
    if (step === 0) {
      if (path === "cf" && text("cf-account-mode") === "saved" && !text("cf-account-select")) {
        showError("请下拉选择一个已保存账号（或切回「输入新 API Token」）"); return;
      }
      if (path === "cf" && text("cf-account-mode") !== "saved" && !text("cf-token")) {
        showError("请填写 Cloudflare API Token"); return;
      }
      if (path === "vps" && !text("vps-addr")) { showError("请填写服务器公网地址"); return; }
      if (path === "existing" && !text("existing-paste")) { showError("请粘贴已有输出"); return; }
      showError("");
      // 自动预填域名候选：若账号带 zones 且域名为空则填充第一个 zone。
      if (path === "cf" && !text("cf-domain")) {
        const acc = state.accounts.find((a) => a.id === text("cf-account-select"));
        const firstZone = acc && acc.zones && acc.zones[0] && acc.zones[0].name;
        if (firstZone) $("cf-domain").value = firstZone;
      }
      state.wizard.step = 1;
    } else if (step === 1) {
      if (path === "cf" && !text("cf-domain")) { showError("请确认或填写中继域名（第 2 步）"); return; }
      if (path === "existing") void parseExistingPreview();
      state.wizard.step = 2;
    }
    renderWizard();
  }

  async function parseExistingPreview() {
    const raw = text("existing-paste") || text("vps-paste");
    if (!raw) return null;
    const parsed = await nativeCall("parse_output", { output: raw });
    state.vpsParsed = parsed;
    if (parsed && parsed.ok) {
      $("wiz-result-summary").textContent = "已解析到达点：" + parsed.addr + "（blind=" + parsed.blind + (parsed.nodeId ? "，nodeId=" + parsed.nodeId : "") + "）";
      state.lastAppliedTarget = { kind: "selfHosted", addr: parsed.addr, blind: parsed.blind, parsed };
      setHidden("btn-wiz-apply", false);
    } else {
      showError((parsed && parsed.message) || "未能解析部署输出");
    }
    return parsed;
  }

  async function deployCloudflare() {
    const domain = text("cf-domain");
    if (!domain) { showError("请填写自定义域名"); switchTab("wizard"); return; }
    await runWithLock("cf-deploy", async () => {
      showError("");
      const accountMode = text("cf-account-mode");
      const useSaved = accountMode === "saved" && text("cf-account-select");
      const input = {
        accountRef: useSaved ? text("cf-account-select") : null,
        apiToken: useSaved ? "" : text("cf-token"),
        accountId: text("cf-account-id"),
        domain,
        workerName: text("cf-worker") || "mobihop-edge-relay",
        d1Name: text("cf-d1"),
        monitorPassword: text("cf-mon-pass") || null,
        monitorToken: text("cf-mon-token") || null,
        signalingOnly: $("cf-signaling-only").checked,
        saveAccount: $("cf-save-account").checked && !useSaved,
        accountLabel: null,
        overrideExistingOrigin: $("cf-override").checked,
      };
      const params = L.buildCfPlanParams(input);
      const result = await runPlanFlow("cf_deploy", params, (jobId, jobState, progress) => {
        $("wiz-result-summary").textContent = "作业 " + jobId + " · " + jobState + (progress !== undefined ? " · " + progress : "");
      });
      state.cfResult = result;
      // Token 用完立即从输入框清除，减少驻留时间。
      $("cf-token").value = "";
      renderWizardResult(result);
      showOk("部署完成（计划确认流程）：" + ((result && result.endpoint && result.endpoint.addr) || domain) + "。可直接点下方「应用到本机到达点」。");
      await Promise.allSettled([loadRegistry(), loadAccounts()]);
    });
  }

  async function applyWizardResult() {
    return runWithLock("wiz-apply", async () => {
      let target = state.lastAppliedTarget;
      if (state.wizard.path === "existing") {
        const parsed = (state.vpsParsed && state.vpsParsed.ok) ? state.vpsParsed : await parseExistingPreview();
        if (!parsed || !parsed.ok || !parsed.addr) return;
        target = { kind: "selfHosted", addr: parsed.addr, blind: parsed.blind, parsed };
      } else if (target && target.endpoint) {
        const ep = target.endpoint;
        const extra = {
          blind: ep.blind,
          nodeId: ep.nodeId || null,
          tcp: ep.tcp,
          ...(target.endpoint.relayToken || (state.cfResult && state.cfResult.endpoint && state.cfResult.endpoint.relayToken)
            ? { relayToken: state.cfResult.endpoint.relayToken }
            : {}),
        };
        if (parsedRelayTokenFromState()) extra.relayToken = parsedRelayTokenFromState();
        await applyEndpoint(ep.kind || "cloudflareEdgeRoom", ep.addr, extra);
        return;
      } else if (target && target.parsed) {
        const p = target.parsed;
        const extra = { blind: p.blind, nodeId: p.nodeId || null, tcp: typeof p.tcp === "boolean" ? p.tcp : true };
        if (p.relayToken) extra.relayToken = p.relayToken;
        await applyEndpoint("selfHosted", p.addr, extra);
        return;
      }
      showError("暂无可应用的到达点结果（请先完成部署或解析输出）");
    });
  }

  function parsedRelayTokenFromState() {
    return (state.vpsParsed && state.vpsParsed.relayToken) || (state.cfResult && state.cfResult.endpoint && state.cfResult.endpoint.relayToken) || null;
  }

  async function prepareVpsScript() {
    const publicAddr = text("vps-addr");
    if (!publicAddr) { showError("请填写服务器公网地址"); return; }
    await runWithLock("vps-prepare", async () => {
      const result = await runJob("self_hosted_prepare", {
        confirm: true,
        publicAddr,
        port: num("vps-port", 52018),
        blind: $("vps-blind").checked,
      }, () => {});
      state.vpsCommand = (result && result.installCommand) || "";
      $("vps-command").textContent = state.vpsCommand;
      setHidden("vps-command", !state.vpsCommand);
      showOk("安装脚本已生成：请复制到目标 VPS 执行（零知识盲中继脚本内嵌 systemd unit，无需仓库目录），完成后把末尾输出粘贴回下方。");
    });
  }

  async function parseVpsTextarea(sourceId) {
    const raw = text(sourceId);
    if (!raw) { showError("请粘贴脚本输出"); return; }
    const parsed = await nativeCall("parse_output", { output: raw });
    state.vpsParsed = parsed;
    if (!parsed || !parsed.ok) { showError((parsed && parsed.message) || "未能解析输出"); return; }
    state.lastAppliedTarget = { kind: "selfHosted", addr: parsed.addr, blind: parsed.blind, parsed };
    $("wiz-result-summary").textContent = "解析成功：" + parsed.addr + "（blind=" + parsed.blind + "）\n可点下方「应用到本机到达点」经宿主确认写入本机配置（非盲令牌照只写字段回填）。";
    setHidden("btn-wiz-apply", false);
    showOk("已解析到达点：" + parsed.addr);
  }

  async function saveVpsRecord() {
    if (!state.vpsParsed || !state.vpsParsed.ok || !state.vpsParsed.addr) { showError("请先解析有效输出"); return; }
    const name = (await askPrompt("实例名称（留空默认 vps-relay）", tr("dlgPromptTitle"), "vps-relay")) || "vps-relay";
    await runWithLock("vps-save", async () => {
      const p = state.vpsParsed;
      await runJob("registry_save_self_hosted", {
        name,
        addr: p.addr,
        blind: p.blind,
        nodeId: p.nodeId || null,
      }, () => {});
      showOk("已登记到本机中继清单");
      await loadRegistry();
    });
  }

  /* ---------------- 边缘优选 IP ---------------- */
  const EDGE_CATEGORY_LABELS = { ip: "IP 源", domain: "域名源", api: "API 源" };

  function syncSourceChecksFromDom() {
    if (!state.sourceChecked) return;
    document.querySelectorAll("#edge-sources-grid input[data-src-id]").forEach((box) => {
      state.sourceChecked.set(box.dataset.srcId, !!box.checked);
    });
  }

  function renderEdgeSources() {
    if (state.surface === "gui") return;
    const grid = $("edge-sources-grid");
    if (!state.edgeSources.length) {
      grid.innerHTML = '<div class="muted">源清单加载中或尚未加载</div>';
      $("edge-sources-count").textContent = "";
      return;
    }
    syncSourceChecksFromDom();
    if (!state.sourceChecked) {
      state.sourceChecked = new Map();
      for (const src of state.edgeSources) state.sourceChecked.set(src.id, !!src.recommended);
    }
    const opSel = $("edge-src-operator");
    const prevOp = opSel.value || "";
    const ops = Array.from(new Set(state.edgeSources.map((s) => s.operator).filter(Boolean))).sort();
    opSel.innerHTML = '<option value="">' + esc(state.locale === "zh-CN" ? "全部运营商" : "All operators") + "</option>" +
      ops.map((o) => '<option value="' + esc(o) + '">' + esc(o) + "</option>").join("");
    opSel.value = ops.includes(prevOp) ? prevOp : "";

    const q = ($("edge-src-filter").value || "").trim().toLowerCase();
    const activeOp = opSel.value || "";
    const visible = state.edgeSources.filter((src) => {
      if (activeOp && src.operator !== activeOp) return false;
      if (!q) return true;
      return (src.name + " " + src.url + " " + (src.operator || "") + " " + src.id).toLowerCase().includes(q);
    });

    if (!visible.length) {
      grid.innerHTML = '<div class="muted">' + esc(state.locale === "zh-CN" ? "没有匹配筛选条件的数据源" : "No sources match filter") + "</div>";
    } else {
      grid.innerHTML = ["ip", "domain", "api"].map((cat) => {
        const items = visible.filter((s) => s.category === cat);
        if (!items.length) return "";
        return '<details open class="edge-src-group"><summary>' + esc(EDGE_CATEGORY_LABELS[cat] || cat) + "（" + items.length + "）</summary>" +
          items.map((src) => {
            const checked = state.sourceChecked.get(src.id) ? "checked" : "";
            const opTag = src.operator ? " · " + esc(src.operator) : "";
            const recTag = src.recommended ? ' <span class="badge ok">' + (state.locale === "zh-CN" ? "推荐" : "Rec") + "</span>" : "";
            return '<label class="check" title="' + esc(src.url) + '"><input type="checkbox" data-src-id="' + esc(src.id) + '" ' + checked + "><span>" + esc(src.name) + opTag + recTag + "</span></label>";
          }).join("") + "</details>";
      }).join("");
    }
    grid.querySelectorAll("input[data-src-id]").forEach((box) => box.addEventListener("change", updateSourceCount));
    updateSourceCount(visible.length);
  }

  function updateSourceCount(visibleCount) {
    syncSourceChecksFromDom();
    const total = state.edgeSources.length;
    let checked = 0;
    if (state.sourceChecked) for (const src of state.edgeSources) if (state.sourceChecked.get(src.id)) checked += 1;
    const shown = typeof visibleCount === "number" ? visibleCount : document.querySelectorAll("#edge-sources-grid input[data-src-id]").length;
    $("edge-sources-count").textContent = (state.locale === "zh-CN" ? "已选 " : "Selected ") + checked + " / " + total + (state.locale === "zh-CN" ? " 个源（当前筛选显示 " + shown + "）" : " sources (showing " + shown + ")");
  }

  async function loadEdgeSources() {
    try {
      const sources = await runJob("edge_sources", {}, () => {});
      state.edgeSources = Array.isArray(sources) ? sources : [];
      renderEdgeSources();
    } catch (e) { showError("加载数据源失败：" + errorText(e)); }
  }

  function selectRecommendedSources() {
    const recIds = new Set(state.edgeSources.filter((s) => s.recommended).map((s) => s.id));
    for (const src of state.edgeSources) state.sourceChecked.set(src.id, recIds.has(src.id));
    renderEdgeSources();
  }

  function selectedSourceIds() {
    syncSourceChecksFromDom();
    return state.sourceChecked ? state.edgeSources.filter((s) => state.sourceChecked.get(s.id)).map((s) => s.id) : [];
  }

  function edgePartitionKey(e) {
    return (e.targetDomain || "") + "|" + (e.port || 443);
  }

  function renderEdgeStore() {
    if (state.surface === "gui") return;
    const body = $("edge-table-body");
    const entries = (state.edgeStore && state.edgeStore.entries) || [];
    const sel = $("edge-store-target");
    const prevSel = sel.value || "";
    const partitions = new Map();
    for (const e of entries) {
      const k = edgePartitionKey(e);
      if (!partitions.has(k)) partitions.set(k, (e.targetDomain || "未绑定目标（旧数据）") + ":" + (e.port || 443));
    }
    const keys = Array.from(partitions.keys()).sort();
    sel.innerHTML = '<option value="">' + esc(state.locale === "zh-CN" ? "全部分区（共 " + entries.length + " 条）" : "All partitions (" + entries.length + ")") + "</option>" +
      keys.map((k) => '<option value="' + esc(k) + '">' + esc(partitions.get(k)) + "</option>").join("");
    sel.value = keys.includes(prevSel) ? prevSel : "";

    const filtered = entries.filter((e) => !sel.value || edgePartitionKey(e) === sel.value);
    if (!filtered.length) {
      body.innerHTML = '<tr><td colspan="10" class="muted">' + esc(state.locale === "zh-CN" ? "该分区暂无本机优选 IP" : "No IPs in this partition") + "</td></tr>";
    } else {
      body.innerHTML = filtered.map((entry, idx) => {
        const st = entry.steadyMiBPerSec !== undefined && entry.steadyMiBPerSec !== null ? entry.steadyMiBPerSec : entry.steadyMbps;
        const stText = st !== undefined && st !== null ? esc(Number(st).toFixed(2)) : "—";
        const applyBtn = entry.targetDomain
          ? '<button type="button" class="primary" data-edge-apply="' + idx + '">' + esc(tr("btnApply")) + "</button>"
          : '<span class="muted">' + esc(state.locale === "zh-CN" ? "请先按目标验证" : "Verify first") + "</span>";
        return "<tr><td><code>" + esc((entry.pinned ? "★ " : "") + entry.ip) + "</code></td><td>" + esc(entry.port) + "</td><td>" +
          esc(entry.targetDomain || "未绑定（旧）") + '<div class="muted">' + esc(entry.serviceIdentity === "verified" ? (state.locale === "zh-CN" ? "身份已核验" : "Verified") : (state.locale === "zh-CN" ? "身份未确认" : "Unconfirmed")) + "</div></td><td>" +
          esc(entry.operator || "—") + "</td><td>" + esc(entry.colo || "—") + "</td><td>" +
          (entry.tcpMs != null ? esc(entry.tcpMs) + " ms" : "—") + "</td><td>" + (entry.httpMs != null ? esc(entry.httpMs) + " ms" : "—") + "</td><td>" +
          stText + "</td><td>" + esc(entry.source || "—") + '</td><td><div class="row" style="margin:0">' + applyBtn +
          '<button type="button" class="danger" data-edge-del="' + idx + '">' + esc(tr("btnDelAcc")) + "</button></div></td></tr>";
      }).join("");
      body.querySelectorAll("[data-edge-apply]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const entry = filtered[Number(btn.dataset.edgeApply)];
          if (entry) void applyEdgeIp(entry);
        });
      });
      body.querySelectorAll("[data-edge-del]").forEach((btn) => {
        btn.addEventListener("click", () => {
          const entry = filtered[Number(btn.dataset.edgeDel)];
          if (entry) void deleteEdgeIp(entry);
        });
      });
    }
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

  async function applyEdgeIp(entry) {
    await runWithLock("edge-apply", async () => {
      const result = await rpcCall("relay.edge_ip.apply", {
        ip: entry.ip,
        targetDomain: entry.targetDomain,
        port: entry.port || 443,
      });
      const sw = result && result.switchedTarget ? "（已按确认先切换目标域名再应用）" : "";
      showOk("已设为固定连接 IP：" + ((result && result.edgeConnectIp) || entry.ip) + sw);
      await loadEdgeSummary();
    });
  }

  async function deleteEdgeIp(entry) {
    try {
      state.edgeStore = await runJob("edge_delete", {
        ip: entry.ip,
        targetDomain: entry.targetDomain || null,
        port: entry.port || 443,
      }, () => {});
      renderEdgeStore();
      showOk("已删除该分区中的 " + entry.ip);
    } catch (e) { showError("删除失败：" + errorText(e)); }
  }

  async function probeEdge() {
    const targetDomain = text("edge-domain");
    if (!targetDomain) { showError("请填写目标边缘域名（TLS SNI）"); return; }
    const sourceIds = selectedSourceIds();
    if (!sourceIds.length && !text("edge-sources") && !text("edge-custom")) {
      showError("请至少勾选 1 个数据源（可点「快速优选源」）或填写自定义源/候选");
      return;
    }
    await runWithLock("edge-probe", async () => {
      const payload = {
        targetDomain,
        port: num("edge-port", 443),
        sourceIds,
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
      setHidden("edge-result", true);
      setHidden("edge-progress", false);
      try {
        const result = await runJob("edge_probe", payload, (jobId, jobState, progress) => {
          $("edge-job").textContent = "作业 " + jobId.slice(0, 20) + " · " + jobState + (progress !== undefined ? " · " + progress : "");
        });
        // 诊断折叠且先经纯函数脱敏（不写明文 Token/密码）。
        const secrets = [text("cf-token"), text("inst-token"), text("acc-token")].filter(Boolean);
        $("edge-result-json").textContent = JSON.stringify(L.redactForDiagnostics(result, secrets), null, 2);
        setHidden("edge-result", false);
        if (result.store) state.edgeStore = result.store;
        renderEdgeStore();
        showOk("优选完成（" + result.targetDomain + ":" + result.port + "）：源成功 " + result.sourcesFetched + " / 失败 " + result.sourcesFailed +
          "，HTTP 通过 " + result.httpPassed + " / " + result.rawCandidates +
          (result.warnings && result.warnings.length ? "\n提示：" + result.warnings.join("\n") : ""));
      } finally {
        setHidden("edge-progress", true);
      }
    });
  }

  async function saveEdgePolicy() {
    await runWithLock("edge-pol", async () => {
      state.edgeStore = await runJob("edge_policy_update", {
        maxEntries: num("edge-policy-max", 20),
        overwriteRule: text("edge-policy-rule") || "mergeFastest",
      }, () => {});
      renderEdgeStore();
      showOk("策略已保存（对每个目标分区独立生效）");
    });
  }

  async function addEdgeEntry() {
    const ip = text("edge-manual-ip");
    if (!ip) { showError("请填写手动 IP"); return; }
    await runWithLock("edge-upsert", async () => {
      state.edgeStore = await runJob("edge_upsert", {
        ip,
        port: num("edge-port", 443),
        targetDomain: text("edge-domain") || null,
        note: text("edge-manual-note") || null,
        pinned: $("edge-manual-pinned").checked,
      }, () => {});
      $("edge-manual-ip").value = "";
      renderEdgeStore();
      showOk("已写入目标 " + (text("edge-domain") || "未绑定") + " 分区");
    });
  }

  async function clearEdgeEntries() {
    await runWithLock("edge-clear", async () => {
      state.edgeStore = await runJob("edge_clear", { keepPinned: true }, () => {});
      renderEdgeStore();
      showOk("已清空非置顶条目");
    });
  }

  /* ---------------- 宿主顶层秘密揭示 / 监测导出 / GUI 跳转 ---------------- */
  async function revealSecretHandle(handle) {
    if (!handle) { showError("暂无可展示的凭据句柄（已消费或过期）"); return; }
    try {
      const r = await rpcCall("relay.secret.reveal", { handle });
      if (r && r.shown) showOk("凭据已在宿主顶层安全窗口展示（一次性句柄已消费；明文未进入本插件页面）。");
      state.lastSecretHandle = null;
      setHidden("btn-wiz-reveal", true);
    } catch (e) {
      showError("揭示凭据失败（句柄可能已过期或已被使用）：" + errorText(e));
    }
  }

  async function monitorExportAndReveal() {
    const domain = text("ov-monitor-domain") || text("cf-domain") || (state.edgeConfig && state.edgeConfig.isCustom ? state.edgeConfig.targetDomain : "") || "";
    if (!domain) { showError("请先在输入框填写自定义域名（或先配置自建边缘）"); return; }
    await runWithLock("mon-export", async () => {
      const r = await rpcCall("relay.monitor.export", { domain });
      if (r && r.shown) showOk("已存监测凭据已在宿主顶层窗口展示（不会进入插件页面）");
    });
  }

  function openWebuiPage(page) {
    rpcMethod("host.open.webui", { page }, 15_000).then((r) => {
      if (r && r.opened === false) showError("未能打开完整控制台窗口（请手动从「插件」页打开）");
    }).catch((e) => showError("打开完整控制台失败：" + errorText(e)));
  }

  /* ---------------- GUI 专属视图（surface === 'gui'） ---------------- */
  async function refreshGuiSummary() {
    await loadEdgeSummary();
    let records = state.registry;
    try {
      const r = await nativeCall("job_list", {});
      const active = L.extractActiveJobs(r);
      $("gui-jobs-text").textContent = String(active.length);
    } catch {
      // 非关键计数，不阻断只读摘要。
    }
    try {
      records = await runJob("registry_list", {}, () => {});
      state.registry = Array.isArray(records) ? records : [];
    } catch {
      records = state.registry;
    }
    const summary = L.buildGuiSummary({ edgeConfig: state.edgeConfig, records, activeJobs: [] }, state.locale);
    state.guiRelays = summary.relayOptions;
    const sel = $("gui-relay-select");
    if (sel) {
      sel.innerHTML = state.guiRelays.length
        ? state.guiRelays.map((o, idx) => '<option value="' + idx + '">' + esc(o.label) + "</option>").join("")
        : '<option value="-1">' + esc(state.locale === "zh-CN" ? "（暂无已保存中继）" : "(no saved relays)") + "</option>";
    }
  }

  function applySurfaceLayout() {
    const layout = L.surfaceLayout(state.surface);
    if (layout === "gui-summary") {
      // GUI：物理移除 WebUI DOM（Token/D1/压测表单绝不渲染到 GUI iframe DOM）。
      const webuiRoot = $("view-webui");
      if (webuiRoot) webuiRoot.remove();
      $("view-gui").classList.remove("hidden");
      void refreshGuiSummary();
      void resumeActiveJobs({ silent: true });
    } else {
      // WebUI / 独立窗：移除 GUI 精简视图节点，避免双入口重复写路径。
      const guiRoot = $("view-gui");
      if (guiRoot) guiRoot.remove();
      $("view-webui").classList.remove("hidden");
    }
  }

  /* ---------------- 事件绑定（全部只绑定本 surface 保留的 DOM） ---------------- */
  function bindEvents() {
    // GUI 专属按钮（若 GUI 根已移除则为 null，直接跳过）。
    if (state.surface === "gui") {
      $("btn-gui-apply").addEventListener("click", () => {
        const idx = Number($("gui-relay-select").value);
        const item = state.guiRelays[idx];
        if (!item) { showError(state.locale === "zh-CN" ? "请先选择已有中继" : "Select a relay first"); return; }
        void applyEndpoint(item.kind, item.addr, { blind: item.blind, nodeId: item.nodeId });
      });
      $("btn-gui-open-webui").addEventListener("click", () => openWebuiPage("plugins"));
      $("btn-gui-open-network").addEventListener("click", () => openWebuiPage("network"));
      return;
    }

    document.querySelectorAll("#webui-tabs button").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    $("btn-ov-refresh").addEventListener("click", () => {
      void runWithLock("refresh-all", async () => {
        await Promise.allSettled([loadEdgeSummary(), loadRegistry(), loadAccounts(), resumeActiveJobs({ silent: false })]);
        showOk("状态已刷新");
      });
    });
    $("btn-ov-undo").addEventListener("click", () => void undoLastChange());
    $("btn-ov-monitor-export").addEventListener("click", () => void monitorExportAndReveal());

    document.querySelectorAll(".btn-wiz-method").forEach((btn) => {
      btn.addEventListener("click", () => setWizardPath(btn.dataset.wizMethod));
    });
    $("cf-account-mode").addEventListener("change", () => { syncWizardAccountMode(); renderWizard(); });
    $("cf-account-select").addEventListener("change", () => {
      const acc = state.accounts.find((a) => a.id === text("cf-account-select"));
      const firstZone = acc && acc.zones && acc.zones[0] && acc.zones[0].name;
      if (firstZone && !text("cf-domain")) $("cf-domain").value = firstZone;
      renderWizard();
    });
    $("cf-worker").addEventListener("input", renderWizard);
    $("cf-domain").addEventListener("input", renderWizard);
    $("btn-wiz-back").addEventListener("click", () => {
      if (state.wizard.step > 0) { state.wizard.step -= 1; renderWizard(); }
    });
    $("btn-wiz-next").addEventListener("click", wizardNext);
    $("btn-wiz-run-cf").addEventListener("click", () => void deployCloudflare());
    $("btn-wiz-run-existing").addEventListener("click", () => void applyWizardResult());
    $("btn-wiz-apply").addEventListener("click", () => void applyWizardResult());
    $("btn-wiz-reveal").addEventListener("click", () => void revealSecretHandle(state.lastSecretHandle));
    $("btn-wiz-undo").addEventListener("click", () => void undoLastChange());
    $("btn-existing-parse").addEventListener("click", () => void parseExistingPreview());
    $("btn-vps-prepare").addEventListener("click", () => void prepareVpsScript());
    $("btn-vps-copy").addEventListener("click", () => {
      const txt = state.vpsCommand || $("vps-command").textContent || "";
      if (!txt) { showError("请先生成安装脚本"); return; }
      navigator.clipboard?.writeText(txt).then(() => showOk("脚本已复制"), () => showOk("请手动选中脚本框复制"));
    });
    $("btn-vps-parse").addEventListener("click", () => void parseVpsTextarea("vps-paste"));
    $("btn-vps-save").addEventListener("click", () => void saveVpsRecord());

    $("btn-edge-sources-load").addEventListener("click", () => void loadEdgeSources());
    $("btn-edge-sources-quick").addEventListener("click", selectRecommendedSources);
    $("btn-edge-sources-all").addEventListener("click", () => {
      document.querySelectorAll("#edge-sources-grid input[data-src-id]").forEach((b) => { b.checked = true; });
      updateSourceCount();
    });
    $("btn-edge-sources-none").addEventListener("click", () => {
      document.querySelectorAll("#edge-sources-grid input[data-src-id]").forEach((b) => { b.checked = false; });
      updateSourceCount();
    });
    $("edge-src-filter").addEventListener("input", renderEdgeSources);
    $("edge-src-operator").addEventListener("change", renderEdgeSources);
    $("edge-store-target").addEventListener("change", renderEdgeStore);
    $("btn-edge-probe").addEventListener("click", () => void probeEdge());
    $("btn-edge-get").addEventListener("click", () => void loadEdgeStore());
    $("btn-edge-policy").addEventListener("click", () => void saveEdgePolicy());
    $("btn-edge-add").addEventListener("click", () => void addEdgeEntry());
    $("btn-edge-clear").addEventListener("click", () => void clearEdgeEntries());

    $("btn-acc-save").addEventListener("click", () => void saveAccount());
    $("btn-acc-refresh").addEventListener("click", () => void loadAccounts());
    $("btn-inst-load").addEventListener("click", () => void loadInstances());
    $("btn-inst-rollback").addEventListener("click", () => void rollbackWorker());
    $("btn-inst-delete").addEventListener("click", () => void deleteWorker());
    $("btn-inst-reset-pw").addEventListener("click", () => void resetMonitorPassword());
    $("btn-registry").addEventListener("click", () => void loadRegistry());

    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape" && promptCleanupActive) promptCleanupActive();
    });
  }

  /* ---------------- 宿主握手与消息桥 ---------------- */
  function onReady(params) {
    if (state.connected) return;
    state.connected = true;
    state.protocol = Number(params && params.protocolVersion) || 0;
    state.surface = L.normalizeSurface(params && params.surface);
    renderHost();
    applySurfaceLayout();
    bindEvents();
    applyI18n();
    void refreshHost();
    void resumeActiveJobs({ silent: true });
    if (state.surface !== "gui") {
      void loadAccounts();
      void loadRegistry();
      void loadEdgeSummary();
      void loadEdgeSources();
      void loadEdgeStore();
    }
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
    if (data.method === "host.ready") { onReady(data.params || {}); return; }
    if (data.method === "host.theme") { applyTheme(data.params && data.params.theme); return; }
    if (data.method === "host.locale") {
      state.locale = L.normalizeLocale(data.params && data.params.locale);
      if (state.connected) {
        applyI18n();
        if (state.surface === "gui") void refreshGuiSummary();
      }
      return;
    }
    if (data.id === undefined || data.id === null) return;
    const waiter = pending.get(data.id);
    if (!waiter) return;
    pending.delete(data.id);
    window.clearTimeout(waiter.timer);
    if (data.error) waiter.reject(new Error(String(data.error.message || "host.call failed")));
    else waiter.resolve(data.result);
  });

  applyTheme(initialTheme);
  applyI18n();
  window.setTimeout(() => {
    if (!state.connected && $("host-state")) $("host-state").textContent = tr("hostWait");
  }, 4000);
})();
