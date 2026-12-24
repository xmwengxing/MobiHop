/*
 * relay-deploy 插件纯逻辑层（Phase 6）：
 * - 同时以浏览器全局 `window.RelayLogic` 与 Node CommonJS `module.exports` 导出；
 * - 不直接访问 DOM、不访问网络、不依赖宿主 Bridge，便于 `node --test` 行为测试覆盖；
 * - 秘密卫生：所有展示给诊断摘要/JSON 的内容先经 `redactForDiagnostics` 脱敏。
 */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.RelayLogic = api;
  }
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const I18N = {
    "zh-CN": {
      appTitle: "中继部署",
      hostWait: "等待宿主握手…",
      hostConnected: "宿主已连接",
      hostRunningSuffix: " · 节点运行中",
      hostStoppedSuffix: " · 节点未运行",
      companionChecking: "Companion: 检测中",
      companionReady: "Companion: 已就绪",
      companionOffline: "Companion: 不可用",
      tabOverview: "我的中继",
      tabWizard: "添加中继",
      tabEdge: "优选连接 IP",
      tabAdvanced: "账号与高级设置",
      overviewTitle: "我的中继概览",
      overviewSub: "查看当前到达点与已保存中继；应用到本机须经宿主原生确认并走 Core 唯一写路径。",
      btnRefreshAll: "刷新状态",
      currentEdgeLabel: "当前到达点",
      edgeModeCustom: "自建边缘房间",
      edgeModeOfficial: "官方线路",
      edgeModeOff: "未开启边缘",
      myRelaysTitle: "已保存的中继",
      colRelayName: "名称",
      colRelayAddr: "地址",
      colRelayKind: "类型",
      colRelayMonitor: "监测",
      colActions: "操作",
      btnApply: "应用为当前到达点",
      btnUndoLast: "撤销上次到达点变更",
      noSavedRelays: "暂无已保存中继，可前往「添加中继」创建或粘贴已有中继",
      activeJobsTitle: "进行中的后台作业",
      btnCancelJob: "取消作业",
      noActiveJobs: "当前没有正在运行的后台作业",
      recentJobsTitle: "最近作业结果",
      btnMonitorExport: "在宿主安全窗口查看已存监测凭据",
      monitorDomainPlaceholder: "自定义域名，如 relay.example.com",
      guiTitle: "中继快速状态",
      guiDesc: "快速面板只提供状态查看与已有中继切换；添加中继、Token、D1 与压测请在完整控制台操作。",
      guiCurrentEdge: "当前边缘",
      guiSelectRelay: "选择已有中继",
      guiApplySelected: "应用到本机",
      guiOpenFullAdd: "在完整控制台添加 / 管理",
      guiOpenNetwork: "在完整控制台调整网络设置",
      guiPrivacyNote: "此处不显示也不输入任何 Token 或密码",
      wizardTitle: "三步添加中继",
      wizardSub: "支持 Cloudflare 边缘中继、VPS 自建中继，或粘贴已有中继输出；每屏最多 1 个必填手填项。",
      wizMethodCf: "Cloudflare 盲中继",
      wizMethodVps: "VPS 自建中继",
      wizMethodExisting: "粘贴已有输出",
      wizStep1: "第 1 步：来源与凭据",
      wizStep2: "第 2 步：目标与选项（已预填）",
      wizStep3: "第 3 步：执行与回填",
      btnNext: "下一步",
      btnPrev: "上一步",
      cfAccountModeLabel: "使用哪个 Cloudflare 账号？",
      cfAccountSavedOpt: "使用已保存的账号",
      cfAccountNewOpt: "输入新 API Token（本次或同时保存）",
      cfAccountSelectLabel: "已保存账号（下拉选择）",
      cfTokenLabel: "Cloudflare API Token",
      cfDomainLabel: "中继自定义域名",
      cfWorkerLabel: "Worker 名称（可下拉或修改）",
      cfAdvSummary: "高级选项（默认已填好，通常不用改）",
      cfD1Label: "D1 监测库名称（可选）",
      cfMonPassLabel: "自定义监测密码（可选，留空自动生成）",
      cfMonTokenLabel: "自定义监测 Token（可选，留空自动生成）",
      cfSignalingOnly: "纯信令模式（保留云监测台）",
      cfSaveAccount: "保存本次 Token 到本机账号库",
      cfOverrideOrigin: "域名已被其它 Worker 占用时允许改绑（谨慎）",
      vpsAddrLabel: "服务器公网 IP 或域名",
      vpsPortLabel: "监听端口（默认 52018）",
      vpsBlindLabel: "零知识盲中继模式（推荐）",
      vpsBlindNote: "VPS 自建中继支持零知识盲中继：服务器看不到房间内容与 peer 身份；脚本内嵌 systemd unit 与安装步骤。",
      btnBuildVpsScript: "生成自包含安装脚本",
      vpsScriptTitle: "在服务器执行下面的脚本",
      btnCopyScript: "复制脚本",
      vpsPasteLabel: "粘贴脚本末尾输出",
      vpsParseBtn: "解析输出",
      btnSaveVpsRecord: "登记到本机中继清单",
      vpsRecordNameLabel: "实例名称（可选，默认 vps-relay）",
      existingPasteLabel: "粘贴已有 --init 输出或配置片段",
      existingPasteHint: "支持粘贴 mobihop-relay --init 完整输出、MOBIHOP_RELAY_* 行或 TOML 片段；解析在本地纯内存完成。",
      wizConfirmSummaryTitle: "确认执行计划",
      wizStartCfBtn: "预检并确认部署",
      wizApplyResultBtn: "应用到本机到达点",
      btnRevealNewPassword: "在宿主安全窗口查看密码",
      wizSecretHandleNote: "新密码已生成一次性凭据句柄；点击按钮后由宿主顶层窗口安全展示，密码不会进入本插件页面。",
      edgeTitle: "边缘优选连接 IP",
      edgeDomainLabel: "验证域名（TLS SNI / Host）",
      edgePortLabel: "端口",
      edgeMaxLabel: "最多候选",
      edgeConcLabel: "并发",
      edgePrivacyNote: "隐私与流量提示：候选列表将从所选外部源获取，外部源可看到你的公网 IP；开启多流压测会消耗下行流量并对测速端点产生负载。压测默认关闭。",
      edgeSpeedToggle: "开启阶段三多流下行压测（消耗下行流量）",
      edgeSpeedAdvSummary: "压测高级参数（默认关闭压测时可忽略）",
      edgeSpeedTopLabel: "压测候选数",
      edgeSpeedConnsLabel: "单 IP 并发连接",
      edgeSpeedMsLabel: "单 IP 时长（毫秒）",
      edgeCustomCandLabel: "自定义候选 IP / 域名（可选）",
      edgeCustomUrlLabel: "自定义 HTTPS 源（每行一个，可选）",
      edgeSrcCardTitle: "内置数据源（默认只勾选 3 个推荐源，低噪声）",
      btnEdgeSourcesRefresh: "刷新源清单",
      btnEdgeSourcesQuick: "快速优选源（少源低噪声）",
      btnEdgeSourcesAll: "全选（当前筛选）",
      btnEdgeSourcesNone: "清空选择",
      edgeSrcSearchLabel: "搜索源",
      edgeSrcOpLabel: "运营商",
      edgeSaveStore: "探测完成后写入本机优选清单",
      edgeRuleLabel: "本次覆盖规则（仅当前分区）",
      btnStartProbe: "开始探测",
      btnRefreshStore: "刷新本机清单",
      edgeStoreTitle: "本机优选清单（按目标域名与端口分区）",
      edgePolMaxLabel: "分区上限",
      edgePolRuleLabel: "覆盖规则",
      btnSaveEdgePolicy: "保存策略",
      edgePartitionFilterLabel: "分区筛选",
      edgeManualIpLabel: "手动 IP",
      edgeManualNoteLabel: "备注",
      edgeManualPinnedLabel: "置顶",
      btnAddEdgeManual: "新增/更新到目标分区",
      btnClearEdgeNonPinned: "清空非置顶",
      edgeColIp: "IP",
      edgeColPort: "端口",
      edgeColTarget: "验证目标",
      edgeColOperator: "运营商",
      edgeColColo: "Colo",
      edgeColTcp: "TCP",
      edgeColHttp: "HTTP",
      edgeColSpeedMiB: "稳态 MiB/s",
      edgeColSource: "来源",
      edgeColActions: "操作",
      edgeRawJsonSummary: "诊断详情（已自动脱敏，点击展开）",
      advTitle: "账号与高级设置",
      advSub: "Cloudflare 账号库、Worker 实例回滚/删除/密码重置与中继注册表管理（低频操作收纳于此）。",
      accSaveTitle: "保存 Cloudflare 账号",
      accTokenLabel: "API Token（只进不回）",
      accIdLabel: "账号 ID（32 位 hex，可选）",
      accNameLabel: "备注名（可选）",
      btnSaveAcc: "校验并保存账号",
      btnRefreshAcc: "刷新账号",
      accTableLabel: "账号",
      accTableToken: "Token 掩码",
      accTableZones: "域名",
      btnSyncAcc: "同步",
      btnDelAcc: "删除",
      instTitle: "Cloudflare Worker 实例管理",
      instAccountRefLabel: "账号引用（下拉或留空）",
      instApiTokenLabel: "临时 API Token（可选）",
      instAccountIdLabel: "账号 ID（可选）",
      btnRefreshInst: "加载实例列表",
      instWorkerCol: "Worker",
      instDomainsCol: "绑定域名",
      instDbCol: "监测库",
      instActionCol: "选择",
      instWorkerLabel: "目标 Worker",
      instVersionLabel: "回滚版本号（留空上一版本）",
      btnRollbackW: "回滚 Worker",
      btnDeleteW: "删除 Worker",
      instResetDomainLabel: "监测台域名（可选）",
      btnResetMonPass: "重置监测台密码",
      regTitle: "本机中继注册表",
      btnRefreshReg: "刷新注册表",
      commonClose: "关闭",
      commonCancel: "取消",
      commonConfirm: "确认",
      commonCopy: "复制",
      commonCopied: "已复制",
      dlgPromptTitle: "输入实例名称",
      statusQueued: "排队中",
      statusRunning: "运行中",
      statusSucceeded: "已完成",
      statusFailed: "失败",
      statusCancelled: "已取消",
      statusInterrupted: "中断（Companion 重启）",
      statusCancelling: "取消中",
    },
    "en-US": {
      appTitle: "Relay Deploy",
      hostWait: "Waiting for host handshake…",
      hostConnected: "Host connected",
      hostRunningSuffix: " · Node running",
      hostStoppedSuffix: " · Node stopped",
      companionChecking: "Companion: checking",
      companionReady: "Companion: ready",
      companionOffline: "Companion: unavailable",
      tabOverview: "My Relays",
      tabWizard: "Add Relay",
      tabEdge: "Preferred IPs",
      tabAdvanced: "Accounts & Advanced",
      overviewTitle: "My Relay Overview",
      overviewSub: "Review your current endpoint and saved relays; applying to this node requires native host confirmation via the single Core write path.",
      btnRefreshAll: "Refresh",
      currentEdgeLabel: "Current endpoint",
      edgeModeCustom: "Custom edge room",
      edgeModeOfficial: "Official line",
      edgeModeOff: "Edge disabled",
      myRelaysTitle: "Saved relays",
      colRelayName: "Name",
      colRelayAddr: "Address",
      colRelayKind: "Type",
      colRelayMonitor: "Monitor",
      colActions: "Actions",
      btnApply: "Apply as endpoint",
      btnUndoLast: "Undo last endpoint change",
      noSavedRelays: "No saved relays yet. Go to Add Relay or paste an existing relay output.",
      activeJobsTitle: "Active background jobs",
      btnCancelJob: "Cancel job",
      noActiveJobs: "No background jobs are currently running",
      recentJobsTitle: "Recent job results",
      btnMonitorExport: "View saved monitor credential in host window",
      monitorDomainPlaceholder: "Custom domain, e.g. relay.example.com",
      guiTitle: "Relay Quick Status",
      guiDesc: "The quick panel only shows status and switches existing relays. Tokens, D1 and load tests are available in the full console.",
      guiCurrentEdge: "Current edge",
      guiSelectRelay: "Select existing relay",
      guiApplySelected: "Apply to this node",
      guiOpenFullAdd: "Add / manage in full console",
      guiOpenNetwork: "Adjust network in full console",
      guiPrivacyNote: "No tokens or passwords are displayed or entered here",
      wizardTitle: "Add a Relay in Three Steps",
      wizardSub: "Cloudflare edge relay, self-hosted VPS relay, or paste an existing output. At most one required manual field per screen.",
      wizMethodCf: "Cloudflare blind relay",
      wizMethodVps: "Self-hosted VPS relay",
      wizMethodExisting: "Paste existing output",
      wizStep1: "Step 1: Source & credential",
      wizStep2: "Step 2: Target & options (prefilled)",
      wizStep3: "Step 3: Run & apply",
      btnNext: "Next",
      btnPrev: "Back",
      cfAccountModeLabel: "Which Cloudflare account?",
      cfAccountSavedOpt: "Use a saved account",
      cfAccountNewOpt: "Enter a new API Token",
      cfAccountSelectLabel: "Saved accounts (dropdown)",
      cfTokenLabel: "Cloudflare API Token",
      cfDomainLabel: "Custom relay domain",
      cfWorkerLabel: "Worker name (dropdown or edit)",
      cfAdvSummary: "Advanced options (prefilled)",
      cfD1Label: "D1 database name (optional)",
      cfMonPassLabel: "Custom monitor password (optional)",
      cfMonTokenLabel: "Custom monitor token (optional)",
      cfSignalingOnly: "Signaling-only mode (keeps dashboard)",
      cfSaveAccount: "Save this Token to local account store",
      cfOverrideOrigin: "Allow moving domain from another Worker if occupied (caution)",
      vpsAddrLabel: "Server public IP or domain",
      vpsPortLabel: "Port (default 52018)",
      vpsBlindLabel: "Zero-knowledge blind relay (recommended)",
      vpsBlindNote: "Self-hosted VPS relay supports zero-knowledge blind mode: the server cannot see room contents or peer identities. Script embeds systemd unit and setup steps.",
      btnBuildVpsScript: "Generate self-contained script",
      vpsScriptTitle: "Run this script on your server",
      btnCopyScript: "Copy script",
      vpsPasteLabel: "Paste trailing script output",
      vpsParseBtn: "Parse output",
      btnSaveVpsRecord: "Save to local relay list",
      vpsRecordNameLabel: "Instance name (optional)",
      existingPasteLabel: "Paste existing --init output or config snippet",
      existingPasteHint: "Supports full mobihop-relay --init output, MOBIHOP_RELAY_* lines or TOML snippet; parsed locally in memory.",
      wizConfirmSummaryTitle: "Confirm Execution Plan",
      wizStartCfBtn: "Preflight and confirm deploy",
      wizApplyResultBtn: "Apply to local endpoint",
      btnRevealNewPassword: "View password in host window",
      wizSecretHandleNote: "A single-use secret handle was created. Click to show it in a top-level host window; plaintext never enters this plugin page.",
      edgeTitle: "Edge Preferred IPs",
      edgeDomainLabel: "Target domain (TLS SNI / Host)",
      edgePortLabel: "Port",
      edgeMaxLabel: "Max candidates",
      edgeConcLabel: "Concurrency",
      edgePrivacyNote: "Privacy & traffic note: candidate lists are fetched from selected external sources (they can see your public IP). Multi-stream load tests consume downstream bandwidth and load speed-test endpoints. Off by default.",
      edgeSpeedToggle: "Enable stage-3 multi-stream load test (uses downstream bandwidth)",
      edgeSpeedAdvSummary: "Load test advanced parameters",
      edgeSpeedTopLabel: "Load test top N",
      edgeSpeedConnsLabel: "Connections per IP",
      edgeSpeedMsLabel: "Duration per IP (ms)",
      edgeCustomCandLabel: "Custom candidate IPs / domains (optional)",
      edgeCustomUrlLabel: "Custom HTTPS sources (one per line, optional)",
      edgeSrcCardTitle: "Built-in sources (only 3 recommended sources preselected)",
      btnEdgeSourcesRefresh: "Reload sources",
      btnEdgeSourcesQuick: "Quick sources (few, low-noise)",
      btnEdgeSourcesAll: "Select all (filtered)",
      btnEdgeSourcesNone: "Clear selection",
      edgeSrcSearchLabel: "Search sources",
      edgeSrcOpLabel: "Operator",
      edgeSaveStore: "Save results to local store",
      edgeRuleLabel: "Overwrite rule (this partition only)",
      btnStartProbe: "Start probe",
      btnRefreshStore: "Reload local store",
      edgeStoreTitle: "Local preferred store (partitioned by domain and port)",
      edgePolMaxLabel: "Per-partition limit",
      edgePolRuleLabel: "Overwrite rule",
      btnSaveEdgePolicy: "Save policy",
      edgePartitionFilterLabel: "Partition filter",
      edgeManualIpLabel: "Manual IP",
      edgeManualNoteLabel: "Note",
      edgeManualPinnedLabel: "Pinned",
      btnAddEdgeManual: "Add / update in target partition",
      btnClearEdgeNonPinned: "Clear non-pinned",
      edgeColIp: "IP",
      edgeColPort: "Port",
      edgeColTarget: "Verified target",
      edgeColOperator: "Operator",
      edgeColColo: "Colo",
      edgeColTcp: "TCP",
      edgeColHttp: "HTTP",
      edgeColSpeedMiB: "Steady MiB/s",
      edgeColSource: "Source",
      edgeColActions: "Actions",
      edgeRawJsonSummary: "Diagnostics (redacted; click to expand)",
      advTitle: "Accounts & Advanced Settings",
      advSub: "Cloudflare account store, Worker rollback/delete/password reset and local relay registry (low-frequency operations).",
      accSaveTitle: "Save Cloudflare account",
      accTokenLabel: "API Token (write-only)",
      accIdLabel: "Account ID (32 hex, optional)",
      accNameLabel: "Label (optional)",
      btnSaveAcc: "Validate and save",
      btnRefreshAcc: "Reload accounts",
      accTableLabel: "Account",
      accTableToken: "Token (masked)",
      accTableZones: "Domains",
      btnSyncAcc: "Sync",
      btnDelAcc: "Delete",
      instTitle: "Cloudflare Worker management",
      instAccountRefLabel: "Account reference (dropdown or empty)",
      instApiTokenLabel: "One-off API Token (optional)",
      instAccountIdLabel: "Account ID (optional)",
      btnRefreshInst: "Load instances",
      instWorkerCol: "Worker",
      instDomainsCol: "Domains",
      instDbCol: "Monitor DB",
      instActionCol: "Pick",
      instWorkerLabel: "Target Worker",
      instVersionLabel: "Rollback version (blank = previous)",
      btnRollbackW: "Rollback Worker",
      btnDeleteW: "Delete Worker",
      instResetDomainLabel: "Monitor domain (optional)",
      btnResetMonPass: "Reset monitor password",
      regTitle: "Local relay registry",
      btnRefreshReg: "Reload registry",
      commonClose: "Close",
      commonCancel: "Cancel",
      commonConfirm: "Confirm",
      commonCopy: "Copy",
      commonCopied: "Copied",
      dlgPromptTitle: "Instance name",
      statusQueued: "Queued",
      statusRunning: "Running",
      statusSucceeded: "Succeeded",
      statusFailed: "Failed",
      statusCancelled: "Cancelled",
      statusInterrupted: "Interrupted (Companion restarted)",
      statusCancelling: "Cancelling",
    },
  };

  const POLL_BASE_MS = 1000;
  const POLL_MAX_BACKOFF_MS = 10_000;
  const POLL_GIVE_UP_FAILURES = 5;
  const POLL_GIVE_UP_WINDOW_MS = 30_000;
  const JOB_DEADLINE_MS = 20 * 60 * 1000;

  function normalizeLocale(raw) {
    return raw === "en-US" ? "en-US" : "zh-CN";
  }

  function t(locale, key) {
    const loc = normalizeLocale(locale);
    return (I18N[loc] && I18N[loc][key]) || I18N["zh-CN"][key] || key;
  }

  function normalizeSurface(raw) {
    if (raw === "gui") return "gui";
    if (raw === "standalone") return "standalone";
    return "webui";
  }

  function surfaceLayout(surface) {
    return normalizeSurface(surface) === "gui" ? "gui-summary" : "webui-full";
  }

  function wizardStepIds() {
    return ["source", "target", "result"];
  }

  /** 每屏手填必填项数量：除第 1 步必要凭据/地址外全部为下拉或系统预填值（0 个手填）。 */
  function wizardRequiredInputCount(stepIndex, path, form) {
    if (stepIndex <= 0) {
      if (path === "cf") {
        return form && form.accountRef ? 0 : 1;
      }
      return 1;
    }
    return 0;
  }

  /** 计划预检参数：剥离调用方自填的 confirm / approvalId（由计划与宿主票据流程授权）。 */
  function buildPlanParams(_kind, params) {
    const src = params && typeof params === "object" && !Array.isArray(params) ? params : {};
    const out = {};
    for (const [k, v] of Object.entries(src)) {
      if (k === "confirm" || k === "approvalId") continue;
      out[k] = v;
    }
    return out;
  }

  function buildCfPlanParams(form) {
    const f = form || {};
    const out = buildPlanParams("cf_deploy", {
      accountRef: f.accountRef || null,
      apiToken: typeof f.apiToken === "string" ? f.apiToken.trim() : "",
      accountId: typeof f.accountId === "string" ? f.accountId.trim() : "",
      domain: typeof f.domain === "string" ? f.domain.trim() : "",
      workerName: typeof f.workerName === "string" ? f.workerName.trim() : "",
      d1Name: typeof f.d1Name === "string" ? f.d1Name.trim() : "",
      monitorPassword: f.monitorPassword || null,
      monitorToken: f.monitorToken || null,
      signalingOnly: f.signalingOnly !== false,
      saveAccount: Boolean(f.saveAccount),
      accountLabel: f.accountLabel || null,
    });
    if (f.overrideExistingOrigin) out.overrideExistingOrigin = true;
    return out;
  }

  function jobNeedsPolling(state) {
    return state === "queued" || state === "running" || state === "cancelling";
  }

  function computeBackoffDelay(consecutiveFailures, baseMs, capMs) {
    const base = Number.isFinite(baseMs) && baseMs > 0 ? baseMs : POLL_BASE_MS;
    const cap = Number.isFinite(capMs) && capMs >= base ? capMs : POLL_MAX_BACKOFF_MS;
    if (!consecutiveFailures || consecutiveFailures <= 0) return base;
    const exp = Math.min(consecutiveFailures, 8);
    return Math.min(cap, Math.round(base * Math.pow(1.6, exp)));
  }

  function shouldGiveUpPolling(consecutiveFailures, windowElapsedMs) {
    return consecutiveFailures >= POLL_GIVE_UP_FAILURES && windowElapsedMs >= POLL_GIVE_UP_WINDOW_MS;
  }

  function extractActiveJobs(listResp) {
    const arr = Array.isArray(listResp)
      ? listResp
      : listResp && Array.isArray(listResp.jobs)
        ? listResp.jobs
        : [];
    return arr.filter((j) => j && typeof j.jobId === "string" && j.jobId && jobNeedsPolling(j.state));
  }

  /**
   * 将一次 `job_batch_status` 响应分发到正在跟踪的作业 ID 列表。
   * 纯函数：不修改入参，返回每个仍在运行/刚完成的作业的归类。
   */
  function applyJobStatuses(trackedIds, batchResp) {
    const ids = Array.isArray(trackedIds) ? trackedIds : [];
    const rows = batchResp && Array.isArray(batchResp.jobs) ? batchResp.jobs : [];
    const byId = new Map(rows.map((r) => [r && r.jobId, r]));
    const stillActive = [];
    const finished = [];
    const missing = [];
    for (const id of ids) {
      const job = byId.get(id);
      if (!job || job.found === false || job.state === "not_found") {
        missing.push(id);
        continue;
      }
      if (jobNeedsPolling(job.state)) {
        stillActive.push({ jobId: id, job });
      } else {
        finished.push({ jobId: id, job });
      }
    }
    return { stillActive, finished, missing };
  }

  function formatJobError(job, locale) {
    const err = (job && job.error) || {};
    const code = err.code ? "[" + err.code + "] " : "";
    const partialChanges = Array.isArray(job.partialChanges) ? job.partialChanges : [];
    const compensation = Array.isArray(job.compensation) ? job.compensation : [];
    let base = (job.error && err.message) || t(locale, job.state === "cancelled" ? "statusCancelled" : "statusFailed");
    if (job.state === "interrupted") base = err.message || t(locale, "statusInterrupted");
    const parts = [code + base];
    if (compensation.length) parts.push("补偿：" + compensation.join("；"));
    if (partialChanges.length) parts.push("未恢复差异：" + partialChanges.join("；"));
    return parts.join("\n");
  }

  function redactForDiagnostics(value, extraSecrets) {
    const extra = (Array.isArray(extraSecrets) ? extraSecrets : [])
      .filter((s) => typeof s === "string" && s.length >= 6);
    const secretKeyRe = /(token|password|secret|apikey|api_key|credential|authorization|privatekey|private_key)/i;
    function clean(val, depth) {
      if (depth > 12) return "[truncated]";
      if (typeof val === "string") {
        let out = val;
        out = out.replace(/c(?:fa|fu)t_[A-Za-z0-9_\-]{8,}/g, "***");
        out = out.replace(/((?:token|password|relay_token|monitor_token)\s*=\s*")[^"]*(")/gi, "$1***$2");
        for (const sec of extra) {
          if (sec && out.includes(sec)) out = out.split(sec).join("***");
        }
        return out;
      }
      if (Array.isArray(val)) return val.map((x) => clean(x, depth + 1));
      if (val && typeof val === "object") {
        const out = {};
        for (const [k, v] of Object.entries(val)) {
          if (secretKeyRe.test(k)) out[k] = "***";
          else out[k] = clean(v, depth + 1);
        }
        return out;
      }
      return val === undefined ? null : val;
    }
    return clean(value, 0);
  }

  function buildGuiSummary(input, locale) {
    const loc = normalizeLocale(locale);
    const cfg = (input && input.edgeConfig) || {};
    const records = Array.isArray(input && input.records) ? input.records : [];
    const activeJobs = Array.isArray(input && input.activeJobs) ? input.activeJobs.length : 0;
    let edgeText = t(loc, "edgeModeOff");
    if (cfg.mode === "custom") {
      edgeText = t(loc, "edgeModeCustom") + (cfg.edgeUrl ? "（" + cfg.edgeUrl + "）" : "");
    } else if (cfg.mode === "official") {
      // 官方模式只写模式名，绝不拼接官方域名或 IP。
      edgeText = t(loc, "edgeModeOfficial");
    }
    const relayOptions = [];
    const seen = new Set();
    for (const r of records) {
      if (!r || typeof r.addr !== "string" || !r.addr.trim()) continue;
      const addr = r.addr.trim();
      const kind = r.kind === "cloudflareEdgeRoom" ? "cloudflareEdgeRoom" : "selfHosted";
      const key = kind + "|" + addr;
      if (seen.has(key)) continue;
      seen.add(key);
      relayOptions.push({
        key,
        kind,
        addr,
        blind: r.blind !== false,
        nodeId: r.nodeId || null,
        label: (r.name ? r.name + " — " : "") + addr,
      });
    }
    return {
      edgeText,
      relayOptions,
      savedCountText: String(relayOptions.length),
      activeJobsText: String(activeJobs),
      activeJobsCount: activeJobs,
    };
  }

  /** 非秘密结果摘要（即使误传带 monitorPassword 的对象也绝不读取该字段）。 */
  function buildPlanDisplaySummary(result) {
    if (!result || typeof result !== "object") return [];
    const lines = [];
    if (result.domain) lines.push("域名：" + String(result.domain));
    if (result.workerName) lines.push("Worker：" + String(result.workerName));
    if (result.endpoint && result.endpoint.addr) lines.push("到达点：" + String(result.endpoint.addr));
    if (result.wssEndpoint) lines.push("WSS：" + String(result.wssEndpoint));
    if (typeof result.rolledBackTo === "number") lines.push("回滚到版本：" + String(result.rolledBackTo));
    if (typeof result.message === "string" && result.message.trim()) lines.push(result.message.trim());
    if (result.verification && typeof result.verification === "object") {
      const v = result.verification;
      lines.push("核验：health=" + (v.healthOk ? "ok" : "fail") + " mode=" + (v.modeMatched ? "ok" : "diff") + " wss101=" + (v.wss101Ok ? "ok" : "fail"));
    }
    if (Array.isArray(result.warnings) && result.warnings.length) {
      lines.push("提示：" + result.warnings.map(String).join("；"));
    }
    if (result.secretHandle) lines.push(t("zh-CN", "wizSecretHandleNote"));
    return lines;
  }

  return {
    I18N,
    POLL_BASE_MS,
    POLL_MAX_BACKOFF_MS,
    POLL_GIVE_UP_FAILURES,
    POLL_GIVE_UP_WINDOW_MS,
    JOB_DEADLINE_MS,
    normalizeLocale,
    t,
    normalizeSurface,
    surfaceLayout,
    wizardStepIds,
    wizardRequiredInputCount,
    buildPlanParams,
    buildCfPlanParams,
    jobNeedsPolling,
    computeBackoffDelay,
    shouldGiveUpPolling,
    extractActiveJobs,
    applyJobStatuses,
    formatJobError,
    redactForDiagnostics,
    buildGuiSummary,
    buildPlanDisplaySummary,
  };
});
