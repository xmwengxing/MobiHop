/* 远程桌面插件 UI — RD21 (v0.11.94)，独立窗左导航四页重写。
 *
 * 1. 回应宿主 plugin.hello / plugin.ping 握手；host.ready 后读配置并自动按设置启被控（D6）；
 * 2. 左导航四页：桌面墙（收藏巡检，单击观看 / 双击控制）、设备（组网列表直控 + 入站会话卡片）、
 *    远程协助（mrd1 一次性协助码）、设置（插件配置落盘 + 会话守卫只读）；
 * 3. 开窗一律发 host.open.viewer / host.open.plugin 给宿主页代开——沙箱 iframe 内
 *    window.open 会被拦截、__TAURI__ invoke 过不了 ACL，故「打开方式」选择框已不存在；
 * 4. 组网互信：设备页默认 mesh_trusted 免密直连；对方限制直控时凭据框回退密码/系统账号；
 * 5. 严格脱敏：绝不把访问密码 / 邀请串 / token 写入 console、localStorage 或诊断 JSON。
 */
(() => {
  "use strict";

  // ==== MHOP_RD_HOST_START_PURE_BEGIN ====
  // 纯逻辑块（无 DOM 依赖）：「开启本机被控」的结果判定（tests/ui/host-start.test.mjs 直接抽取执行）。
  // 纪律：失败绝不能被渲染成成功，只认三种输入——宿主返回、宿主抛错、两者皆缺。
  function describeHostStartOutcome(result, error) {
    if (error) {
      const message = String((error && error.message) || error || "");
      return {
        ok: false,
        code: "",
        message: message || "开启本机被控失败",
        reset: true,
      };
    }
    if (!result || typeof result !== "object") {
      return {
        ok: false,
        code: "",
        message: "开启本机被控失败：宿主没有返回结果",
        reset: true,
      };
    }
    // 只有显式的 ok === true 才算成功；其余一律按失败处理。
    if (result.ok !== true) {
      return {
        ok: false,
        code: String(result.code || ""),
        message: String(result.message || "开启本机被控失败"),
        reset: true,
        result: result,
      };
    }
    return { ok: true, code: "", message: "", reset: false, result: result };
  }

  // 受控只读共享目录：每行 `名称=绝对路径@设备IP[,设备IP]`（纯展示/校验，不触碰文件系统）。
  function parseShareDirLines(text) {
    return String(text == null ? "" : text)
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function validateShareDirLine(line) {
    const spec = String(line || "").trim();
    const at = spec.lastIndexOf("@");
    if (at <= 0) return "共享目录格式应为 名称=绝对路径@设备IP[,设备IP]";
    const left = spec.slice(0, at);
    const devices = spec.slice(at + 1).split(",").map((s) => s.trim()).filter(Boolean);
    const eq = left.indexOf("=");
    if (eq <= 0 || !left.slice(eq + 1).trim()) {
      return "共享目录格式应为 名称=绝对路径@设备IP[,设备IP]";
    }
    if (devices.length === 0) return "共享目录至少需要授权一个设备 IP 或 *";
    return "";
  }

  function shareDirNamesFromLines(text) {
    return parseShareDirLines(text).map((line) => {
      const at = line.lastIndexOf("@");
      const left = at > 0 ? line.slice(0, at) : line;
      const eq = left.indexOf("=");
      return eq > 0 ? left.slice(0, eq).trim() : "";
    }).filter(Boolean);
  }

  function parseZakoDisplayMode(text) {
    const raw = String(text == null ? "" : text).trim();
    if (!raw) return { ok: true, value: "", error: "" };
    const m = /^(\d{2,5})x(\d{2,5})@(\d{2,3})$/i.exec(raw);
    if (!m) return { ok: false, value: raw, error: "ZakoDisplay 模式格式应为 WIDTHxHEIGHT@HZ（例如 1080x1920@60）" };
    const width = Number(m[1]);
    const height = Number(m[2]);
    const hz = Number(m[3]);
    if (width < 320 || width > 7680 || height < 320 || height > 7680 || hz < 24 || hz > 240) {
      return { ok: false, value: raw, error: "ZakoDisplay 宽高须为 320–7680、刷新率须为 24–240Hz" };
    }
    return { ok: true, value: `${width}x${height}@${hz}`, error: "" };
  }

  // Windows 与 macOS 均已提供原生查看器（D3D11/MF 与 AppKit/VideoToolbox）；Linux 默认走 app 独立浏览器窗口。
  function preferredViewerMode(opts, platformText) {
    if (opts && opts.viaBrowser) return "browser";
    return /Win|Mac|Linux/i.test(String(platformText || "")) ? "native" : "app";
  }

  function formatToolErrorRaw(res, fallback) {
    const code = res && res.code ? String(res.code).trim() : "";
    const msg = res && res.message ? String(res.message).trim() : "";
    if (code) {
      if (!msg) return code;
      return msg.includes(code) ? msg : `${code}: ${msg}`;
    }
    return msg || String(fallback || "");
  }

  function isHostKeyChangedError(raw, code) {
    if (String(code || "").trim() === "host_key_changed") return true;
    return /host_key_changed|peer identity fingerprint changed/i.test(String(raw || ""));
  }

  function isMeshTrustRejectedError(raw, code) {
    if (String(code || "").trim() === "mesh_trust_rejected") return true;
    return String(raw || "").includes("mesh_trust_rejected");
  }
  // ==== MHOP_RD_HOST_START_PURE_END ====

  const parent = window.parent;
  const pending = new Map();
  const WALL_MAX = 9;
  const FILE_TRANSFER_PLUGIN_ID = "com.mobihop.file-transfer";
  const DEFAULT_CONFIG = {
    defaultPreset: "1080p60",
    listenPort: 47900,
    restrictDirect: false,
    authPassword: false,
    authAccount: false,
    allowAssist: true,
    allowPower: false,
    preventSleep: true,
    allowMultiView: false,
    followViewerResolution: false,
    awayMode: false,
    privacyImage: "",
    shareDirs: "",
    zakoDisplayMode: "",
    dsuEnabled: false,
    dsuPort: 26760,
  };
  // 插件配置键名规范只允许小写字母/数字/_/-/.，与前端驼峰字段名之间做一层映射。
  const CONFIG_KEY_MAP = {
    defaultPreset: "default_preset",
    listenPort: "listen_port",
    restrictDirect: "restrict_direct",
    authPassword: "auth_password",
    authAccount: "auth_account",
    allowAssist: "allow_assist",
    allowPower: "allow_power",
    preventSleep: "prevent_sleep",
    allowMultiView: "allow_multi_view",
    followViewerResolution: "follow_viewer_resolution",
    awayMode: "away_mode",
    privacyImage: "privacy_image",
    shareDirs: "share_dirs",
    zakoDisplayMode: "zako_display_mode",
    dsuEnabled: "dsu_enabled",
    dsuPort: "dsu_port",
  };

  const state = {
    connected: false,
    protocol: 0,
    plugin: null,
    connection: null,
    virtualIp: null,
    nodeRunning: false,
    nodeState: "unknown",
    peers: [],
    nativeAvailable: false,
    companion: null,
    companionError: null,
    error: null,
    refreshedAt: null,
    config: { ...DEFAULT_CONFIG },
    favorites: [], // [{host, name}]
    configLoaded: false,
    ephemeralHostPassword: "",
    hostPasswordVisible: true,
    page: "wall",
    wallTiles: new Map(), // host -> {host, name, sessionId, el, stateEl, ...}
    wallActive: new Map(), // host -> {el, key}：已有远程会话/正在打开时的占位卡片
    wallOpening: new Set(), // 正在从桌面墙打开远程窗口的 host（避免预览会话与正式会话冲突）
    credFor: null, // 展开凭据框的设备 IP
    lastAuth: {}, // 最近一次成功连接使用的凭据（仅内存保存，用于电源动作回退）
    credDraft: { mode: "access_password", username: "", password: "" },
    hostKeyConfirm: null, // {ip, name, options, raw}
    powerConfirm: null, // {ip, action}
    inboundConfirm: null, // inbound session id
    hostStopConfirm: false,
    busyKey: "",
    connectGen: 0,
    autoStartTried: false,
    hostManualStop: false,
    settingsDirty: false,
    startupDirty: false,
    lastTrustedSig: "",
  };
  let nextId = 1;
  let refreshInFlight = false;
  let wallConnectChain = Promise.resolve();

  const $ = (id) => document.getElementById(id);

  // 跟随宿主外观：host.theme 写入 data-mhop-theme，CSS 令牌统一切浅色/深色。
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.dataset.mhopTheme = t;
    document.documentElement.style.colorScheme = t;
  }
  applyTheme(window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");

  // P1-4：首次收到宿主消息后锁定父窗来源（回环 HTTP 或 Tauri 壳），此后只向该来源投递。
  let parentOrigin = "*";
  function isTrustedParentOrigin(origin) {
    if (!origin || origin === "null") return false;
    try {
      const u = new URL(origin);
      if (u.protocol === "tauri:") return true;
      if (u.protocol === "http:" || u.protocol === "https:") {
        const loopback = u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "tauri.localhost" || u.hostname === "[::1]";
        return loopback || u.hostname === window.location.hostname;
      }
    } catch (_) {
      return false;
    }
    return false;
  }

  function post(message) {
    parent.postMessage(message, parentOrigin);
  }

  function requestToHost(method, params, timeoutMs) {
    return new Promise((resolve, reject) => {
      const id = "rd-" + nextId++;
      const timer = window.setTimeout(() => {
        pending.delete(id);
        reject(new Error("请求超时：" + method));
      }, timeoutMs || 10000);
      pending.set(id, { resolve, reject, timer });
      post({ jsonrpc: "2.0", id, method, params: params || {} });
    });
  }

  function rpcCall(api, args, timeoutMs) {
    return requestToHost("host.call", { api, args: args || {} }, timeoutMs).then((result) => {
      if (result && typeof result === "object" && result.error) {
        throw new Error(String(result.error.message || "host.call failed"));
      }
      return result;
    });
  }

  function nativeCall(tool, args, timeoutMs) {
    return rpcCall("native.call", { tool, arguments: args || {} }, timeoutMs);
  }

  /** 建连类工具的等待上限：与核心侧 30s 工具级超时对齐，前端先行超时只会误报失败。 */
  const LONG_CALL_TIMEOUT_MS = 35000;
  /** 面板侧建连看门狗：companion 自身最多 8s 建连 + 5s 握手 + 5s 原生窗初始化，20s 兜底防止按钮永久卡在「正在连接」。 */
  const CONNECT_UI_TIMEOUT_MS = 20000;

  /** 请宿主页代开查看器窗 / 浏览器（沙箱内不能自己 window.open）。result: {opened}|{closed} */
  function hostOpenViewer(params) {
    return requestToHost("host.open.viewer", params);
  }

  function hostOpenPlugin(pluginId) {
    return requestToHost("host.open.plugin", { pluginId });
  }

  function errorText(error) {
    return error instanceof Error ? error.message : String(error);
  }

  /**
   * 把 Companion 返回的失败翻译成人话。
   * 纪律：不得区分「账号不存在」与「口令错误」——只给统一文案。
   */
  function explainAuthFailure(message) {
    const text = String(message || "");
    if (text.includes("连接超时")) {
      return text;
    }
    if (isHostKeyChangedError(text, "")) {
      return "对端主机指纹已变更（常见于重装、升级或切换系统登录态）；如确认仍是同一台设备，请在「设备」页卡片上点击「信任新指纹并重连」。";
    }
    if (text.includes("mesh_trust_rejected")) {
      return "对方没有信任直连（未开启组网互信或本机不在其信任集），请改用访问密码/系统账号连接。";
    }
    if (text.includes("assist_disabled")) {
      return "对方已关闭远程协助入口，协助码无法连入。";
    }
    if (text.includes("device_account_disabled")) {
      return "对方未开启「系统账号认证」（需在被控端设置里勾选后重新开启被控）。";
    }
    if (text.includes("device_account_unavailable")) {
      return "对方无法校验系统账号（权限不足或域不可达），请改用设备访问密码。";
    }
    if (text.includes("unsupported_auth_mode")) {
      return "对方不支持该认证方式，请升级插件后重试。";
    }
    if (text.includes("auth_locked_out")) {
      return "认证失败次数过多，已临时锁定 60 秒，请稍后重试。";
    }
    if (text.includes("handshake_timeout")) {
      return "已连上对方端口但未收到远程桌面握手响应：对方远程桌面插件进程可能异常或版本不兼容，请重启对方插件后重试。";
    }
    if (text.includes("timed out") || text.includes("Timeout")) {
      return "连接超时：对方远程桌面插件可能未启动或异常、未开启本机被控，或端口不一致 / 不在同一组网内。";
    }
    if (text.includes("ProcessExited") || text.includes("exited") || text.includes("crashed repeatedly")) {
      return "远程桌面宿主进程异常退出，正在自动重启；请稍等片刻后重试。";
    }
    if (text.includes("session_busy")) {
      return "对方正被另一个远程会话占用（单会话互斥），等对方结束后重试。";
    }
    if (text.includes("duplicate_viewer")) {
      return "该设备已有一个远程会话（可能上次连接未正常释放），请等片刻后重试。";
    }
    if (text.includes("invalid_token")) {
      return "认证未通过：账号或口令不正确（不区分账号是否存在）。";
    }
    if (text.includes("macOS Screen Recording permission")) {
      return "macOS 未授予「屏幕录制」权限：请在「系统设置 → 隐私与安全性 → 屏幕录制 / 辅助功能」中移除旧条目并重新添加 /Applications/MobiHop.app 后重试（ad-hoc 重装会改变签名哈希，需重新授权）。";
    }
    if (text.includes("macOS accessibility")) {
      return "macOS 未授予「辅助功能」权限：请在「系统设置 → 隐私与安全性 → 辅助功能」中移除旧条目并重新添加 /Applications/MobiHop.app 后重试。";
    }
    return "";
  }

  function setDot(id, kind) {
    const el = $(id);
    if (!el) return;
    el.classList.remove("ok", "wait", "off");
    el.classList.add(kind);
  }

  function showActionMsg(okText, errText) {
    const okEl = $("action-msg");
    const errEl = $("action-err");
    if (okText) {
      okEl.textContent = okText;
      okEl.classList.remove("hidden");
    } else {
      okEl.classList.add("hidden");
    }
    if (errText) {
      errEl.textContent = errText;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }

  function copyText(text) {
    if (!text) return false;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(() => {});
      return true;
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_) {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }

  // ---------- 派生状态 ----------
  function hostSnapshot() {
    return (state.companion && state.companion.host) || null;
  }
  function hostRunning() {
    return Boolean(hostSnapshot());
  }
  function inboundSessions() {
    const host = hostSnapshot();
    return host && Array.isArray(host.inbound) ? host.inbound : [];
  }
  function allOutboundViewers() {
    const c = state.companion;
    if (!c) return [];
    return Array.isArray(c.viewers) ? c.viewers : c.viewer ? [c.viewer] : [];
  }
  // 桌面墙缩略预览会话（windowMode=none + watchOnly）由格子自己管理，不算「我正在控制/观看」的正式会话。
  // 否则 renderWall 会把预览误判为已有远程会话，反复在预览图与「观看中」占位卡之间来回切换。
  function isWallPreviewViewer(v) {
    return Boolean(v) && v.preview === true;
  }
  function outboundViewers() {
    return allOutboundViewers().filter((v) => v && !isWallPreviewViewer(v));
  }
  function hasActiveSession() {
    return inboundSessions().length > 0 || outboundViewers().length > 0;
  }
  function peerPort() {
    return state.config.listenPort || 47900;
  }
  // 与 plugin_ui.rs / Host 的 IpAddr 规范化保持同口径（IPv6 压缩、IPv4 标准形式）。
  function canonicalIp(raw) {
    const s = String(raw || "").trim().toLowerCase();
    if (!s) return "";
    try {
      if (s.includes(":")) {
        const host = new URL("http://[" + s + "]/").hostname;
        return host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
      }
      return new URL("http://" + s + "/").hostname;
    } catch (_) {
      return s;
    }
  }
  // 与 plugin_ui.rs 完全统一的组网信任集口径：所有非本机/非中继节点，不按 online 过滤，
  // IPv4/IPv6 双栈都收集，规范化后排序去重。
  function peerTrustedIps() {
    const set = new Set();
    for (const p of state.peers || []) {
      if (!p || p.isSelf || p.isRelay) continue;
      for (const raw of [p.virtualIpv4, p.virtualIpv6]) {
        const ip = canonicalIp(raw);
        if (ip) set.add(ip);
      }
    }
    return Array.from(set).sort();
  }
  function expectedTrustedVips(restrict) {
    const isRestricted = restrict === undefined ? Boolean(state.config.restrictDirect) : Boolean(restrict);
    return isRestricted ? [] : peerTrustedIps();
  }
  function peerName(peer) {
    if (!peer) return "未知设备";
    return peer.alias || (peer.nodeId ? String(peer.nodeId).slice(0, 10) : "未知设备");
  }
  function peerByIp(ip) {
    return (state.peers || []).find((p) => p && (p.virtualIpv4 === ip || p.virtualIpv6 === ip)) || null;
  }
  function addrIpPort(addr) {
    const s = String(addr || "").trim();
    let m = /^\[([^\]]+)\]:(\d+)$/.exec(s);
    if (m) return { ip: m[1], port: Number(m[2]) };
    const first = s.indexOf(":");
    const last = s.lastIndexOf(":");
    if (first > 0 && first === last) {
      return { ip: s.slice(0, last), port: Number(s.slice(last + 1)) };
    }
    return { ip: s, port: 0 };
  }
  function outboundForIp(ip) {
    return outboundViewers().find((v) => v && addrIpPort(v.remote_addr).ip === ip) || null;
  }

  // ---------- 配置（插件 config，沙箱可写自己声明的非敏感项） ----------
  function parseFavorites(raw) {
    if (!raw || typeof raw !== "string") return [];
    try {
      const arr = JSON.parse(raw);
      if (!Array.isArray(arr)) return [];
      return arr
        .filter((f) => f && typeof f.host === "string" && f.host.trim())
        .slice(0, WALL_MAX)
        .map((f) => ({ host: String(f.host).trim(), name: String(f.name || f.host) }));
    } catch (_) {
      return [];
    }
  }

  async function loadConfig() {
    try {
      const snap = await rpcCall("plugin.config.get", {});
      const values = (snap && snap.values) || {};
      for (const key of Object.keys(DEFAULT_CONFIG)) {
        const wireKey = CONFIG_KEY_MAP[key];
        if (values[wireKey] !== undefined) state.config[key] = values[wireKey];
      }
      if (typeof state.config.listenPort !== "number" || !(state.config.listenPort >= 1)) {
        state.config.listenPort = DEFAULT_CONFIG.listenPort;
      }
      if (
        typeof state.config.dsuPort !== "number" ||
        !(state.config.dsuPort >= 1024 && state.config.dsuPort <= 65535)
      ) {
        state.config.dsuPort = DEFAULT_CONFIG.dsuPort;
      }
      for (const key of ["privacyImage", "shareDirs", "zakoDisplayMode"]) {
        if (typeof state.config[key] !== "string") state.config[key] = DEFAULT_CONFIG[key];
      }
      for (const key of ["allowMultiView", "followViewerResolution", "awayMode"]) {
        if (typeof state.config[key] !== "boolean") state.config[key] = DEFAULT_CONFIG[key];
      }
      state.favorites = parseFavorites(values.wall_favorites);
      state.configLoaded = true;
    } catch (err) {
      // 配置读取失败不能假装默认：保留默认值继续只读运行，并在诊断里如实留痕。
      state.error = "读取插件配置失败：" + errorText(err);
    }
  }

  async function saveConfig(patch, opts) {
    const values = {};
    for (const key of Object.keys(DEFAULT_CONFIG)) {
      values[CONFIG_KEY_MAP[key]] =
        patch && patch[key] !== undefined ? patch[key] : state.config[key];
    }
    if (opts && opts.saveFavorites === true) {
      values.wall_favorites = JSON.stringify(state.favorites || []);
    }
    const snap = await rpcCall("plugin.config.set", { values });
    const applied = (snap && snap.values) || values;
    for (const key of Object.keys(DEFAULT_CONFIG)) {
      const wireKey = CONFIG_KEY_MAP[key];
      if (applied[wireKey] !== undefined) state.config[key] = applied[wireKey];
    }
    if (applied.wall_favorites !== undefined) {
      state.favorites = parseFavorites(applied.wall_favorites);
    }
    return snap;
  }

  // ---------- 被控启停 ----------
  function derivedHostStartArgs() {
    const c = state.config;
    const restrict = Boolean(c.restrictDirect);
    const args = {
      display: 0,
      preset: c.defaultPreset || "1080p60",
      port: peerPort(),
      allowControl: restrict ? Boolean(c.authPassword || c.authAccount) : true,
      allowPowerActions: Boolean(c.allowPower),
      allowDeviceAccountAuth: Boolean(restrict && c.authAccount),
      allowMeshTrust: !restrict,
      trustedPeerVips: expectedTrustedVips(restrict),
      allowAssist: Boolean(c.allowAssist),
      preventSleep: c.preventSleep !== false,
      allowMultiView: Boolean(c.allowMultiView),
      followViewerResolution: Boolean(c.followViewerResolution),
      awayMode: Boolean(c.awayMode),
      shareDirs: parseShareDirLines(c.shareDirs),
      dsuEnabled: Boolean(c.dsuEnabled),
      dsuPort: Number.isFinite(c.dsuPort) && c.dsuPort >= 1024 && c.dsuPort <= 65535 ? Math.round(c.dsuPort) : 26760,
      persistent: true,
      autoGeneratePassword: Boolean(restrict && c.authPassword),
      inviteTtlSeconds: 600,
    };
    if (String(c.privacyImage || "").trim()) args.privacyImage = String(c.privacyImage).trim();
    const zako = parseZakoDisplayMode(c.zakoDisplayMode);
    if (zako.value) args.zakoDisplayMode = zako.value;
    if (state.virtualIp) args.advertiseIp = state.virtualIp;
    // 组网互信必须显式绑虚拟 IP（companion 也会自动绑，这里显式传避免任一侧旧版本不帮绑）。
    if (!restrict && state.virtualIp) {
      const ip = state.virtualIp;
      args.bindAddr = ip.includes(":") ? "[" + ip + "]:" + peerPort() : ip + ":" + peerPort();
    }
    return args;
  }

  async function ensureHostStarted(force) {
    if (!state.nativeAvailable) return false;
    if (hostRunning()) return true;
    if (state.autoStartTried && !force) return false;
    state.autoStartTried = true;
    let res = null;
    try {
      res = await nativeCall("desktop_host_start", derivedHostStartArgs(), LONG_CALL_TIMEOUT_MS);
    } catch (e) {
      const outcome = describeHostStartOutcome(null, e);
      if (outcome.reset) resetHostPassword();
      return false;
    }
    const outcome = describeHostStartOutcome(res, null);
    if (!outcome.ok) {
      if (outcome.reset) resetHostPassword();
      showActionMsg("", (outcome.code ? outcome.code + "：" : "") + (outcome.message || "开启本机被控失败"));
      return false;
    }
    if (res.accessPassword) {
      state.ephemeralHostPassword = String(res.accessPassword);
      state.hostPasswordVisible = true;
    }
    state.startupDirty = false;
    return true;
  }

  function resetHostPassword() {
    state.ephemeralHostPassword = "";
    state.hostPasswordVisible = true;
  }

  async function stopHost() {
    state.hostManualStop = true;
    await nativeCall("desktop_session_stop", { role: "host" });
    resetHostPassword();
    state.autoStartTried = false;
    state.hostStopConfirm = false;
  }

  // ---------- 开窗连接（设备行与桌面墙共用） ----------
  /** 调 desktop_viewer_connect 并加面板侧看门狗：超时后若迟到返回了会话，立刻停掉避免泄漏。 */
  async function nativeViewerConnect(args) {
    let timedOut = false;
    const call = nativeCall("desktop_viewer_connect", args, LONG_CALL_TIMEOUT_MS).then(
      (res) => {
        if (timedOut && res && res.sessionId) {
          nativeCall("desktop_session_stop", { sessionId: res.sessionId }).catch(() => {});
        }
        return res;
      },
      (err) => {
        if (timedOut) return null;
        throw err;
      },
    );
    let timer = null;
    const timeout = new Promise((_, reject) => {
      timer = window.setTimeout(() => {
        timedOut = true;
        reject(new Error("连接超时：等待远程桌面响应超过 " + Math.round(CONNECT_UI_TIMEOUT_MS / 1000) + " 秒。对方远程桌面插件可能未启动或异常，请稍后重试。"));
      }, CONNECT_UI_TIMEOUT_MS);
    });
    try {
      return await Promise.race([call, timeout]);
    } finally {
      if (timer) window.clearTimeout(timer);
    }
  }

  async function connectToPeer(ip, name, options) {
    const opts = options || {};
    const requestedMode = preferredViewerMode(
      opts,
      (typeof navigator !== "undefined" && (navigator.platform || navigator.userAgent)) || "",
    );
    const args = {
      host: ip,
      port: peerPort(),
      watchOnly: Boolean(opts.watchOnly),
      // Windows 走原生 D3D11/MF；macOS/Linux 默认由 companion 拉起独立浏览器应用窗（--app），显式浏览器打开则走默认浏览器。
      windowMode: requestedMode,
    };
    if (opts.cred) {
      args.authMode = opts.cred.mode;
      args.password = opts.cred.password;
      if (opts.cred.mode === "device_account") args.username = opts.cred.username;
    } else {
      args.authMode = "mesh_trusted";
    }
    if (opts.trustNewHostKey) {
      args.trustNewHostKey = true;
    }
    // 主控端「初始画质预设」：非只读预览的连接把设置里的档位随建连请求发给 Host，
    // 握手后由查看器立即应用，而不是沿用被控端启动时的分辨率。
    if (!opts.watchOnly) {
      args.preset = state.config.defaultPreset || "1080p60";
    }
    const res = await nativeViewerConnect(args);
    if (!res || !res.ok) {
      const raw = formatToolErrorRaw(res, "连接失败，请确认对方已开启本机被控");
      const err = new Error(raw);
      err.code = String((res && res.code) || "");
      err.rawMessage = raw;
      throw err;
    }
    // C2：原生 D3D11/MF 查看器或独立应用窗/系统浏览器已由 companion 在交互会话中直接拉起，不再重复调 hostOpenViewer。
    if (res.launchedMode === "native") {
      return { res, opened: true, reason: "", nativeWindow: true };
    }
    if (res.launchedMode === "app" || res.launchedMode === "browser") {
      return { res, opened: true, reason: "", nativeWindow: false };
    }
    const openedRes = await hostOpenViewer({
      mode: requestedMode === "browser" ? "browser" : "native",
      sessionId: res.sessionId,
      url: res.viewerUrl,
      title: "MobiHop 远程桌面 · " + name,
    }).catch((e) => ({ opened: false, reason: "host-open-error:" + errorText(e).slice(0, 60) }));
    return {
      res,
      opened: Boolean(openedRes && openedRes.opened),
      reason: (openedRes && openedRes.reason) || "",
      nativeWindow: false,
    };
  }

  async function openPeerViewer(peer, options) {
    const ip = peer.virtualIpv4 || peer.virtualIpv6 || "";
    const name = peerName(peer);
    const busyKey = "connect:" + ip + ":" + (options && options.watchOnly ? "watch" : "control");
    if (state.busyKey) {
      // 防止残留忙锁永久屏蔽按钮：若超过 15 秒自动释放并允许用户立即重试。
      if (state._busyKeySince && Date.now() - state._busyKeySince > 15000) {
        state.busyKey = "";
        state._busyKeySince = 0;
      } else {
        return;
      }
    }
    state.busyKey = busyKey;
    state._busyKeySince = Date.now();
    // 代际守卫：用户点「取消连接」后递增代次，迟到的结果一律作废（会话若建成则立刻停掉）。
    const gen = ++state.connectGen;
    const cred = options && options.cred ? options.cred : null;
    showActionMsg("正在连接 " + name + "（" + ip + "）…", "");
    renderDevices();
    try {
      const { res, opened, reason, nativeWindow } = await connectToPeer(ip, name, { ...options, cred });
      if (gen !== state.connectGen) {
        if (res && res.sessionId) {
          nativeCall("desktop_session_stop", { sessionId: res.sessionId }).catch(() => {});
        }
        return;
      }
      state.credDraft.password = "";
      if (state.hostKeyConfirm && state.hostKeyConfirm.ip === ip) state.hostKeyConfirm = null;
      if (cred) state.lastAuth[ip] = { authMode: cred.mode || "access_password", username: cred.username || "", password: cred.password || "" };
      if (opened) {
        if (nativeWindow) {
          showActionMsg("已连接并打开原生远程桌面窗口：" + name + "。", "");
        } else if (res && res.fallbackReason) {
          showActionMsg(
            "已连接并回退为浏览器查看器：" + name + "（原生不可用原因：" + res.fallbackReason + "）。",
            "",
          );
        } else {
          showActionMsg("已连接并打开远程桌面窗口：" + name + "。", "");
        }
      } else {
        showActionMsg(
          "",
          "已连上 " + name + "，但窗口没能打开" +
            (reason ? "（原因：" + reason + "）" : "（可能被浏览器拦截）") +
            "。本地地址：" + (res.viewerUrl || "") + "。桌面日志在数据目录 desktop.log。",
        );
      }
    } catch (e) {
      if (gen !== state.connectGen) return;
      const errCode = e && e.code ? String(e.code) : "";
      const raw = e.rawMessage || errorText(e);
      const explained = explainAuthFailure(raw);
      if (!cred && isMeshTrustRejectedError(raw, errCode)) {
        state.credFor = ip;
        showActionMsg("", state.page === "wall"
          ? "对方未信任直连，请到「设备」页填写访问密码或系统账号后连接。"
          : "对方未信任直连，请在下方填写凭据后连接。");
      } else if (isHostKeyChangedError(raw, errCode)) {
        state.hostKeyConfirm = { ip, name, options: options || {}, raw };
        if (state.page === "wall") {
          showPage("devices");
        }
        showActionMsg("", explained || raw);
      } else {
        showActionMsg("", explained || raw);
      }
    } finally {
      if (state.busyKey === busyKey) state.busyKey = "";
      renderDevices();
      if (gen === state.connectGen) await refresh();
    }
  }

  // ---------- 渲染：外壳状态 ----------
  function renderChrome() {
    const host = hostSnapshot();
    const blocker = state.companion && state.companion.hostStartBlocker;
    $("host-badge").textContent = state.connected
      ? "宿主已连接 · 协议 v" + (state.protocol || "?") + (state.nodeRunning ? " · 节点运行中" : " · 节点未运行")
      : "等待宿主握手…";
    $("plugin-version").textContent =
      "v" + ((state.plugin && state.plugin.version) || "0.11.94") +
      (state.plugin ? " · " + (state.plugin.state === "enabled" ? "已启用" : String(state.plugin.state || "")) : "");
    $("local-vip").textContent = state.virtualIp || "—";
    $("inbound-count").textContent = String(inboundSessions().length);
    $("outbound-count").textContent = String(outboundViewers().length);
    if (!state.nativeAvailable) {
      $("host-state").textContent = "不可用";
      setDot("host-dot", "off");
      $("companion-hint").textContent = "宿主浏览器无 native.call：只能查看设备列表";
    } else if (host) {
      const si = state.companion && state.companion.sessionInfo;
      if (si && si.state === "disconnected") {
        $("host-state").textContent = "会话断开";
        setDot("host-dot", "wait");
        $("companion-hint").textContent =
          "当前会话已断开（Disc），无法采集桌面帧；请在本机解锁/切回物理控制台（或管理员执行 tscon " +
          (si.sessionId ?? "<会话ID>") + " /dest:console）";
      } else if (si && si.state === "console_logonui") {
        $("host-state").textContent = si.canCaptureSecureDesktop ? "登录桌面" : "锁屏受限";
        setDot("host-dot", si.canCaptureSecureDesktop ? "ok" : "wait");
        $("companion-hint").textContent = si.canCaptureSecureDesktop
          ? "已接入 Winlogon 登录桌面，可远程输入登录密码"
          : "当前停留在锁屏/安全桌面（普通用户权限无法采集，需从系统服务以 SYSTEM 拉起）";
      } else {
        $("host-state").textContent = "运行中";
        setDot("host-dot", "ok");
        $("companion-hint").textContent = "监听 " + (host.listen_addr || "");
      }
    } else if (blocker && blocker.code) {
      $("host-state").textContent = "无法开启";
      setDot("host-dot", "off");
      $("companion-hint").textContent = "当前无法开启被控（" + blocker.code + "）：" + (blocker.message || "");
    } else {
      $("host-state").textContent = "未启动";
      setDot("host-dot", "wait");
      $("companion-hint").textContent = state.companionError ? "状态读取失败：" + state.companionError : "";
    }
  }

  // ---------- 渲染：桌面墙 ----------
  function isFavorite(ip) {
    return state.favorites.some((f) => f.host === ip);
  }

  async function toggleFavorite(peer) {
    const ip = peer.virtualIpv4 || peer.virtualIpv6 || "";
    if (!ip) return;
    if (!state.configLoaded) {
      await loadConfig();
      if (!state.configLoaded) {
        showActionMsg("", "配置尚未加载完成，暂无法保存桌面墙，请刷新重试。");
        return;
      }
    }
    const prev = state.favorites.slice();
    if (isFavorite(ip)) {
      state.favorites = state.favorites.filter((f) => f.host !== ip);
      await stopWallTile(ip);
      try {
        await saveConfig({}, { saveFavorites: true });
        showActionMsg("已从桌面墙移除 " + peerName(peer) + "。", "");
      } catch (e) {
        state.favorites = prev;
        showActionMsg("", "保存桌面墙失败：" + errorText(e));
      }
    } else {
      if (state.favorites.length >= WALL_MAX) {
        showActionMsg("", "桌面墙已满（9/9），先移除一台再收藏。设备仍可从列表直接打开。");
        return;
      }
      state.favorites.push({ host: ip, name: peerName(peer) });
      try {
        await saveConfig({}, { saveFavorites: true });
        showActionMsg("已加入桌面墙：" + peerName(peer) + "。", "");
      } catch (e) {
        state.favorites = prev;
        showActionMsg("", "保存桌面墙失败：" + errorText(e));
      }
    }
    renderWall();
    renderDevices();
  }

  async function stopWallTile(ip) {
    const tile = state.wallTiles.get(ip);
    if (!tile) return;
    if (tile.clickTimer) {
      window.clearTimeout(tile.clickTimer);
      tile.clickTimer = null;
    }
    if (tile.sessionId) {
      try {
        await nativeCall("desktop_session_stop", { sessionId: tile.sessionId });
      } catch (_) {
        // 已经结束的会话忽略，摘格照常进行
      }
    }
    tile.sessionId = null;
    if (tile.el && tile.el.parentNode) tile.el.parentNode.removeChild(tile.el);
    state.wallTiles.delete(ip);
  }

  function clearWallActiveCards() {
    for (const entry of state.wallActive.values()) {
      if (entry.el && entry.el.parentNode) entry.el.parentNode.removeChild(entry.el);
    }
    state.wallActive.clear();
  }

  function setWallTileState(tile, stateName, title, detail, actions) {
    tile.el.dataset.state = stateName;
    tile.stateEl.textContent = stateName === "ready" ? "" : (title || "");
    tile.placeholderEl.className = "wall-placeholder" + (stateName === "error" ? " error" : "");
    tile.phTitle.textContent = title || "";
    tile.phDetail.textContent = detail || "";
    tile.phActions.textContent = "";
    for (const btn of actions || []) tile.phActions.appendChild(btn);
  }

  function showWallTileError(tile, message, rawError, errorCode) {
    const raw = String(message || "连接失败");
    const text = raw.length > 150 ? raw.slice(0, 150) + "…" : raw;
    const retry = smallBtn("重试", "ghost", false, (ev) => {
      ev.stopPropagation();
      void stopWallTile(tile.host).then(() => renderWall());
    });
    const actions = [retry];
    if (isHostKeyChangedError(rawError || raw, errorCode)) {
      actions.push(smallBtn("去设备页信任新指纹", "primary", false, (ev) => {
        ev.stopPropagation();
        state.hostKeyConfirm = {
          ip: tile.host,
          name: fav_name(tile),
          options: { watchOnly: true },
          raw: String(rawError || raw),
        };
        showPage("devices");
      }));
    } else if (/密码|凭据|直控|认证/.test(raw)) {
      actions.push(smallBtn("去设备页", "ghost", false, (ev) => {
        ev.stopPropagation();
        showPage("devices");
      }));
    }
    setWallTileState(tile, "error", "无法显示缩略图", text, actions);
  }

  function createWallTile(fav) {
    const tile = {
      host: fav.host,
      name: fav.name,
      sessionId: null,
      el: null,
      stateEl: null,
      placeholderEl: null,
      phTitle: null,
      phDetail: null,
      phActions: null,
      clickTimer: null,
      offline: false,
    };
    const box = el("div", "wall-tile");
    box.dataset.state = "connecting";
    box.title = fav.name + "（" + fav.host + "）：单击仅观看，双击控制";
    const placeholder = el("div", "wall-placeholder");
    const phTitle = el("div", "ph-title", "连接中…");
    const phDetail = el("div", "ph-detail", fav.host);
    const phActions = el("div", "ph-actions");
    placeholder.appendChild(phTitle);
    placeholder.appendChild(phDetail);
    placeholder.appendChild(phActions);

    const bar = el("div", "tile-bar");
    const nameEl = el("span", "tile-name", fav.name);
    const stateEl = el("span", "tile-state", "连接中…");
    const tileActions = el("div", "tile-actions");
    const watchBtn = smallBtn("观看", "ghost", false, (ev) => {
      ev.stopPropagation();
      void openTileViewer(tile, true);
    });
    watchBtn.title = "打开仅观看的原生远程桌面窗口";
    const controlBtn = smallBtn("控制", "primary", false, (ev) => {
      ev.stopPropagation();
      void openTileViewer(tile, false);
    });
    controlBtn.title = "打开可控制的原生远程桌面窗口";
    tileActions.appendChild(watchBtn);
    tileActions.appendChild(controlBtn);
    bar.appendChild(nameEl);
    bar.appendChild(stateEl);
    bar.appendChild(tileActions);

    const removeBtn = el("button", "tile-remove", "×");
    removeBtn.type = "button";
    removeBtn.title = "移出桌面墙";
    removeBtn.addEventListener("click", async (ev) => {
      ev.stopPropagation();
      if (!state.configLoaded) {
        await loadConfig();
        if (!state.configLoaded) {
          showActionMsg("", "配置尚未加载完成，暂无法保存桌面墙，请刷新重试。");
          return;
        }
      }
      const prev = state.favorites.slice();
      state.favorites = state.favorites.filter((f) => f.host !== fav.host);
      await stopWallTile(fav.host);
      try {
        await saveConfig({}, { saveFavorites: true });
      } catch (e) {
        state.favorites = prev;
        showActionMsg("", "保存桌面墙失败：" + errorText(e));
      }
      renderWall();
      renderDevices();
    });

    box.appendChild(placeholder);
    box.appendChild(bar);
    box.appendChild(removeBtn);
    box.addEventListener("click", (ev) => {
      if (ev.target && ev.target.closest && ev.target.closest("button")) return;
      if (tile.clickTimer) window.clearTimeout(tile.clickTimer);
      tile.clickTimer = window.setTimeout(() => {
        tile.clickTimer = null;
        void openTileViewer(tile, true);
      }, 260);
    });
    box.addEventListener("dblclick", (ev) => {
      if (ev.target && ev.target.closest && ev.target.closest("button")) return;
      if (tile.clickTimer) {
        window.clearTimeout(tile.clickTimer);
        tile.clickTimer = null;
      }
      void openTileViewer(tile, false);
    });

    tile.el = box;
    tile.stateEl = stateEl;
    tile.placeholderEl = placeholder;
    tile.phTitle = phTitle;
    tile.phDetail = phDetail;
    tile.phActions = phActions;
    return tile;
  }

  async function connectWallTile(tile) {
    const host = tile.host;
    tile.offline = false;
    setWallTileState(tile, "connecting", "连接中…", host, []);
    const doConnect = async () => {
      if (!state.wallTiles.has(host)) return; // 排队期间已被移除/替换
      try {
        const res = await nativeCall("desktop_viewer_connect", {
          host,
          port: peerPort(),
          authMode: "mesh_trusted",
          watchOnly: true,
          windowMode: "none",
        }, LONG_CALL_TIMEOUT_MS);
        if (!state.wallTiles.has(host)) {
          if (res && res.sessionId) {
            try {
              await nativeCall("desktop_session_stop", { sessionId: res.sessionId });
            } catch (_) { /* 已断开忽略 */ }
          }
          return;
        }
        if (!res || !res.ok) {
          const rawErr = formatToolErrorRaw(res, "连接失败");
          const errCode = res && res.code ? String(res.code) : "";
          showWallTileError(tile, explainAuthFailure(rawErr) || rawErr, rawErr, errCode);
          tile.sessionId = null;
          return;
        }
        tile.sessionId = res.sessionId;
        const frame = document.createElement("iframe");
        frame.title = fav_name(tile) + " 桌面缩略图";
        frame.setAttribute("referrerpolicy", "no-referrer");
        // 缩略页运行在插件面板的 sandbox iframe 内（opaque origin），页面会带 preview=1
        // 连接 /ws，服务端仅对只读预览会话放行 Origin: null。
        frame.src = String(res.viewerUrl || "") + "?preview=1&embed=1";
        tile.el.insertBefore(frame, tile.el.firstChild);
        setWallTileState(tile, "ready", "", "", []);
      } catch (e) {
        if (!state.wallTiles.has(host)) return;
        showWallTileError(tile, explainAuthFailure(errorText(e)) || errorText(e));
      }
    };
    wallConnectChain = wallConnectChain.then(doConnect, doConnect);
    await wallConnectChain;
  }

  function fav_name(tile) {
    return tile && tile.name ? tile.name : (tile && tile.host) || "远程设备";
  }

  async function ensureWallTile(fav) {
    if (state.wallTiles.has(fav.host)) return;
    if (!state.nativeAvailable) return;
    const tile = createWallTile(fav);
    state.wallTiles.set(fav.host, tile);
    $("wall-grid").appendChild(tile.el);
    const peer = peerByIp(fav.host);
    if (peer && !peer.online) {
      tile.offline = true;
      setWallTileState(tile, "error", "设备离线", "对方当前不在线，设备重新上线后会自动重连预览。", []);
      return;
    }
    await connectWallTile(tile);
  }

  function ensureActiveWallCard(fav, outbound, opening) {
    const key = outbound
      ? "out:" + outbound.session_id + ":" + (outbound.permissions || []).join(",")
      : "opening";
    const existing = state.wallActive.get(fav.host);
    if (existing && existing.key === key) return;
    if (existing && existing.el && existing.el.parentNode) existing.el.parentNode.removeChild(existing.el);
    const card = el("div", "wall-active-card");
    const badge = outbound
      ? el("span", "badge-live", outbound.permissions && outbound.permissions.includes("control") ? "控制中" : "观看中")
      : el("span", "badge-live", "连接中");
    const title = el("div", "ac-title", fav.name);
    const sub = el("div", "ac-sub", opening ? fav.host + " · 正在打开远程窗口…" : fav.host + " · 已在独立远程窗口打开");
    const actions = el("div", "ac-actions");
    if (outbound) {
      actions.appendChild(smallBtn("断开", "danger", Boolean(state.busyKey), async () => {
        state.busyKey = "disconnect:" + fav.host;
        try {
          await nativeCall("desktop_session_stop", { sessionId: outbound.session_id });
          showActionMsg("已断开与 " + fav.name + " 的远程会话。", "");
        } catch (e) {
          showActionMsg("", errorText(e));
        } finally {
          state.busyKey = "";
          await refresh();
        }
      }));
    }
    actions.appendChild(smallBtn("移出桌面墙", "ghost", false, async () => {
      if (!state.configLoaded) {
        await loadConfig();
        if (!state.configLoaded) {
          showActionMsg("", "配置尚未加载完成，暂无法保存桌面墙，请刷新重试。");
          return;
        }
      }
      const prev = state.favorites.slice();
      state.favorites = state.favorites.filter((f) => f.host !== fav.host);
      if (outbound) {
        try { await nativeCall("desktop_session_stop", { sessionId: outbound.session_id }); } catch (_) {}
      }
      try {
        await saveConfig({}, { saveFavorites: true });
      } catch (e) {
        state.favorites = prev;
        showActionMsg("", "保存桌面墙失败：" + errorText(e));
      }
      renderWall();
      renderDevices();
    }));
    card.appendChild(badge);
    card.appendChild(title);
    card.appendChild(sub);
    card.appendChild(actions);
    state.wallActive.set(fav.host, { key, el: card });
    $("wall-grid").appendChild(card);
  }

  async function openTileViewer(tile, watchOnly) {
    const host = tile.host;
    const peer = peerByIp(host) || { alias: tile.name, virtualIpv4: host };
    state.wallOpening.add(host);
    try {
      await stopWallTile(host);
      renderWall();
      await openPeerViewer(peer, { watchOnly });
    } finally {
      state.wallOpening.delete(host);
      renderWall();
    }
  }

  function renderWall() {
    $("wall-empty").classList.toggle("hidden", state.favorites.length > 0);
    // 收藏被外部移除时回收对应格子/占位卡片；本页不可见时不建新预览会话（离页即释放）。
    for (const ip of [...state.wallTiles.keys()]) {
      if (!isFavorite(ip)) void stopWallTile(ip);
    }
    for (const [ip, entry] of [...state.wallActive.entries()]) {
      if (!isFavorite(ip)) {
        if (entry.el && entry.el.parentNode) entry.el.parentNode.removeChild(entry.el);
        state.wallActive.delete(ip);
      }
    }
    if (state.page !== "wall") return;
    for (const fav of state.favorites) {
      const outbound = outboundForIp(fav.host);
      if (outbound) {
        if (state.wallTiles.has(fav.host)) void stopWallTile(fav.host);
        ensureActiveWallCard(fav, outbound, false);
        continue;
      }
      if (state.wallOpening.has(fav.host)) {
        if (state.wallTiles.has(fav.host)) void stopWallTile(fav.host);
        ensureActiveWallCard(fav, null, true);
        continue;
      }
      const active = state.wallActive.get(fav.host);
      if (active) {
        if (active.el && active.el.parentNode) active.el.parentNode.removeChild(active.el);
        state.wallActive.delete(fav.host);
      }
      const existing = state.wallTiles.get(fav.host);
      const peer = peerByIp(fav.host);
      if (existing && peer && !peer.online && !existing.offline) {
        void stopWallTile(fav.host).then(() => renderWall());
        continue;
      }
      if (existing && existing.offline) {
        if (peer && peer.online) {
          void stopWallTile(fav.host).then(() => renderWall());
        }
        continue;
      }
      void ensureWallTile(fav);
    }
  }

  // ---------- 渲染：设备 ----------
  function pathTierLabel(peer) {
    switch (peer.pathTier) {
      case "direct": return ["直连", "direct"];
      case "relay": return ["中继", "relay"];
      case "peer-relay": return ["中继", "relay"];
      default: return ["未知", ""];
    }
  }

  function captureCredDraft() {
    const pw = $("cred-password");
    const un = $("cred-username");
    const mode = $("cred-mode");
    if (pw) state.credDraft.password = pw.value;
    if (un) state.credDraft.username = un.value;
    if (mode) state.credDraft.mode = mode.value;
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function smallBtn(label, className, disabled, onClick) {
    const btn = el("button", className || "ghost", label);
    btn.type = "button";
    btn.disabled = Boolean(disabled);
    if (onClick) btn.addEventListener("click", onClick);
    return btn;
  }

  function renderDevices() {
    captureCredDraft();
    const list = $("device-list");
    list.textContent = "";
    const peers = (state.peers || []).filter((p) => p && !p.isSelf && !p.isRelay);
    peers.sort((a, b) => Number(Boolean(b.online)) - Number(Boolean(a.online)));
    const visible = peers.filter((p) => p.virtualIpv4 || p.virtualIpv6);
    $("device-empty").classList.toggle("hidden", visible.length > 0);

    for (const peer of visible) {
      const ip = peer.virtualIpv4 || peer.virtualIpv6;
      const name = peerName(peer);
      const row = el("div", "dev-card" + (peer.online ? "" : " offline"));

      const top = el("div", "dev-top");
      const identity = el("div", "dev-identity");
      identity.appendChild(el("span", "dot " + (peer.online ? "ok" : "off")));
      const textCell = el("div", "dev-text");
      const nameLine = el("div", "dev-name");
      nameLine.appendChild(el("span", "nm", name));
      textCell.appendChild(nameLine);
      textCell.appendChild(el("div", "dev-sub", ip));
      identity.appendChild(textCell);
      top.appendChild(identity);

      const meta = el("div", "dev-meta");
      const [tierText, tierClass] = pathTierLabel(peer);
      meta.appendChild(el("span", "pill " + tierClass, peer.online ? tierText : "离线"));
      const osText = peer.osArch && peer.osArch !== "unknown" ? String(peer.osArch) : "";
      if (osText) meta.appendChild(el("span", "pill os", osText));
      top.appendChild(meta);
      row.appendChild(top);

      const actions = el("div", "dev-actions");
      const outbound = outboundForIp(ip);
      const busy = Boolean(state.busyKey);
      const fav = isFavorite(ip);
      const favFull = !fav && state.favorites.length >= WALL_MAX;

      if (outbound) {
        actions.appendChild(el("span", "badge-live", outbound.permissions && outbound.permissions.includes("control") ? "控制中" : "观看中"));
        actions.appendChild(smallBtn("断开", "danger", busy, async () => {
          state.busyKey = "disconnect:" + ip;
          try {
            await nativeCall("desktop_session_stop", { sessionId: outbound.session_id });
            showActionMsg("已断开与 " + name + " 的远程会话。", "");
          } catch (e) {
            showActionMsg("", errorText(e));
          } finally {
            state.busyKey = "";
            await refresh();
          }
        }));
      } else if (state.busyKey && state.busyKey.startsWith("connect:" + ip + ":")) {
        // 连接中：给明确的取消入口，不再让用户对着转圈的按钮干等。
        actions.appendChild(smallBtn("取消连接", "danger", false, () => {
          state.connectGen++;
          state.busyKey = "";
          showActionMsg("已取消连接 " + name + "。", "");
          renderDevices();
        }));
      } else {
        actions.appendChild(smallBtn("控制", "primary", busy || !peer.online, () => void openPeerViewer(peer, {})));
        actions.appendChild(smallBtn("观看", "ghost", busy || !peer.online, () => void openPeerViewer(peer, { watchOnly: true })));
        const browserBtn = smallBtn("浏览器", "ghost", busy || !peer.online, () => void openPeerViewer(peer, { viaBrowser: true }));
        browserBtn.title = "在浏览器中打开远程桌面查看器";
        actions.appendChild(browserBtn);
        const fileBtn = smallBtn("传文件", "ghost", busy || !peer.online, async () => {
          const res = await hostOpenPlugin(FILE_TRANSFER_PLUGIN_ID).catch(() => ({ opened: false }));
          if (res && res.opened) {
            showActionMsg("已打开文件传输窗口，请在其中选择同一台设备（" + name + "）。", "");
          } else {
            showActionMsg("", "文件传输独立窗没能打开（未安装/未启用文件传输插件？）。");
          }
        });
        fileBtn.title = "打开文件传输插件";
        actions.appendChild(fileBtn);
        // 电源：默认菜单两项；点后变二次确认条（沙箱内 confirm() 不可用）。
        const powerBtn = smallBtn("电源 ▾", "danger", busy || !peer.online, () => {
          state.powerConfirm = { ip, action: null };
          renderDevices();
        });
        powerBtn.title = "重启 / 关机对方设备（对方设置允许时才执行）";
        actions.appendChild(powerBtn);
        const star = smallBtn(fav ? "★" : "☆", fav ? "ghost star-on" : "ghost", favFull && !fav, () => void toggleFavorite(peer));
        star.title = fav ? "已加入桌面墙，点此移除" : favFull ? "桌面墙已满（9/9），先移除一台" : "加入桌面墙";
        actions.appendChild(star);
      }
      row.appendChild(actions);

      // 主机指纹变更二次确认条（用户显式确认后覆盖 known-hosts.json 并重连）
      if (state.hostKeyConfirm && state.hostKeyConfirm.ip === ip) {
        const confirm = state.hostKeyConfirm;
        const menu = el("div", "power-menu");
        menu.appendChild(el("span", null, name + " 的主机 TLS 指纹已变更（常见于重装、升级或切换系统登录态）。若确认仍是同一台设备，可更新本地记录并重连。"));
        menu.appendChild(smallBtn("信任新指纹并重连", "danger", busy, () => {
          const prevOpts = confirm.options || {};
          state.hostKeyConfirm = null;
          void openPeerViewer(peer, { ...prevOpts, trustNewHostKey: true });
        }));
        menu.appendChild(smallBtn("取消", "ghost", false, () => {
          state.hostKeyConfirm = null;
          renderDevices();
        }));
        row.appendChild(menu);
      }

      // 电源二次确认条
      if (state.powerConfirm && state.powerConfirm.ip === ip && !state.powerConfirm.action) {
        const menu = el("div", "power-menu");
        menu.appendChild(el("span", null, "对 " + name + " 执行："));
        for (const action of ["restart", "shutdown"]) {
          menu.appendChild(smallBtn(action === "restart" ? "重启" : "关机", "danger", busy, () => {
            state.powerConfirm = { ip, action };
            renderDevices();
          }));
        }
        menu.appendChild(smallBtn("取消", "ghost", false, () => {
          state.powerConfirm = null;
          renderDevices();
        }));
        row.appendChild(menu);
      }
      if (state.powerConfirm && state.powerConfirm.ip === ip && state.powerConfirm.action) {
        const action = state.powerConfirm.action;
        const menu = el("div", "power-menu");
        menu.appendChild(el("span", null, "确认" + (action === "restart" ? "重启" : "关机") + " " + name + "？对方关机后本页无法再连。"));
        menu.appendChild(smallBtn("确认执行", "danger", busy, async () => {
          const auth = state.lastAuth[ip] || null;
          state.busyKey = "power:" + ip;
          try {
            const mode = auth ? (auth.authMode === "device_account" ? "device_account" : "access_password") : "mesh_trusted";
            const args = { host: ip, port: peerPort(), action, authMode: mode };
            if (mode !== "mesh_trusted" && auth && auth.password) args.password = auth.password;
            if (mode === "device_account" && auth && auth.username) args.username = auth.username;
            const res = await nativeCall("desktop_power_action", args, LONG_CALL_TIMEOUT_MS);
            if (res && res.ok) {
              showActionMsg("已请求对方" + (action === "restart" ? "重启" : "关机") + "：" + name + "。", "");
            } else {
              const raw = formatToolErrorRaw(res, "对方拒绝了电源动作");
              if (!auth && explainAuthFailure(raw)) state.credFor = ip;
              showActionMsg("", explainAuthFailure(raw) || raw);
            }
          } catch (e) {
            const raw = errorText(e);
            if (!auth && explainAuthFailure(raw)) state.credFor = ip;
            showActionMsg("", explainAuthFailure(raw) || raw);
          } finally {
            state.powerConfirm = null;
            state.busyKey = "";
            await refresh();
          }
        }));
        menu.appendChild(smallBtn("取消", "ghost", false, () => {
          state.powerConfirm = null;
          renderDevices();
        }));
        row.appendChild(menu);
      }

      // 凭据框（对方限制直控时展开）
      if (state.credFor === ip) {
        const form = el("div", "cred-form");
        const modeSel = document.createElement("select");
        modeSel.id = "cred-mode";
        for (const [value, label] of [["access_password", "访问密码"], ["device_account", "系统账号"]]) {
          const opt = document.createElement("option");
          opt.value = value;
          opt.textContent = label;
          if (state.credDraft.mode === value) opt.selected = true;
          modeSel.appendChild(opt);
        }
        const userInput = el("input", null);
        userInput.id = "cred-username";
        userInput.type = "text";
        userInput.placeholder = "被控端系统账号（DOMAIN\\user 或 user@domain）";
        userInput.value = state.credDraft.username || "";
        userInput.className = "mono";
        const syncUserVisibility = () => {
          userInput.classList.toggle("hidden", modeSel.value !== "device_account");
        };
        modeSel.addEventListener("change", syncUserVisibility);
        const pwInput = el("input", "mono");
        pwInput.id = "cred-password";
        pwInput.type = "password";
        pwInput.placeholder = "访问密码 / 账号口令";
        pwInput.value = state.credDraft.password || "";
        pwInput.autocomplete = "off";
        form.appendChild(modeSel);
        form.appendChild(userInput);
        form.appendChild(pwInput);
        form.appendChild(smallBtn("连接", "primary", busy, () => {
          const cred = {
            mode: modeSel.value,
            username: userInput.value.trim(),
            password: pwInput.value,
          };
          if (!cred.password) {
            showActionMsg("", "请填写口令。");
            return;
          }
          if (cred.mode === "device_account" && !cred.username) {
            showActionMsg("", "请填写被控端系统账号。");
            return;
          }
          state.credFor = null;
          void openPeerViewer(peer, { cred });
        }));
        form.appendChild(smallBtn("取消", "ghost", false, () => {
          state.credFor = null;
          state.credDraft.password = "";
          renderDevices();
        }));
        row.appendChild(form);
        syncUserVisibility();
      }

      list.appendChild(row);
    }

    renderInbound();
  }

  function renderInbound() {
    const list = $("inbound-list");
    list.textContent = "";
    const inbound = inboundSessions();
    $("inbound-empty").classList.toggle("hidden", inbound.length > 0);
    for (const session of inbound) {
      const ip = addrIpPort(session.peer_addr).ip;
      const peer = peerByIp(ip);
      const name = peer ? peerName(peer) : ip;
      const controlling = Array.isArray(session.permissions) && session.permissions.includes("control");
      const row = el("div", "dev-card");
      const top = el("div", "dev-top");
      const identity = el("div", "dev-identity");
      identity.appendChild(el("span", "dot ok"));
      const textCell = el("div", "dev-text");
      textCell.appendChild(el("div", "dev-name", name));
      textCell.appendChild(el("div", "dev-sub", session.peer_addr || ""));
      identity.appendChild(textCell);
      top.appendChild(identity);
      const meta = el("div", "dev-meta");
      meta.appendChild(el("span", "badge-live", session.watch_only ? "仅观看" : controlling ? "控制中" : "观看中"));
      const when = session.connected_at_ms ? new Date(session.connected_at_ms).toLocaleTimeString() : "";
      if (when) meta.appendChild(el("span", "muted", when));
      if (session.watch_only) meta.appendChild(el("span", "muted", "不可授予"));
      top.appendChild(meta);
      row.appendChild(top);

      const actions = el("div", "dev-actions");
      if (!session.watch_only) {
        actions.appendChild(smallBtn(controlling ? "收回控制" : "授予控制", "ghost", Boolean(state.busyKey), async () => {
          state.busyKey = "inbound-control:" + session.session_id;
          try {
            await nativeCall("desktop_control_set", { allowControl: !controlling, sessionId: session.session_id });
            showActionMsg((!controlling ? "已授予" : "已收回") + "对 " + name + " 的控制权。", "");
          } catch (e) {
            showActionMsg("", errorText(e));
          } finally {
            state.busyKey = "";
            await refresh();
          }
        }));
      }
      if (state.inboundConfirm === session.session_id) {
        actions.appendChild(el("span", null, "确认断开？"));
        actions.appendChild(smallBtn("确认断开", "danger", false, async () => {
          state.busyKey = "inbound-disconnect:" + session.session_id;
          try {
            await nativeCall("desktop_disconnect_inbound", { sessionId: session.session_id });
            showActionMsg("已断开与 " + name + " 的入站会话。", "");
          } catch (e) {
            showActionMsg("", errorText(e));
          } finally {
            state.inboundConfirm = null;
            state.busyKey = "";
            await refresh();
          }
        }));
        actions.appendChild(smallBtn("取消", "ghost", false, () => {
          state.inboundConfirm = null;
          renderDevices();
        }));
      } else {
        actions.appendChild(smallBtn("断开", "danger", Boolean(state.busyKey), () => {
          state.inboundConfirm = session.session_id;
          renderDevices();
        }));
      }
      row.appendChild(actions);
      list.appendChild(row);
    }
  }

  // ---------- 渲染：设置 ----------
  function fillSettingsForm() {
    const c = state.config;
    $("cfg-preset").value = c.defaultPreset || "1080p60";
    $("cfg-port").value = String(c.listenPort || 47900);
    $("cfg-restrict").checked = Boolean(c.restrictDirect);
    $("cfg-authpw").checked = Boolean(c.authPassword);
    $("cfg-authacct").checked = Boolean(c.authAccount);
    $("cfg-assist").checked = Boolean(c.allowAssist);
    $("cfg-power").checked = Boolean(c.allowPower);
    $("cfg-prevent-sleep").checked = c.preventSleep !== false;
    $("cfg-multi-view").checked = Boolean(c.allowMultiView);
    $("cfg-follow-res").checked = Boolean(c.followViewerResolution);
    $("cfg-away-mode").checked = Boolean(c.awayMode);
    $("cfg-privacy-image").value = c.privacyImage || "";
    $("cfg-share-dirs").value = c.shareDirs || "";
    $("cfg-zako-mode").value = c.zakoDisplayMode || "";
    $("cfg-dsu-enabled").checked = Boolean(c.dsuEnabled);
    $("cfg-dsu-port").value = String(c.dsuPort || 26760);
    syncAuthBox();
    state.settingsDirty = false;
    $("cfg-saved-note").textContent = "";
  }

  function syncAuthBox() {
    const restricted = $("cfg-restrict").checked;
    $("cfg-auth-box").style.opacity = restricted ? "1" : ".55";
  }

  function readSettingsForm() {
    const port = Number($("cfg-port").value);
    const dsuPort = Number($("cfg-dsu-port").value);
    return {
      defaultPreset: $("cfg-preset").value,
      listenPort: Number.isFinite(port) ? Math.round(port) : DEFAULT_CONFIG.listenPort,
      restrictDirect: $("cfg-restrict").checked,
      authPassword: $("cfg-authpw").checked,
      authAccount: $("cfg-authacct").checked,
      allowAssist: $("cfg-assist").checked,
      allowPower: $("cfg-power").checked,
      preventSleep: $("cfg-prevent-sleep").checked,
      allowMultiView: $("cfg-multi-view").checked,
      followViewerResolution: $("cfg-follow-res").checked,
      awayMode: $("cfg-away-mode").checked,
      privacyImage: $("cfg-privacy-image").value.trim(),
      shareDirs: parseShareDirLines($("cfg-share-dirs").value).join("\n"),
      zakoDisplayMode: parseZakoDisplayMode($("cfg-zako-mode").value).value,
      dsuEnabled: $("cfg-dsu-enabled").checked,
      dsuPort: Number.isFinite(dsuPort) ? Math.round(dsuPort) : DEFAULT_CONFIG.dsuPort,
    };
  }

  function renderSettings() {
    const host = hostSnapshot();
    const blocker = state.companion && state.companion.hostStartBlocker;
    const active = hasActiveSession();
    $("guard-banner").classList.toggle("hidden", !active);
    // 会话守卫：活跃会话期间锁定鉴权类、协助/电源开关与端口（companion 侧同步拒绝，
    // 见执行方案 §2 需求 7 状态机）；画质预设与防止休眠可改并立即生效。
    for (const id of ["cfg-restrict", "cfg-authpw", "cfg-authacct", "cfg-assist", "cfg-power", "cfg-port", "cfg-multi-view", "cfg-follow-res", "cfg-away-mode", "cfg-privacy-image", "cfg-share-dirs", "cfg-zako-mode", "cfg-dsu-enabled", "cfg-dsu-port"]) {
      $(id).disabled = active;
    }
    $("btn-save-settings").disabled = false;

    if (host) {
      $("host-state-text").textContent = "运行中（" + (host.state || "") + "）";
      const portNum = addrIpPort(host.listen_addr).port || String(host.listen_addr || "").split(":").pop();
      const hostLabel = state.virtualIp || "本机虚拟IP";
      const formattedHost = hostLabel.includes(":") && !hostLabel.startsWith("[")
        ? "[" + hostLabel + "]"
        : hostLabel;
      $("host-addr-out").textContent = formattedHost + ":" + (portNum || peerPort());
      $("host-blocker").textContent = "";
      const pwVisible = Boolean(state.ephemeralHostPassword);
      $("host-pw-out").textContent = pwVisible
        ? state.hostPasswordVisible ? state.ephemeralHostPassword : "••••••••"
        : "—";
      $("btn-toggle-pw").classList.toggle("hidden", !pwVisible);
      $("btn-copy-pw").classList.toggle("hidden", !pwVisible);
      $("host-pw-note").textContent = pwVisible
        ? ""
        : "本页签未亲手启动被控时不掌握本次密码；重启被控后在本页回显。";
      const portChanged = Number($("cfg-port").value || peerPort()) !== Number(portNum || peerPort()) && !active;
      const liveHost = (state.companion && state.companion.host) || {};
      const dsuChanged =
        ($("cfg-dsu-enabled").checked !== Boolean(liveHost.dsu_enabled ?? state.config.dsuEnabled) ||
          Number($("cfg-dsu-port").value || 26760) !== Number(liveHost.dsu_port ?? state.config.dsuPort ?? 26760)) &&
        !active;
      const zakoNow = parseZakoDisplayMode($("cfg-zako-mode").value).value;
      const liveZako = parseZakoDisplayMode(liveHost.zako_display_mode || "").value;
      const shareNames = shareDirNamesFromLines($("cfg-share-dirs").value);
      const liveShareNames = Array.isArray(liveHost.shared_dir_names) ? liveHost.shared_dir_names : [];
      const startupChanged =
        (($("cfg-multi-view").checked !== Boolean(liveHost.allow_multi_view ?? state.config.allowMultiView)) ||
          ($("cfg-follow-res").checked !== Boolean(liveHost.follow_viewer_resolution ?? state.config.followViewerResolution)) ||
          ($("cfg-away-mode").checked !== Boolean(liveHost.away_mode ?? state.config.awayMode)) ||
          (Boolean($("cfg-privacy-image").value.trim()) !== Boolean(liveHost.privacy_image_configured)) ||
          (shareNames.join("\u0001") !== liveShareNames.join("\u0001")) ||
          (zakoNow !== liveZako) ||
          Boolean(state.startupDirty)) &&
        !active;
      $("port-restart-row").classList.toggle("hidden", !(portChanged || dsuChanged || startupChanged));
      $("port-restart-text").textContent = dsuChanged
        ? "DSU/Cemuhook 或监听端口已变更，当前被控仍使用旧配置。"
        : startupChanged
          ? "多端观摩 / 跟随分辨率 / Away Mode / 隐私背景 / 共享目录 / ZakoDisplay 等启动项已变更，需重启被控后生效。"
          : "监听端口已变更，当前被控仍在监听旧端口。";
    } else {
      $("host-state-text").textContent = blocker && blocker.code
        ? "无法开启（" + blocker.code + "）"
        : "未启动";
      $("host-addr-out").textContent = "—";
      $("host-pw-out").textContent = "—";
      $("btn-toggle-pw").classList.add("hidden");
      $("btn-copy-pw").classList.add("hidden");
      $("host-pw-note").textContent = "";
      $("host-blocker").textContent = blocker && blocker.code ? blocker.message || "" : "";
      $("port-restart-row").classList.add("hidden");
    }
    $("btn-host-start").disabled = hostRunning();
    $("btn-host-stop").classList.toggle("hidden", !hostRunning());
    if (!hostRunning()) {
      state.hostStopConfirm = false;
    }
    $("host-stop-confirm").classList.toggle("hidden", !state.hostStopConfirm);
    if (state.hostStopConfirm) {
      const inbound = inboundSessions();
      $("host-stop-confirm-text").textContent = inbound.length
        ? inbound.map((s) => {
            const ip = addrIpPort(s.peer_addr).ip;
            const peer = peerByIp(ip);
            return (peer ? peerName(peer) : ip) + " 正在" + (s.permissions && s.permissions.includes("control") ? "控制" : "查看") + "本机，停止将断开对方。确认停止？";
          }).join(" ")
        : "确认停止本机被控？";
    }
  }

  function renderAssist() {
    const disabled = !state.config.allowAssist;
    $("btn-gen-invite").disabled = disabled || !state.nativeAvailable;
    $("assist-gen-hint").textContent = disabled
      ? "本机设置已关闭远程协助：生成与连接均不可用，去「设置」开启。"
      : "需要本机被控已启动（打开本插件时已自动启动）；每次生成都会轮换，旧码立即失效。";
  }

  function renderDiagnostics() {
    const host = hostSnapshot();
    const diag = {
      phase: "RD21",
      tauriGlobalInPluginFrame: typeof window.__TAURI__ !== "undefined",
      handshake: state.connected ? "host.ready" : "waiting",
      protocol: state.protocol || null,
      nativeCallAvailable: state.nativeAvailable,
      virtualIp: state.virtualIp,
      nodeRunning: state.nodeRunning,
      peersOnline: (state.peers || []).filter((p) => p && !p.isSelf && !p.isRelay && p.online).length,
      favorites: state.favorites.length,
      hosting: hostRunning(),
      inbound: inboundSessions().length,
      outbound: outboundViewers().length,
      wallPreviews: allOutboundViewers().filter(isWallPreviewViewer).length,
      restrictDirect: Boolean(state.config.restrictDirect),
      allowAssist: Boolean(state.config.allowAssist),
      allowPower: Boolean(state.config.allowPower),
      preventSleep: state.config.preventSleep !== false,
      companion: state.companion,
      companionError: state.companionError,
      error: state.error,
      refreshedAt: state.refreshedAt,
    };
    $("diag").textContent = JSON.stringify(diag, null, 2);
  }

  function renderAll() {
    renderChrome();
    renderWall();
    renderDevices();
    renderAssist();
    renderSettings();
    renderDiagnostics();
  }

  // ---------- 刷新主循环 ----------
  async function refresh() {
    // RD21.21：忙锁看门狗——某次操作 Promise 永不 settle 时 busyKey 会锁死全部按钮
    // （真机症状：永久「正在连接」、点什么都没反应）。超过 45s 未清除自动重置。
    if (state.busyKey) {
      if (state._busyKeySeen !== state.busyKey) {
        state._busyKeySeen = state.busyKey;
        state._busyKeySince = Date.now();
      } else if (state._busyKeySince && Date.now() - state._busyKeySince > 45000) {
        state.busyKey = "";
        state._busyKeySeen = "";
        state._busyKeySince = 0;
        showActionMsg("", "上次操作超时未响应，已自动重置界面忙锁。请重试（反复出现请重启远程桌面插件）。");
      }
    } else {
      state._busyKeySeen = "";
      state._busyKeySince = 0;
    }
    if (!state.connected || refreshInFlight) return;
    refreshInFlight = true;
    $("refresh").disabled = true;
    state.error = null;
    try {
      if (!state.configLoaded) {
        await loadConfig();
        if (state.configLoaded && !state.settingsDirty) fillSettingsForm();
      }
      // 建连期间 companion 单线程正在等远端握手，此时再发 desktop_status 会排队并可能超时，
      // 导致面板误显示「本机被控未启动」；直接沿用上一次快照，连接结束后下一轮自动刷新。
      const statusCall = state.busyKey && state.busyKey.startsWith("connect:")
        ? Promise.resolve(state.companion)
        : nativeCall("desktop_status", {});
      const [plugin, connection, vip, peersRes, comp] = await Promise.allSettled([
        rpcCall("plugin.self.get"),
        rpcCall("network.connection_status.get"),
        rpcCall("device.identity.get_virtual_ip"),
        rpcCall("network.node_discovery.list_peers", {}),
        statusCall,
      ]);
      if (plugin.status === "fulfilled") state.plugin = plugin.value;
      if (connection.status === "fulfilled" && connection.value) {
        state.nodeRunning = Boolean(connection.value.nodeRunning);
        state.nodeState = String(connection.value.nodeState || "unknown");
      }
      if (vip.status === "fulfilled" && vip.value) {
        state.virtualIp = vip.value.active === false ? null : vip.value.virtualIp || vip.value.virtual_ip || null;
      } else {
        state.virtualIp = null;
      }
      if (peersRes.status === "fulfilled" && peersRes.value && Array.isArray(peersRes.value.peers)) {
        state.peers = peersRes.value.peers;
      }
      const hadHost = hostRunning();
      if (comp.status === "fulfilled") {
        state.nativeAvailable = true;
        state.companion = comp.value;
        state.companionError = null;
      } else {
        const msg = String((comp.reason && comp.reason.message) || comp.reason);
        state.nativeAvailable = !msg.includes("unknown host API") && !msg.includes("not attached");
        state.companionError = state.nativeAvailable ? msg : null;
        if (state.nativeAvailable) state.error = msg;
        state.companion = null;
      }

      // 被控后台任务意外退出（不是用户手动停止）时允许下一轮自动拉起，避免「进程崩了永远起不来」。
      if (hadHost && !hostRunning() && !state.hostManualStop) {
        state.autoStartTried = false;
      }
      // D6：首次按设置自动启被控（仅本页签一次，失败如实留在设置页状态里）。
      if (state.configLoaded && state.nativeAvailable && !hostRunning() && !state.autoStartTried && !state.hostManualStop && state.virtualIp) {
        const started = await ensureHostStarted(false);
        if (started) {
          try {
            state.companion = await nativeCall("desktop_status", {});
          } catch (_) { /* 下个刷新周期自会纠正 */ }
        }
      }

      // 信任集跟随组网变化热推送（只在无入站会话时；与 plugin_ui.rs 15s 巡检及 Host 守卫同口径，
      // 避免 8s/15s 两套不同口径互相覆盖；出站观看/控制会话不阻止本机被控设置热更新）。
      if (hostRunning() && state.nativeAvailable && inboundSessions().length === 0) {
        const wantTrusted = expectedTrustedVips();
        const sig = wantTrusted.join(",");
        const host = hostSnapshot();
        let curTrusted = null;
        if (host && Array.isArray(host.trusted_peer_vips)) {
          curTrusted = host.trusted_peer_vips.map(canonicalIp).filter(Boolean).sort().join(",");
        } else if (host && typeof host.trusted_peer_count === "number") {
          curTrusted = host.trusted_peer_count === wantTrusted.length ? sig : null;
        }
        if (curTrusted !== sig && sig !== state.lastTrustedSig) {
          state.lastTrustedSig = sig;
          try {
            await nativeCall("desktop_host_settings_update", { trustedPeerVips: wantTrusted });
          } catch (_) { state.lastTrustedSig = ""; /* active_session_conflict 等：下一周期再试 */ }
        }
      }

      state.refreshedAt = new Date().toISOString();
      // 出站会话刚断开（查看器被关/对端断开）时清掉残留的「已连接」成功横幅，别误导以为还连着。
      const outboundNow = outboundViewers().length;
      if (state._prevOutbound > 0 && outboundNow === 0) {
        showActionMsg("", "");
      }
      state._prevOutbound = outboundNow;
      renderAll();
    } finally {
      refreshInFlight = false;
      $("refresh").disabled = !state.connected;
    }
  }

  // ---------- 页面切换 ----------
  function showPage(page) {
    if (state.page === "wall" && page !== "wall") {
      for (const ip of [...state.wallTiles.keys()]) void stopWallTile(ip);
      clearWallActiveCards();
    }
    state.page = page;
    for (const btn of document.querySelectorAll("#side-nav button[data-page]")) {
      btn.classList.toggle("active", btn.dataset.page === page);
    }
    for (const id of ["wall", "devices", "assist", "settings"]) {
      $("page-" + id).classList.toggle("hidden", id !== page);
    }
    if (page === "settings" && !state.settingsDirty) fillSettingsForm();
    renderAll();
  }

  // ---------- 事件绑定 ----------
  for (const btn of document.querySelectorAll("#side-nav button[data-page]")) {
    btn.addEventListener("click", () => showPage(btn.dataset.page));
  }
  $("refresh").addEventListener("click", () => { void refresh(); });
  // RD21.21：一键自助恢复——停掉全部远程会话并清界面忙锁，无需卸载插件。
  $("btn-reset-conn")?.addEventListener("click", async () => {
    state.connectGen++;
    state.busyKey = "";
    state._busyKeySeen = "";
    state._busyKeySince = 0;
    try {
      await nativeCall("desktop_session_stop", { role: "all" });
    } catch (e) {
      // 无会话可停也算重置成功（连接状态已清）。
    }
    showActionMsg("已重置远程连接状态，请重新点击「控制」连接。", "");
    await refresh();
  });
  $("select-diag").addEventListener("click", () => {
    const pre = $("diag");
    const range = document.createRange();
    range.selectNodeContents(pre);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
  });

  for (const id of ["cfg-preset", "cfg-port", "cfg-restrict", "cfg-authpw", "cfg-authacct", "cfg-assist", "cfg-power", "cfg-prevent-sleep", "cfg-multi-view", "cfg-follow-res", "cfg-away-mode", "cfg-privacy-image", "cfg-share-dirs", "cfg-zako-mode", "cfg-dsu-enabled", "cfg-dsu-port"]) {
    $(id).addEventListener("input", () => { state.settingsDirty = true; $("cfg-saved-note").textContent = ""; });
    $(id).addEventListener("change", () => { state.settingsDirty = true; });
  }
  $("cfg-restrict").addEventListener("change", syncAuthBox);

  function validateSettingsInput() {
    for (const line of parseShareDirLines($("cfg-share-dirs").value)) {
      const err = validateShareDirLine(line);
      if (err) return err;
    }
    const zako = parseZakoDisplayMode($("cfg-zako-mode").value);
    if (!zako.ok) return zako.error;
    return "";
  }

  $("btn-save-settings").addEventListener("click", async () => {
    const inputErr = validateSettingsInput();
    if (inputErr) {
      showActionMsg("", inputErr);
      return;
    }
    const values = readSettingsForm();
    if (!(values.listenPort >= 1024 && values.listenPort <= 65535)) {
      showActionMsg("", "监听端口必须在 1024–65535 之间。");
      return;
    }
    if (!(values.dsuPort >= 1024 && values.dsuPort <= 65535)) {
      showActionMsg("", "DSU/Cemuhook 端口必须在 1024–65535 之间。");
      return;
    }
    const dsuChanged =
      values.dsuEnabled !== Boolean(state.config.dsuEnabled) ||
      values.dsuPort !== Number(state.config.dsuPort || 26760);
    const startupChanged =
      values.allowMultiView !== Boolean(state.config.allowMultiView) ||
      values.followViewerResolution !== Boolean(state.config.followViewerResolution) ||
      values.awayMode !== Boolean(state.config.awayMode) ||
      values.privacyImage !== String(state.config.privacyImage || "") ||
      values.shareDirs !== String(state.config.shareDirs || "") ||
      values.zakoDisplayMode !== String(state.config.zakoDisplayMode || "");
    state.busyKey = "save-settings";
    try {
      await saveConfig(values);
      state.settingsDirty = false;
      if (hostRunning() && startupChanged) state.startupDirty = true;
      $("cfg-saved-note").textContent = "已保存";
      if (hostRunning()) {
        try {
          const active = inboundSessions().length > 0;
          const upd = {
            preventSleep: values.preventSleep,
            preset: values.defaultPreset,
          };
          if (!active) {
            upd.allowAssist = values.allowAssist;
            upd.allowPowerActions = values.allowPower;
            upd.trustedPeerVips = expectedTrustedVips(values.restrictDirect);
            upd.allowMeshTrust = !values.restrictDirect;
            upd.allowDeviceAccountAuth = Boolean(values.restrictDirect && values.authAccount);
            upd.authPassword = Boolean(values.restrictDirect && values.authPassword);
            state.lastTrustedSig = "";
          }
          const updRes = await nativeCall("desktop_host_settings_update", upd);
          if (updRes && updRes.accessPassword) {
            state.ephemeralHostPassword = String(updRes.accessPassword);
            state.hostPasswordVisible = true;
          }
        } catch (e) {
          showActionMsg("", "设置已保存，但热更新被拒绝：" + errorText(e));
          await refresh();
          return;
        }
      }
      showActionMsg("设置已保存" + (values.restrictDirect && !values.authPassword && !values.authAccount ? "。注意：限制直控已开且未勾选任何认证方式，直接连接将被完全禁止。" : "。") + (dsuChanged ? "DSU/Cemuhook 变更需重启被控后生效。" : "") + (startupChanged && hostRunning() ? "多端观摩等启动项变更需重启被控后生效。" : ""), "");
    } catch (e) {
      showActionMsg("", errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });

  $("btn-host-start").addEventListener("click", async () => {
    const inputErr = validateSettingsInput();
    if (inputErr) {
      showActionMsg("", inputErr);
      return;
    }
    const values = readSettingsForm();
    state.busyKey = "host-start";
    try {
      await saveConfig(values);
      state.settingsDirty = false;
      state.autoStartTried = false;
      state.hostManualStop = false;
      const ok = await ensureHostStarted(true);
      if (ok) showActionMsg("本机被控已启动。", "");
    } catch (e) {
      showActionMsg("", errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });

  $("btn-host-stop").addEventListener("click", () => {
    state.hostStopConfirm = true;
    renderSettings();
  });
  $("btn-host-stop-no").addEventListener("click", () => {
    state.hostStopConfirm = false;
    renderSettings();
  });
  $("btn-host-stop-yes").addEventListener("click", async () => {
    state.busyKey = "host-stop";
    try {
      await stopHost();
      showActionMsg("本机被控已停止。", "");
    } catch (e) {
      showActionMsg("", errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });
  $("btn-restart-host").addEventListener("click", async () => {
    if (hasActiveSession()) {
      showActionMsg("", "有活跃远程会话时不能重启被控，请先断开会话。");
      return;
    }
    state.busyKey = "host-restart";
    try {
      const inputErr = validateSettingsInput();
      if (inputErr) {
        showActionMsg("", inputErr);
        return;
      }
      await saveConfig(readSettingsForm());
      await stopHost();
      state.autoStartTried = false;
      state.hostManualStop = false;
      const ok = await ensureHostStarted(true);
      if (ok) showActionMsg("被控已按新配置重启。", "");
    } catch (e) {
      showActionMsg("", errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });
  $("btn-toggle-pw").addEventListener("click", () => {
    state.hostPasswordVisible = !state.hostPasswordVisible;
    renderSettings();
  });
  $("btn-copy-pw").addEventListener("click", () => {
    if (copyText(state.ephemeralHostPassword)) showActionMsg("已复制本次访问密码。", "");
  });

  $("btn-gen-invite").addEventListener("click", async () => {
    state.busyKey = "gen-invite";
    try {
      if (!hostRunning()) {
        const started = await ensureHostStarted(true);
        if (!started) return;
      }
      const res = await nativeCall("desktop_host_invite", {});
      if (!res || !res.ok) {
        showActionMsg("", explainAuthFailure((res && res.message) || "") || ((res && res.message) || "生成邀请码失败"));
        return;
      }
      const out = $("invite-out");
      out.value = res.invite || "";
      out.classList.remove("hidden");
      $("btn-copy-invite").classList.remove("hidden");
      const ttlText = !res.inviteTtlSeconds ? "不过期" : (res.inviteTtlSeconds / 60) + " 分钟（从对方首次连接起算）";
      showActionMsg("已生成新的一次性协助码（旧码立即失效），有效期 " + ttlText + "。", "");
    } catch (e) {
      showActionMsg("", explainAuthFailure(errorText(e)) || errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });
  $("btn-copy-invite").addEventListener("click", () => {
    if (copyText($("invite-out").value)) showActionMsg("已复制一次性协助码。", "");
  });

  $("btn-assist-connect").addEventListener("click", async () => {
    const invite = $("invite-in").value.trim();
    if (!invite) {
      showActionMsg("", "请先粘贴对方的一次性协助码（mrd1.…）。");
      return;
    }
    $("invite-in").value = "";
    state.busyKey = "assist-connect";
    try {
      const assistMode = preferredViewerMode(
        {},
        (typeof navigator !== "undefined" && (navigator.platform || navigator.userAgent)) || "",
      );
      const res = await nativeCall(
        "desktop_viewer_open",
        { invite, windowMode: assistMode, preset: state.config.defaultPreset || "1080p60" },
        LONG_CALL_TIMEOUT_MS,
      );
      if (!res || !res.ok) {
        showActionMsg("", explainAuthFailure((res && res.message) || "") || ((res && res.message) || "用协助码连接失败"));
        return;
      }
      if (res.launchedMode === "native") {
        showActionMsg("已通过协助码连入并打开原生远程桌面窗口。", "");
        return;
      }
      if (res.launchedMode === "app" || res.launchedMode === "browser") {
        showActionMsg("已通过协助码连入并打开远程桌面窗口。", "");
        return;
      }
      const openedRes = await hostOpenViewer({
        mode: assistMode === "browser" ? "browser" : "native",
        sessionId: res.sessionId,
        url: res.viewerUrl,
        title: "MobiHop 远程桌面 · 协助连接",
      }).catch(() => ({ opened: false }));
      if (openedRes && openedRes.opened) {
        if (res.fallbackReason) {
          showActionMsg("已通过协助码连入并回退为浏览器查看器（原生不可用原因：" + res.fallbackReason + "）。", "");
        } else {
          showActionMsg("已通过协助码连入并打开远程桌面窗口。", "");
        }
      } else {
        showActionMsg(
          "",
          "已连入，但窗口没能打开" +
            (openedRes && openedRes.reason ? "（原因：" + openedRes.reason + "）" : "") +
            "。本地地址：" + (res.viewerUrl || ""),
        );
      }
    } catch (e) {
      showActionMsg("", explainAuthFailure(errorText(e)) || errorText(e));
    } finally {
      state.busyKey = "";
      await refresh();
    }
  });

  function onReady(protocolVersion) {
    if (state.connected) return;
    state.connected = true;
    state.protocol = Number(protocolVersion) || 0;
    $("refresh").disabled = false;
    void (async () => {
      await loadConfig();
      fillSettingsForm();
      await refresh();
    })();
  }

  window.addEventListener("message", (event) => {
    if (event.source !== parent) return;
    if (!isTrustedParentOrigin(event.origin)) return;
    if (parentOrigin === "*") {
      parentOrigin = event.origin;
    } else if (event.origin !== parentOrigin) {
      return;
    }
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
    if (data.method === "host.ready") {
      onReady(data.params && data.params.protocolVersion);
      return;
    }
    if (data.method === "host.theme") {
      applyTheme(data.params && data.params.theme);
      return;
    }
    if (data.id === undefined || data.id === null) return;
    const waiter = pending.get(data.id);
    if (!waiter) return;
    pending.delete(data.id);
    window.clearTimeout(waiter.timer);
    if (data.error) {
      waiter.reject(new Error(String(data.error.message || "host.call failed")));
    } else {
      waiter.resolve(data.result);
    }
  });

  window.setTimeout(() => {
    if (!state.connected) {
      $("diag").textContent = "4 秒内未收到 host.ready。\n请从 MobiHop 控制台 → 插件 → 远程桌面打开此页面。";
      $("host-state").textContent = "等待宿主握手";
    }
  }, 4000);

  window.addEventListener("pagehide", () => {
    for (const ip of [...state.wallTiles.keys()]) void stopWallTile(ip);
  });

  renderWall();
  renderDiagnostics();
  window.setInterval(() => { void refresh(); }, 8000);
})();
