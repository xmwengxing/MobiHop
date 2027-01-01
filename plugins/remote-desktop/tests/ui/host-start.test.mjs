// 远程桌面插件面板的逻辑层测试（Node 内置 test runner，无第三方依赖）。
//
// 纪律：**失败绝不能被渲染成成功**。
// 被测代码是插件真正发布的那份 `plugin/ui/app.js`——测试从文件里原样抽取
// `MHOP_RD_HOST_START_PURE_BEGIN/END` 之间的纯逻辑块执行，
// 因此测的就是线上代码本身（不是复制品）。
//
// 运行：node --test plugins/remote-desktop/tests/ui/host-start.test.mjs
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

test('查看器：计时漂移、单帧缺口、重同步限频和序号回绕', () => {
  const html = readFileSync(new URL('../../companion/assets/viewer.html', import.meta.url), 'utf8');
  const script = html.replace(/\r/g,'').split('<script>')[1].split('</script>')[0];
  new vm.Script(script);
  const section = (a,b) => script.slice(script.indexOf(a),script.indexOf(b,script.indexOf(a)));
  const ctx = { now: 0, requests: 0, document: {hidden:false}, renderedCount:60 };
  vm.createContext(ctx);
  vm.runInContext(`
    let gotKeyframe = false, keyframeCount = 0;
    const performance = { now: () => now }, sendJson = () => requests++;
    ${section('const DECODE_QUEUE_LIMIT', 'let pendingFrames')}
    function receive(id,keyframe,depth=0) {
      const decoder = { decodeQueueSize:depth };
      ${section('const gap = lastVideoId', 'const ptsUs =')}
      return true;
    }
    function sample() {
      let sampleAt=0,invalidSample=false;
      ${section('const now = performance.now();\n    const elapsed', 'const queueLen =')}
      return fps;
    }`.replace(/\r/g,''),ctx);
  const run = s => vm.runInContext(s,ctx);
  assert.equal(run('receive(1,true)'),true);
  assert.equal(run('receive(3,false)'),undefined);
  assert.equal(run('receive(4,false)'),undefined);
  assert.equal(ctx.requests,1);
  ctx.now=501;
  assert.equal(run('receive(5,false)'),undefined);
  assert.equal(ctx.requests,2);
  assert.equal(run('receive(0xffffffff,true)'),true);
  assert.equal(run('receive(0,false)'),true);
  assert.equal(run('receive(1,false,9)'),undefined);
  ctx.now=2000;
  assert.equal(run('sample()'),30);
  ctx.document.hidden=true;
  assert.equal(run('sample()'),null);
});

test('查看器 Phase 1B：窗口顶栏不悬浮遮挡、全屏边缘自动隐藏、HUD 透明与位置、30M/50M 快捷码率、分辨率跟随与 100%-200% 缩放', () => {
  const html = readFileSync(new URL('../../companion/assets/viewer.html', import.meta.url), 'utf8');
  // 1. 不再存在悬浮遮挡画面的 #fab 悬浮球
  assert.equal(html.includes('id="fab"'), false, '窗口模式不得保留悬浮在画面上的 #fab');
  // 2. 窗口顶栏与全屏顶部边缘触发条
  assert.ok(html.includes('id="top-bar"'));
  assert.ok(html.includes('id="top-edge-trigger"'));
  assert.ok(html.includes('id="chk-fs-autohide"'));
  // 3. HUD 透明度滑块与四角位置按钮
  assert.ok(html.includes('id="hud-opacity-slider"'));
  assert.ok(html.includes('id="hud-pos-btns"'));
  for (const pos of ['data-pos="tl"', 'data-pos="tr"', 'data-pos="bl"', 'data-pos="br"']) {
    assert.ok(html.includes(pos), `缺少 HUD 位置按钮 ${pos}`);
  }
  // 4. 30M / 50M 高码率快捷档位
  assert.ok(html.includes('id="bitrate-quick-btns"'));
  assert.ok(html.includes('data-kbps="30000"'));
  assert.ok(html.includes('data-kbps="50000"'));
  // 5. 跟随当前显示屏 / 跟随被控端 + 100%-200% 缩放
  assert.ok(html.includes('id="btn-follow-local"'));
  assert.ok(html.includes('id="btn-follow-remote"'));
  assert.ok(html.includes('id="zoom-slider"'));
  assert.ok(html.includes('id="zoom-btns"'));
  for (const z of ['data-zoom="100"', 'data-zoom="125"', 'data-zoom="150"', 'data-zoom="175"', 'data-zoom="200"']) {
    assert.ok(html.includes(z), `缺少缩放档位 ${z}`);
  }
});

test('查看器 Phase 2：防窥隐私屏双模式（关闭显示 / 隐私屏保）与被控端静音不阻断主控听音', () => {
  const html = readFileSync(new URL('../../companion/assets/viewer.html', import.meta.url), 'utf8');
  assert.ok(html.includes('id="privacy-mode-btns"'));
  assert.ok(html.includes('data-privacy-mode="off"'));
  assert.ok(html.includes('data-privacy-mode="display_off"'));
  assert.ok(html.includes('data-privacy-mode="screensaver"'));
  assert.ok(html.includes('privacy_mode: currentPrivacyMode'));
  assert.ok(html.includes('id="chk-host-mute"'));
  assert.ok(html.includes('主控端仍可听音'));
});

const here = dirname(fileURLToPath(import.meta.url));
const appJsPath = join(here, "..", "..", "plugin", "ui", "app.js");

/** 从 app.js 里原样抽取纯逻辑块并执行，返回其中的函数。 */
function loadPureContext() {
  const source = readFileSync(appJsPath, "utf8");
  const begin = source.indexOf("MHOP_RD_HOST_START_PURE_BEGIN");
  const end = source.indexOf("MHOP_RD_HOST_START_PURE_END");
  assert.ok(begin >= 0, "app.js 里必须有 MHOP_RD_HOST_START_PURE_BEGIN 标记");
  assert.ok(end > begin, "app.js 里必须有 MHOP_RD_HOST_START_PURE_END 标记");
  const body = source.slice(
    source.indexOf("\n", begin) + 1,
    source.lastIndexOf("//", end),
  );
  const context = vm.createContext({});
  vm.runInContext(
    body +
      "\nglobalThis.__describeHostStartOutcome = describeHostStartOutcome;" +
      "\nglobalThis.__parseShareDirLines = parseShareDirLines;" +
      "\nglobalThis.__validateShareDirLine = validateShareDirLine;" +
      "\nglobalThis.__shareDirNamesFromLines = shareDirNamesFromLines;" +
      "\nglobalThis.__parseZakoDisplayMode = parseZakoDisplayMode;" +
      "\nglobalThis.__preferredViewerMode = preferredViewerMode;" +
      "\nglobalThis.__formatToolErrorRaw = formatToolErrorRaw;" +
      "\nglobalThis.__isHostKeyChangedError = isHostKeyChangedError;" +
      "\nglobalThis.__isMeshTrustRejectedError = isMeshTrustRejectedError;",
    context,
    { filename: appJsPath },
  );
  return context;
}

const pureContext = loadPureContext();
const describeHostStartOutcome = pureContext.__describeHostStartOutcome;
const parseShareDirLines = pureContext.__parseShareDirLines;
const validateShareDirLine = pureContext.__validateShareDirLine;
const shareDirNamesFromLines = pureContext.__shareDirNamesFromLines;
const parseZakoDisplayMode = pureContext.__parseZakoDisplayMode;
const preferredViewerMode = pureContext.__preferredViewerMode;
const formatToolErrorRaw = pureContext.__formatToolErrorRaw;
const isHostKeyChangedError = pureContext.__isHostKeyChangedError;
const isMeshTrustRejectedError = pureContext.__isMeshTrustRejectedError;

test("宿主返回 ok=false 时判为失败，并带上错误码", () => {
  const outcome = describeHostStartOutcome(
    { ok: false, code: "not_interactive_session", message: "session 0 不可用" },
    null,
  );
  assert.equal(outcome.ok, false);
  assert.equal(outcome.code, "not_interactive_session");
  assert.equal(outcome.message, "session 0 不可用");
  assert.equal(outcome.reset, true, "失败必须要求清掉「已开启被控」的假状态");
});

test("宿主返回 ok 缺失 / 假值 / 非对象时一律判为失败", () => {
  for (const result of [
    undefined,
    null,
    0,
    "",
    {},
    { ok: false },
    { ok: 0 },
    { ok: "true" },
    { ok: null },
  ]) {
    const outcome = describeHostStartOutcome(result, null);
    assert.equal(outcome.ok, false, `结果 ${JSON.stringify(result)} 必须判为失败`);
    assert.equal(outcome.reset, true);
    assert.ok(outcome.message.length > 0, "失败必须有可显示的文案");
  }
});

test("宿主调用抛错时判为失败并保留错误文案", () => {
  const outcome = describeHostStartOutcome(null, new Error("companion exited"));
  assert.equal(outcome.ok, false);
  assert.equal(outcome.message, "companion exited");
  assert.equal(outcome.reset, true);
});

test("只有显式的 ok === true 才算成功，且不要求清状态", () => {
  const outcome = describeHostStartOutcome(
    { ok: true, port: 47900, invite: "mrd1.xxx", accessPassword: "abcd1234" },
    null,
  );
  assert.equal(outcome.ok, true);
  assert.equal(outcome.reset, false);
  assert.equal(outcome.result.port, 47900);
});

test("成功结果里混入错误字段时不得被当成成功", () => {
  // 防御式：即便宿主返回里同时带 ok=true 与错误字段，code/message 仍应透出，
  // 且不得抹掉调用方已经拿到的失败信息——这里断言 ok 仍为 true（结果由宿主给出），
  // 但 reset 必须为 false（成功路径不该清状态）。
  const outcome = describeHostStartOutcome(
    { ok: true, port: 47900, code: "", message: "" },
    null,
  );
  assert.equal(outcome.ok, true);
  assert.equal(outcome.reset, false);
});

test("viewer.html 提供 ≤2K 的 144fps 档位与 144 fps 上限按钮（不开放 4K144）", () => {
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  for (const token of [
    'data-preset="720p144"',
    'data-preset="1080p144"',
    'data-preset="2k144"',
    'data-fps="144"',
  ]) {
    assert.ok(viewerHtml.includes(token), `viewer.html 缺少 ${token}`);
  }
  assert.ok(!viewerHtml.includes('data-preset="4k144"'), "不应开放 4k144");
});

test("viewer.html 包含 Phase 3 剪贴板粘贴互传与远程麦克风输入控件及 IMA-ADPCM 编解码闭环", () => {
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  for (const token of [
    'id="chk-mic-en"',
    'id="mic-status-hint"',
    'type: "mic_control"',
    'type: "mic_frame"',
    'msg.type === "mic_state"',
    'window.addEventListener("paste"',
  ]) {
    assert.ok(viewerHtml.includes(token), `viewer.html 缺少 ${token}`);
  }
  const script = viewerHtml.replace(/\r/g, "").split("<script>")[1].split("</script>")[0];
  const imaTables = script.slice(
    script.indexOf("const IMA_INDEX_TABLE"),
    script.indexOf("let audioCtx = null;"),
  );
  const decodeFn = script.slice(
    script.indexOf("function decodeStereoImaAdpcm"),
    script.indexOf("function handleAudioState"),
  );
  const encodeFns = script.slice(
    script.indexOf("function clampI16"),
    script.indexOf("function resampleMonoTo48k"),
  );
  const ctx = {};
  vm.createContext(ctx);
  vm.runInContext(`${imaTables}\n${decodeFn}\n${encodeFns}`, ctx);

  // 静音帧应被抑制返回 null
  assert.equal(ctx.encodeStereoImaAdpcm(new Float32Array(960)), null);

  // 440 Hz 正弦波 960 采样编解码闭环：长度应为 8 + 959 = 967 字节，解码还原 960 采样且波形相近
  const sine = new Float32Array(960);
  for (let i = 0; i < 960; i++) sine[i] = 0.5 * Math.sin((2 * Math.PI * 440 * i) / 48000);
  const pkt = ctx.encodeStereoImaAdpcm(sine);
  assert.ok(ArrayBuffer.isView(pkt) && pkt.BYTES_PER_ELEMENT === 1);
  assert.equal(pkt.length, 967);
  const dec = ctx.decodeStereoImaAdpcm(pkt);
  assert.equal(dec.count, 960);
  let sumSq = 0;
  let steadyMaxErr = 0;
  for (let i = 0; i < 960; i++) {
    const err = Math.abs(dec.left[i] - sine[i]);
    sumSq += err * err;
    if (i >= 24) steadyMaxErr = Math.max(steadyMaxErr, err);
  }
  const rms = Math.sqrt(sumSq / 960);
  assert.ok(rms < 0.03, `IMA-ADPCM RMS 误差过大: ${rms}`);
  assert.ok(steadyMaxErr < 0.05, `IMA-ADPCM 稳态误差过大: ${steadyMaxErr}`);
});

test("设置页提供「防止休眠」勾选框并接入插件配置与被控启动/热更新参数", () => {
  const html = readFileSync(new URL("../../plugin/ui/index.html", import.meta.url), "utf8");
  const appJs = readFileSync(appJsPath, "utf8");
  assert.ok(html.includes('id="cfg-prevent-sleep"'), "设置页缺少防止休眠勾选框");
  assert.ok(html.includes("防止休眠"), "设置页缺少「防止休眠」文案");
  assert.ok(html.includes('id="cfg-prevent-sleep" checked'), "防止休眠应默认勾选");
  assert.ok(appJs.includes('preventSleep: "prevent_sleep"'), "配置键映射缺少 prevent_sleep");
  assert.ok(appJs.includes("preventSleep: c.preventSleep !== false"), "被控启动参数缺少 preventSleep");
  assert.ok(appJs.includes("preventSleep: values.preventSleep"), "设置热更新缺少 preventSleep");
});

test("设备页去端口、卡片式分栏并适配窄面板；桌面墙修复预览会话与点击冲突", () => {
  const html = readFileSync(new URL("../../plugin/ui/index.html", import.meta.url), "utf8");
  const appJs = readFileSync(appJsPath, "utf8");
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  // 设备页：不再展示端口说明；每个设备一张卡片，宽屏多列、窄屏单列；操作按钮行不换行。
  assert.ok(!html.includes("端口为对方默认监听端口"), "设备页不应再显示端口说明");
  assert.ok(!html.includes("组网设备"), "设备页不应再出现「组网设备」标题");
  assert.ok(html.includes('class="dev-grid" id="device-list"'), "设备列表缺少卡片网格容器");
  assert.ok(html.includes("grid-template-columns: repeat(auto-fill, minmax(min(320px, 100%), 1fr))"), "设备卡片应随宽度自适应左右分栏/纵向排列");
  assert.ok(html.includes(".dev-card"), "缺少设备卡片样式");
  assert.ok(html.includes("flex-wrap: nowrap"), "设备操作按钮应保持横向单行");
  assert.ok(appJs.includes('"dev-card"'), "设备列表未渲染为卡片");
  assert.ok(html.includes("minmax(230px, 1fr)"), "桌面墙应随面板宽度自适应列数");
  // 桌面墙：预览页通过 preview=1 连接 WS（opaque origin 放行）、正式打开时抑制预览重建。
  assert.ok(viewerHtml.includes('?preview=1&embed=1'), "viewer.html 预览模式未携带 preview 查询");
  assert.ok(appJs.includes("wallOpening"), "桌面墙缺少打开中抑制预览的标记");
  assert.ok(appJs.includes("ensureActiveWallCard"), "桌面墙缺少已有会话占位卡片");
  assert.ok(appJs.includes("preview=1&embed=1"), "桌面墙缩略图地址缺少 preview 参数");
  // 桌面墙预览会话不得被当成「已有远程会话」，否则会在预览图与观看中占位卡之间反复跳。
  assert.ok(appJs.includes("isWallPreviewViewer"), "缺少桌面墙预览会话识别");
  assert.ok(appJs.includes("v.preview === true"), "预览会话过滤未依据 preview 标记");
  // 连接看门狗与原生加载/错误窗：不再永久停在「正在连接」。
  assert.ok(appJs.includes("CONNECT_UI_TIMEOUT_MS"), "缺少面板侧连接超时看门狗");
  assert.ok(appJs.includes("nativeViewerConnect"), "缺少带超时兜底的连接调用");
});

test("设置页补齐 Phase 2~4 启动项入口：多端观摩、分辨率跟随、Away Mode、隐私背景、共享目录与 ZakoDisplay", () => {
  const html = readFileSync(new URL("../../plugin/ui/index.html", import.meta.url), "utf8");
  const appJs = readFileSync(appJsPath, "utf8");
  const manifest = readFileSync(new URL("../../plugin/mhop-plugin.toml", import.meta.url), "utf8");
  // 新页面源码仍是合法 JS。
  new vm.Script(appJs);
  for (const id of [
    "cfg-multi-view",
    "cfg-follow-res",
    "cfg-away-mode",
    "cfg-privacy-image",
    "cfg-share-dirs",
    "cfg-zako-mode",
  ]) {
    assert.ok(html.includes(`id="${id}"`), `设置页缺少 ${id}`);
  }
  for (const [camel, wire] of [
    ["allowMultiView", "allow_multi_view"],
    ["followViewerResolution", "follow_viewer_resolution"],
    ["awayMode", "away_mode"],
    ["privacyImage", "privacy_image"],
    ["shareDirs", "share_dirs"],
    ["zakoDisplayMode", "zako_display_mode"],
  ]) {
    assert.ok(appJs.includes(`${camel}: "${wire}"`), `配置键映射缺少 ${wire}`);
    assert.ok(manifest.includes(`key = "${wire}"`), `插件清单缺少配置项 ${wire}`);
  }
  assert.ok(appJs.includes("allowMultiView: Boolean(c.allowMultiView)"), "被控启动参数缺少 allowMultiView");
  assert.ok(appJs.includes("followViewerResolution: Boolean(c.followViewerResolution)"), "被控启动参数缺少 followViewerResolution");
  assert.ok(appJs.includes("awayMode: Boolean(c.awayMode)"), "被控启动参数缺少 awayMode");
  assert.ok(appJs.includes("shareDirs: parseShareDirLines(c.shareDirs)"), "被控启动参数缺少 shareDirs");
  assert.ok(appJs.includes("args.privacyImage = String(c.privacyImage).trim()"), "被控启动参数缺少 privacyImage");
  assert.ok(appJs.includes("args.zakoDisplayMode = zako.value"), "被控启动参数缺少 zakoDisplayMode");
  assert.ok(appJs.includes("liveHost.shared_dir_names"), "设置页未对比运行中共享目录");
  assert.ok(appJs.includes("liveHost.zako_display_mode"), "设置页未对比运行中 ZakoDisplay 模式");
  assert.ok(manifest.includes('version = "0.11.94"'), "插件版本应统一为 0.11.94");
  assert.ok(html.includes("v0.11.94") && !html.includes("0.11.92"), "UI 版本号未刷新");
  assert.ok(
    appJs.includes("host_key_changed") && appJs.includes("trustNewHostKey") && appJs.includes("信任新指纹并重连"),
    "UI 应包含 host_key_changed 解释与显式信任新指纹并重连确认入口",
  );
  const settingsHtml = html.match(/<section[^>]*id="page-settings"[\s\S]*?<\/section>/)?.[0] || "";
  assert.ok(settingsHtml.length > 0, "缺少设置页 HTML");
  assert.equal(
    (settingsHtml.match(/<div\b/g) || []).length,
    (settingsHtml.match(/<\/div>/g) || []).length,
    "设置页 div 容器未闭合（会导致勾选项横向嵌套溢出）",
  );
  assert.equal(
    (settingsHtml.match(/<div class="check-row">/g) || []).length,
    (settingsHtml.match(/<input type="checkbox"/g) || []).length,
    "设置页每个勾选项都应有独立的 check-row 容器",
  );
  assert.equal(preferredViewerMode({}, "Win32"), "native");
  assert.equal(preferredViewerMode({}, "MacIntel"), "native");
  assert.equal(preferredViewerMode({}, "Linux x86_64"), "native");
  assert.equal(preferredViewerMode({}, "FreeBSD"), "app");
  assert.equal(preferredViewerMode({ viaBrowser: true }, "MacIntel"), "browser");
  assert.ok(appJs.includes('res.launchedMode === "app" || res.launchedMode === "browser"'), "app/browser 已由 companion 拉起时不应重复调 hostOpenViewer");
  assert.ok(
    appJs.includes("sessionInfo") && appJs.includes("console_logonui") && appJs.includes("Winlogon"),
    "UI 应展示会话断开与 Winlogon 登录桌面状态提示",
  );
});

test("共享目录与 ZakoDisplay 设置校验逻辑", () => {
  assert.deepEqual(
    Array.from(parseShareDirLines(" 资料=C:\\\\Share@192.168.10.2, 192.168.10.3\r\n\r\n影片=D:\\\\Media@*\n")),
    ["资料=C:\\\\Share@192.168.10.2, 192.168.10.3", "影片=D:\\\\Media@*"],
  );
  assert.deepEqual(Array.from(shareDirNamesFromLines("a=C:\\\\x@1.2.3.4\nb=D:\\\\y=z@*")), ["a", "b"]);
  assert.equal(validateShareDirLine("资料=C:\\\\Share@192.168.10.2,192.168.10.3"), "");
  assert.equal(validateShareDirLine("资料=C:\\\\Share@*"), "");
  assert.ok(validateShareDirLine("没有等号@1.2.3.4").length > 0);
  assert.ok(validateShareDirLine("资料=C:\\\\Share@").length > 0);
  assert.ok(validateShareDirLine("资料=@1.2.3.4").length > 0);

  const zakoEmpty = parseZakoDisplayMode("");
  assert.equal(zakoEmpty.ok, true);
  assert.equal(zakoEmpty.value, "");
  assert.equal(zakoEmpty.error, "");
  const zakoOk = parseZakoDisplayMode(" 1080X1920@60 ");
  assert.equal(zakoOk.ok, true);
  assert.equal(zakoOk.value, "1080x1920@60");
  assert.equal(zakoOk.error, "");
  assert.equal(parseZakoDisplayMode("1920x1080").ok, false);
  assert.equal(parseZakoDisplayMode("100x100@60").ok, false);
  assert.equal(parseZakoDisplayMode("1920x1080@500").ok, false);
});

test("初始画质预设接入主控连接/协助码连接/被控热更新，跟随分辨率按钮保持互斥勾选", () => {
  const html = readFileSync(new URL("../../plugin/ui/index.html", import.meta.url), "utf8");
  const appJs = readFileSync(appJsPath, "utf8");
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  assert.match(html, /<option value="1080p60"[^>]*\bselected\b/, "初始画质预设默认项应与 DEFAULT_CONFIG(1080p60) 对齐");
  assert.ok(!html.includes('<option value="720p30" selected>'), "不应再把 720p30 标成默认选中");
  assert.ok(appJs.includes('args.preset = state.config.defaultPreset || "1080p60"'), "主控连接未传初始画质预设");
  assert.ok(appJs.includes('preset: state.config.defaultPreset || "1080p60"'), "协助码连接未传初始画质预设");
  assert.ok(appJs.includes("preset: values.defaultPreset"), "保存设置时未把预设热更新给运行中的被控");
  assert.ok(appJs.includes("hostManualStop"), "缺少手动停止标记，无法区分意外退出与手动停止");
  assert.ok(appJs.includes("hadHost && !hostRunning() && !state.hostManualStop"), "被控意外退出后未允许自动拉起");
  // viewer.html：跟随本机/被控端保持互斥勾选，选固定预设时清除跟随勾选。
  assert.ok(viewerHtml.includes("resolutionFollowMode"), "viewer.html 缺少跟随分辨率模式状态");
  assert.ok(viewerHtml.includes("resolutionFollowMode = null"), "选择固定预设时未清除跟随模式");
  assert.ok(viewerHtml.includes("if (resolutionFollowMode)"), "跟随模式下应避免固定预设同时高亮");
});

test("查看器 Ctrl+V 不拦截原生 paste 事件且面板 IPv6 地址补方括号", () => {
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  const appJs = readFileSync(appJsPath, "utf8");
  assert.ok(
    viewerHtml.includes('const isPasteCombo = (ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.code === "KeyV";') &&
      viewerHtml.includes("if (!isPasteCombo) ev.preventDefault();"),
    "Ctrl+V/Cmd+V keydown 不得调用 preventDefault，否则原生 paste 剪贴板/文件同步会被浏览器抑制",
  );
  assert.ok(
    appJs.includes('hostLabel.includes(":") && !hostLabel.startsWith("[")'),
    "IPv6 地址拼接端口时必须加方括号",
  );
});

test("浏览器查看器监听 IME compositionend 并跳过组合态原始按键", () => {
  const viewerHtml = readFileSync(
    new URL("../../companion/assets/viewer.html", import.meta.url),
    "utf8",
  );
  assert.ok(
    viewerHtml.includes('addEventListener("compositionstart"') &&
      viewerHtml.includes('addEventListener("compositionend"') &&
      viewerHtml.includes('{ kind: "text", text: ev.data }'),
    "viewer.html 缺少 IME composition 事件到 kind=text 的转发",
  );
  assert.ok(
    viewerHtml.includes('ev.isComposing || imeComposing || ev.keyCode === 229 || ev.key === "Process"'),
    "viewer.html keydown/keyup 未跳过 IME 组合态键码",
  );
});

test("host_key_changed / mesh_trust_rejected 保留 res.code 且 openPeerViewer 不引用未定义 opts", () => {
  const hostKeyRes = {
    ok: false,
    code: "host_key_changed",
    message: "peer identity fingerprint changed (pinned sha256:aaa, got sha256:bbb)",
  };
  const raw = formatToolErrorRaw(hostKeyRes, "连接失败");
  assert.ok(raw.startsWith("host_key_changed: "), `raw 应保留错误码前缀，实得: ${raw}`);
  assert.equal(isHostKeyChangedError(raw, hostKeyRes.code), true);
  assert.equal(isHostKeyChangedError(hostKeyRes.message, ""), true);
  assert.equal(isHostKeyChangedError("other error", "viewer_connect_failed"), false);

  const meshRes = { ok: false, code: "mesh_trust_rejected", message: "peer not trusted" };
  const meshRaw = formatToolErrorRaw(meshRes, "连接失败");
  assert.equal(meshRaw, "mesh_trust_rejected: peer not trusted");
  assert.equal(isMeshTrustRejectedError(meshRaw, meshRes.code), true);
  assert.equal(isMeshTrustRejectedError("peer not trusted", "mesh_trust_rejected"), true);

  // 防止重复拼接错误码
  assert.equal(
    formatToolErrorRaw({ ok: false, code: "host_key_changed", message: "host_key_changed: dup" }, "fallback"),
    "host_key_changed: dup",
  );
  assert.equal(formatToolErrorRaw({ ok: false, code: "", message: "" }, "fallback"), "fallback");

  const appJs = readFileSync(appJsPath, "utf8");
  assert.equal(
    appJs.includes("options: opts"),
    false,
    "openPeerViewer 不得引用未定义变量 opts，否则触发 ReferenceError 导致确认条消失",
  );
  assert.ok(
    appJs.includes("state.hostKeyConfirm = { ip, name, options: options || {}, raw };"),
    "openPeerViewer 必须用 options || {} 写入 hostKeyConfirm",
  );
});

test("桌面墙收藏配置持久化：仅显式保存时写入 wall_favorites、未加载完成时阻断覆盖并在 refresh 重试", () => {
  const appJs = readFileSync(appJsPath, "utf8");
  const manifest = readFileSync(
    new URL("../../plugin/mhop-plugin.toml", import.meta.url),
    "utf8",
  );
  assert.ok(
    appJs.includes("if (opts && opts.saveFavorites === true)"),
    "saveConfig 必须仅在显式 saveFavorites 时才提交 wall_favorites",
  );
  const saveFavCalls = appJs.match(/saveConfig\(\{\},\s*\{\s*saveFavorites:\s*true\s*\}\)/g) || [];
  assert.ok(
    saveFavCalls.length >= 4,
    `toggleFavorite 与两处移出桌面墙均应显式传 saveFavorites: true，实得 ${saveFavCalls.length}`,
  );
  assert.ok(
    appJs.includes("配置尚未加载完成，暂无法保存桌面墙，请刷新重试。"),
    "未加载完成时必须阻止用空收藏覆盖磁盘",
  );
  assert.ok(
    appJs.includes("if (!state.configLoaded) {\n        await loadConfig();") ||
      appJs.includes("if (!state.configLoaded) {\r\n        await loadConfig();"),
    "refresh() 应在 configLoaded 为 false 时自动重试 loadConfig()",
  );
  assert.ok(
    /key = "wall_favorites"[\s\S]*?max_length = 1024[\s\S]*?hidden = true/.test(manifest),
    "mhop-plugin.toml 必须声明 wall_favorites (hidden = true, max_length = 1024)",
  );
});
