"use strict";

const assert = require("node:assert/strict");
const test = require("node:test");

const L = require("../ui/logic.js");

test("zh-CN 与 en-US 字典 1:1 对齐且非空，t() 语言回退正确", () => {
  const zhKeys = Object.keys(L.I18N["zh-CN"]).sort();
  const enKeys = Object.keys(L.I18N["en-US"]).sort();
  assert.deepEqual(zhKeys, enKeys);
  assert.ok(zhKeys.length >= 120, "字典覆盖完整 UI 文案");
  for (const k of zhKeys) {
    assert.ok(L.I18N["zh-CN"][k].length > 0);
    assert.ok(L.I18N["en-US"][k].length > 0);
  }
  assert.equal(L.t("en-US", "tabOverview"), "My Relays");
  assert.equal(L.t("zh-CN", "tabOverview"), "我的中继");
  assert.equal(L.t("fr-FR", "tabOverview"), "我的中继");
  assert.equal(L.t("en-US", "__missing_key__"), "__missing_key__");
});

test("surface 归一化与 GUI 摘要边界（官方域名/IP 零回显）", () => {
  assert.equal(L.normalizeSurface("gui"), "gui");
  assert.equal(L.normalizeSurface("standalone"), "standalone");
  assert.equal(L.normalizeSurface("bogus"), "webui");
  assert.equal(L.surfaceLayout("gui"), "gui-summary");
  assert.equal(L.surfaceLayout("webui"), "webui-full");

  const offOfficial = L.buildGuiSummary(
    { edgeConfig: { mode: "official", isCustom: false, edgeUrl: null, edgeConnectIp: null }, records: [] },
    "zh-CN",
  );
  assert.ok(offOfficial.edgeText.includes("官方"));
  assert.ok(!offOfficial.edgeText.includes("official.example"));

  const poison = L.buildGuiSummary(
    {
      edgeConfig: { mode: "official", isCustom: false, edgeUrl: "wss://secret-official.example", edgeConnectIp: "104.16.9.9" },
      records: [{ name: "my-relay", kind: "selfHosted", addr: "203.0.113.7:52018", blind: true }],
    },
    "zh-CN",
  );
  assert.ok(!poison.edgeText.includes("secret-official.example"), "官方模式摘要绝不拼接 edgeUrl");
  assert.ok(!poison.edgeText.includes("104.16.9.9"), "官方模式摘要绝不拼接固定 IP");
  assert.equal(poison.relayOptions.length, 1);
  assert.equal(poison.relayOptions[0].kind, "selfHosted");
});

test("三步向导每屏手填必填项 ≤ 1", () => {
  const steps = L.wizardStepIds();
  assert.equal(steps.length, 3);
  for (const path of ["cf", "vps", "existing"]) {
    for (let s = 0; s < steps.length; s++) {
      for (const form of [{}, { accountRef: "acc-1" }]) {
        const n = L.wizardRequiredInputCount(s, path, form);
        assert.ok(n <= 1, `path=${path} step=${s} 必填手填数 ${n} 必须 ≤1`);
        assert.ok(n >= 0);
      }
    }
  }
});

test("计划参数剥离 iframe/调用方自填 confirm 与 approvalId；CF 参数白名单映射", () => {
  const clean = L.buildPlanParams("cf_rollback", {
    workerName: "w",
    confirm: true,
    approvalId: "forged",
  });
  assert.deepEqual(clean, { workerName: "w" });

  const cf = L.buildCfPlanParams({
    domain: " r.example.com ",
    apiToken: " secret-token ",
    signalingOnly: true,
    saveAccount: false,
    confirm: true,
    approvalId: "x",
    evilExtra: "ignore-me",
  });
  assert.equal(cf.domain, "r.example.com");
  assert.equal(cf.signalingOnly, true);
  assert.equal(cf.saveAccount, false);
  assert.ok(!("confirm" in cf) && !("approvalId" in cf) && !("evilExtra" in cf));
});

test("批量轮询退避与恢复门控：瞬时失败不误判部署失败，达到次数且超 30s 才判查询异常", () => {
  const d0 = L.computeBackoffDelay(0);
  const d1 = L.computeBackoffDelay(1);
  const d2 = L.computeBackoffDelay(2);
  assert.equal(d0, L.POLL_BASE_MS);
  assert.ok(d1 > d0 && d2 > d1);
  assert.ok(L.computeBackoffDelay(100) <= L.POLL_MAX_BACKOFF_MS);

  assert.equal(L.shouldGiveUpPolling(2, 120_000), false, "次数不够不能放弃");
  assert.equal(L.shouldGiveUpPolling(6, 5_000), false, "仅 5 秒内失败 6 次不能误判失败");
  assert.equal(L.shouldGiveUpPolling(5, 31_000), true);

  assert.equal(L.jobNeedsPolling("queued"), true);
  assert.equal(L.jobNeedsPolling("running"), true);
  assert.equal(L.jobNeedsPolling("cancelling"), true);
  assert.equal(L.jobNeedsPolling("succeeded"), false);
});

test("重进页面接管活动作业与批量状态分发（含 not_found / 终态 / partialChanges）", () => {
  const listResp = {
    jobs: [
      { jobId: "j1", state: "running", kind: "cf_deploy" },
      { jobId: "j2", state: "succeeded", kind: "registry_list" },
      { jobId: "j3", state: "queued", kind: "edge_probe" },
    ],
  };
  const active = L.extractActiveJobs(listResp).map((j) => j.jobId);
  assert.deepEqual(active, ["j1", "j3"]);

  const batch = {
    jobs: [
      { jobId: "j1", found: true, state: "succeeded", result: { domain: "r.example.com" } },
      { jobId: "j3", found: true, state: "cancelled", partialChanges: ["域名仍绑定"], compensation: ["代码已回滚"] },
    ],
    missing: ["j9"],
  };
  const out = L.applyJobStatuses(["j1", "j3", "j9", "j10"], batch);
  assert.deepEqual(out.finished.map((x) => x.jobId), ["j1", "j3"]);
  assert.deepEqual(out.missing, ["j9", "j10"]);
  assert.deepEqual(out.stillActive, []);

  const errText = L.formatJobError(batch.jobs[1], "zh-CN");
  assert.ok(errText.includes("代码已回滚") && errText.includes("域名仍绑定"), "取消补偿与残留差异如实呈现");
});

test("诊断脱敏：嵌套 token/password、cfat_/cfut_ 字符串与已知秘密全部抹除", () => {
  const secretTok = "cfat_supersecretvalue1234567890";
  const pw = "monitor-password-123456";
  const red = L.redactForDiagnostics(
    {
      apiToken: secretTok,
      nested: [{ monitorPassword: pw, note: "token=" + secretTok }],
      text: 'addr = "x"\ntoken = "plain-secret-token-123"\n[relays]',
      snapshot: { monitorToken: "abc", monitorTokenConfigured: true },
    },
    [pw],
  );
  const raw = JSON.stringify(red);
  assert.ok(!raw.includes("supersecretvalue") && !raw.includes(pw) && !raw.includes("plain-secret-token-123"), raw);
  assert.ok(raw.includes("***"));
});

test("计划结果摘要绝不携带 monitorPassword 明文", () => {
  const lines = L.buildPlanDisplaySummary({
    domain: "r.example.com",
    workerName: "w",
    monitorPassword: "SHOULD_NOT_LEAK_PW",
    secretHandle: "sh-1",
    verification: { healthOk: true, modeMatched: true, wss101Ok: true },
  });
  assert.ok(lines.some((l) => l.includes("r.example.com")));
  assert.ok(!lines.join("\n").includes("SHOULD_NOT_LEAK_PW"));
});
