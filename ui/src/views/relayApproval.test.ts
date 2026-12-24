import assert from 'node:assert/strict';
import { test } from 'node:test';

import {
  RELAY_READ_ONLY_JOB_KINDS,
  buildEndpointApplyConfirmCopy,
  buildRelayUndoSnapshot,
  checkRelayEdgeIpTargetMatch,
  classifyRelayNativeCall,
  extractSecretDisplayFields,
  normalizeRelayOperationRun,
  parseEdgeTargetUrl,
  parseRelayUndoSnapshot,
  relayJobRequiresApproval,
  validRelayWebuiPage,
} from './relayApproval.ts';

test('只读白名单与服务端一致，非只读一律需要审批', () => {
  assert.deepEqual(
    [...RELAY_READ_ONLY_JOB_KINDS].sort(),
    [
      'cf_accounts_list',
      'cf_instances',
      'edge_get',
      'edge_sources',
      'parse_output',
      'registry_list',
      'self_hosted_prepare',
    ].sort(),
  );
  for (const k of RELAY_READ_ONLY_JOB_KINDS) {
    assert.equal(relayJobRequiresApproval(k), false, k);
    assert.equal(classifyRelayNativeCall('job_start', { kind: k, payload: {} }).action, 'forward');
  }
  for (const k of ['cf_deploy', 'cf_rollback', 'cf_worker_delete', 'cf_password_reset', 'plan_execute', 'registry_delete', '']) {
    assert.equal(relayJobRequiresApproval(k), true, k);
  }
});

test('iframe 自填 approvalId 一律剥离，非只读走宿主确认 job 分支', () => {
  const res = classifyRelayNativeCall('job_start', {
    kind: 'cf_account_delete',
    approvalId: 'iframe-forged',
    payload: { accountRef: 'acc-1', confirm: true },
  });
  assert.equal(res.action, 'job');
  assert.ok(!('approvalId' in res.arguments), 'approvalId 不得保留');
  assert.equal(res.arguments.kind, 'cf_account_delete');
});

test('plan_execute 两种调用形态都归一为 planId 计划流', () => {
  const direct = classifyRelayNativeCall('plan_execute', { planId: 'plan-abc', approvalId: 'fake' });
  assert.deepEqual(direct, {
    action: 'plan',
    planId: 'plan-abc',
    arguments: { kind: 'plan_execute', payload: { planId: 'plan-abc' } },
  });
  const viaJob = classifyRelayNativeCall('job_start', {
    kind: 'plan_execute',
    payload: { planId: 'plan-xyz' },
    approvalId: 'fake',
  });
  assert.deepEqual(viaJob, {
    action: 'plan',
    planId: 'plan-xyz',
    arguments: { kind: 'plan_execute', payload: { planId: 'plan-xyz' } },
  });
  assert.equal(classifyRelayNativeCall('plan_execute', {}).action, 'deny');
});

test('宿主专用工具、shutdown 与未知工具全部在宿主侧直接拒绝', () => {
  for (const t of ['secret_reveal', 'monitor_export_handle', 'shutdown', 'unknown_tool']) {
    assert.equal(classifyRelayNativeCall(t, { handle: 'h' }).action, 'deny', t);
  }
  for (const t of ['job_status', 'job_batch_status', 'job_cancel', 'job_list', 'cf_plan', 'plan_get', 'plan_discard', 'deployment_runs']) {
    assert.equal(classifyRelayNativeCall(t, { approvalId: 'x', jobId: 'j' }).action, 'forward', t);
  }
});

test('Phase 5：解析边缘目标 URL 与固定 IP 目标匹配判定', () => {
  assert.deepEqual(parseEdgeTargetUrl('wss://Relay.Example.com:8443/room'), { domain: 'relay.example.com', port: 8443 });
  assert.deepEqual(parseEdgeTargetUrl('https://a.example.com'), { domain: 'a.example.com', port: 443 });
  assert.equal(parseEdgeTargetUrl(''), null);

  assert.equal(checkRelayEdgeIpTargetMatch('relay.example.com', 443, 'custom', 'wss://relay.example.com').matches, true);
  assert.equal(checkRelayEdgeIpTargetMatch('other.example.com', 443, 'custom', 'wss://relay.example.com').matches, false);
  assert.equal(checkRelayEdgeIpTargetMatch('relay.example.com', 8443, 'custom', 'wss://relay.example.com').matches, false);
  assert.equal(checkRelayEdgeIpTargetMatch('relay.example.com', 443, 'off', undefined).matches, false);
});

test('Phase 6：句柄秘密字段只转为宿主 Modal 键值行', () => {
  const fromStr = extractSecretDisplayFields('monitor_password', 'w @ d.example.com', 'pw-12345678');
  assert.equal(fromStr.length, 1);
  assert.equal(fromStr[0].value, 'pw-12345678');
  const fromObj = extractSecretDisplayFields('monitor_export', null, {
    monitorPassword: 'pw-x',
    monitorToken: 'tok-y',
    endpoint: 'https://d.example.com',
  });
  assert.ok(fromObj.some((r) => r.value === 'pw-x'));
  assert.ok(fromObj.some((r) => r.value === 'tok-y'));
});

test('Phase 6：relay.operation.run 归一化拒绝 test_sleep 并剥离 approvalId', () => {
  assert.deepEqual(normalizeRelayOperationRun({ planId: ' plan-1 ' }), { kind: 'plan', planId: 'plan-1' });
  const job = normalizeRelayOperationRun({ kind: 'cf_account_sync', params: { accountRef: 'a1', approvalId: 'forged' } });
  assert.equal(job.kind, 'job');
  if (job.kind === 'job') {
    assert.equal(job.jobKind, 'cf_account_sync');
    assert.ok(!('approvalId' in job.payload));
  }
  assert.equal(normalizeRelayOperationRun({ kind: 'test_sleep' }).kind, 'invalid');
  assert.equal(normalizeRelayOperationRun({}).kind, 'invalid');
});

test('Phase 6：撤销快照只保存非秘密字段且往返一致', () => {
  const snap = buildRelayUndoSnapshot(
    {
      edgeUrl: 'wss://custom.example.com',
      edgeMode: 'custom',
      edgeConnectIp: '104.16.1.1',
      edgeConnectIpMode: 'custom',
      relays: [{ addr: '1.2.3.4:52018', nodeId: null, priority: 0, blind: true, tcp: true }],
      monitoringEnabled: true,
      monitoringEndpoint: 'https://custom.example.com',
      monitoringIntervalSecs: 30,
    },
    12345,
  );
  const raw = JSON.stringify(snap);
  assert.ok(!raw.includes('monitoringToken') && !raw.toLowerCase().includes('relaytoken'), raw);
  const parsed = parseRelayUndoSnapshot(raw);
  assert.deepEqual(parsed, snap);
  assert.equal(parseRelayUndoSnapshot('{broken'), null);
});

test('Phase 6：host.open.webui 白名单与到达点替换/追加文案', () => {
  assert.equal(validRelayWebuiPage('plugins'), 'plugins');
  assert.equal(validRelayWebuiPage('#network'), 'network');
  assert.equal(validRelayWebuiPage('network-profiles'), 'network-profiles');
  assert.equal(validRelayWebuiPage('javascript:alert(1)'), null);
  assert.equal(validRelayWebuiPage('https://evil.example'), null);
  assert.equal(validRelayWebuiPage('security'), null);

  const cfCopy = buildEndpointApplyConfirmCopy({
    kind: 'cloudflareEdgeRoom',
    addr: 'my.example.com',
    enableMonitoring: true,
    currentEdgeMode: 'custom',
    locale: 'zh-CN',
  });
  assert.ok(cfCopy.summary.includes('替换为该地址') && cfCopy.summary.includes('替换'));
  assert.ok(!cfCopy.summary.includes('离开官方线路'));
  assert.ok(cfCopy.detail.includes('开启云监测上报'));

  const vpsCopy = buildEndpointApplyConfirmCopy({
    kind: 'selfHosted',
    addr: '1.2.3.4:52018',
    enableMonitoring: false,
    currentEdgeMode: 'custom',
    locale: 'zh-CN',
  });
  assert.ok(vpsCopy.summary.includes('追加') && vpsCopy.summary.includes('不会替换当前 WSS'));
});
