/**
 * `rebaseConfigDraft` —— 草稿重放到节点新快照的字段级三方合并。
 *
 * 运行：node --experimental-strip-types --test src/api/nodeConfig.test.ts
 */

import assert from 'node:assert/strict';
import { test } from 'node:test';
import { configDraft, configUpdateFromSnapshot, importConfig, rebaseConfigDraft, updateFromDraft, type NodeConfigDraft } from './nodeConfig.ts';
import type { NodeConfigSnapshot } from './types.ts';

function draft(overrides: Partial<NodeConfigDraft> = {}): NodeConfigDraft {
  return {
    networkName: 'mobi-2a1f', nodeAlias: '', listen: '0.0.0.0:51820', tcpListen: '',
    virtualIpv4: '10.77.1.1/24', virtualIpv4Auto: false, virtualIpv6: '', newPsk: '',
    seeds: [], relays: [], mtu: '1384', portMapping: 'off', portMappingLeaseSecs: '',
    portMappingGateway: '', edgeUrl: '', edgeConnectIp: '', edgeMode: 'off', edgeConnectIpMode: 'autoDns', monitoringEnabled: false,
    monitoringEndpoint: '', monitoringIntervalSecs: '30', monitoringToken: '',
    ...overrides,
  };
}

test('用户改过的字段保留，用户没动过的字段取节点的新快照', () => {
  const base = draft();
  const edited = draft({ mtu: '1320' });
  const next = draft({ networkName: 'mobi-9b2c', virtualIpv4: '10.77.2.1/24' });

  const merged = rebaseConfigDraft(base, edited, next);

  assert.equal(merged.mtu, '1320', '用户改过的字段必须保留');
  assert.equal(merged.networkName, 'mobi-9b2c', '没改过的字段必须同步为节点的新值');
  assert.equal(merged.virtualIpv4, '10.77.2.1/24', '陈旧字段不得继续留在草稿里');
});

test('陈旧基线上的旧值不会被留在草稿里（表单不再显示旧网络名）', () => {
  const base = draft({ networkName: '' });
  const edited = draft({ networkName: '', mtu: '1320' });
  const next = draft({ networkName: 'mobi-9b2c' });

  const merged = rebaseConfigDraft(base, edited, next);

  assert.equal(merged.networkName, 'mobi-9b2c');
  assert.equal(merged.mtu, '1320');
});

test('凭据类字段：用户填过就保留，没填就不带入节点值', () => {
  const base = draft({ newPsk: '', monitoringToken: '' });
  const edited = draft({ newPsk: '用户新填的凭据', monitoringToken: '' });
  const next = draft({ newPsk: '', monitoringToken: '' });

  const merged = rebaseConfigDraft(base, edited, next);

  assert.equal(merged.newPsk, '用户新填的凭据');
  assert.equal(merged.monitoringToken, '');
});

test('中继与 Seed 列表按整体比较：动过就保留用户的整份列表', () => {
  const relays = [{ addr: '203.0.113.10:51820', nodeId: '', blind: true }];
  const base = draft({ relays: [] });
  const edited = draft({ relays });
  const next = draft({ relays: [{ addr: '198.51.100.7:51820', nodeId: '', blind: true }] });

  const merged = rebaseConfigDraft(base, edited, next);

  assert.deepEqual(merged.relays, relays);
});

test('改动被改成与基线相同视为「没动过」，采用节点的新值（变化可见，不静默覆盖）', () => {
  const base = draft({ networkName: 'old' });
  const edited = draft({ networkName: 'old' });
  const next = draft({ networkName: 'new' });

  const merged = rebaseConfigDraft(base, edited, next);

  assert.equal(merged.networkName, 'new');
});

function snapshot(overrides: Partial<NodeConfigSnapshot> = {}): NodeConfigSnapshot {
  return {
    revision: 'rev-1', networkName: 'mobi-1', listen: '0.0.0.0:51820', virtualIpv4: '10.77.1.1/24',
    virtualIpv4Auto: false, seeds: [], relays: [], pskConfigured: true, relayTokenConfigured: false,
    rollbackAvailable: false, mtu: 1384, portMapping: 'off', unifiedTunnel: false,
    controlEnrollmentConfigured: false, edgeUrl: null, edgeConnectIp: null,
    edgeMode: 'off', edgeConnectIpMode: 'autoDns', edgeOfficialAvailable: true,
    ...overrides,
  };
}

test('自动派生虚拟 IPv4 时配置更新必须传 null，避免切换出口/网关时把自动地址固化', () => {
  const auto = snapshot({ virtualIpv4: '10.77.1.1/24', virtualIpv4Auto: true });
  const update = configUpdateFromSnapshot(auto);
  assert.equal(update.virtualIpv4Auto, true);
  assert.equal(update.virtualIpv4, null, '同时传显式地址会让后端强制关闭 virtual_ipv4_auto');

  const fixed = snapshot({ virtualIpv4: '10.77.1.9/24', virtualIpv4Auto: false });
  const fixedUpdate = configUpdateFromSnapshot(fixed);
  assert.equal(fixedUpdate.virtualIpv4Auto, false);
  assert.equal(fixedUpdate.virtualIpv4, '10.77.1.9/24');
});

test('官方模式草稿固定回 null：不带明文域名 / IP，切回手动可恢复输入', () => {
  const base = snapshot({ edgeMode: 'official', edgeConnectIpMode: 'officialAuto', edgeOfficialAvailable: true });
  const draft = configDraft(base);
  assert.equal(draft.edgeMode, 'official');
  assert.equal(draft.edgeConnectIpMode, 'officialAuto');
  const update = updateFromDraft(draft);
  assert.equal(update.edgeMode, 'official');
  assert.equal(update.edgeConnectIpMode, 'officialAuto');
  assert.equal(update.edgeUrl, null);
  assert.equal(update.edgeConnectIp, null);
});

test('手动模式保留边缘地址与固定 IP；关闭模式清空两者', () => {
  const custom = configDraft(snapshot({
    edgeMode: 'custom', edgeUrl: 'wss://relay.example.com', edgeConnectIpMode: 'custom', edgeConnectIp: '104.16.1.1',
  }));
  const customUpdate = updateFromDraft(custom);
  assert.equal(customUpdate.edgeMode, 'custom');
  assert.equal(customUpdate.edgeUrl, 'wss://relay.example.com');
  assert.equal(customUpdate.edgeConnectIpMode, 'custom');
  assert.equal(customUpdate.edgeConnectIp, '104.16.1.1');

  const off = updateFromDraft({ ...custom, edgeMode: 'off', edgeConnectIpMode: 'autoDns' });
  assert.equal(off.edgeMode, 'off');
  assert.equal(off.edgeUrl, '');
  assert.equal(off.edgeConnectIp, '');
});

test('旧快照缺省 edgeMode / edgeConnectIpMode 时按旧字段推断', () => {
  const legacy = snapshot({ edgeUrl: 'wss://relay.example.com', edgeConnectIp: '104.16.1.1', edgeMode: undefined, edgeConnectIpMode: undefined });
  const draft = configDraft(legacy);
  assert.equal(draft.edgeMode, 'custom');
  assert.equal(draft.edgeConnectIpMode, 'custom');
});

test('导入配置支持新字段，缺失时按旧字段推断', () => {
  const official = importConfig(JSON.stringify({
    version: 1,
    config: { networkName: 'n', listen: '0.0.0.0:51820', seeds: [], edgeMode: 'official', edgeConnectIpMode: 'officialAuto' },
  }));
  assert.equal(official.edgeMode, 'official');
  assert.equal(official.edgeConnectIpMode, 'officialAuto');

  const legacy = importConfig(JSON.stringify({
    version: 1,
    config: { networkName: 'n', listen: '0.0.0.0:51820', seeds: [], edgeUrl: 'wss://relay.example.com' },
  }));
  assert.equal(legacy.edgeMode, 'custom');
  assert.equal(legacy.edgeConnectIpMode, 'autoDns');
});
