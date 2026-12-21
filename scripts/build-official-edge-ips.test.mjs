/**
 * `scripts/build-official-edge-ips.mjs` 单测。
 *
 * 运行：node --test scripts/build-official-edge-ips.test.mjs
 *
 * 覆盖：解析 / CIDR 过滤 / 签名与 Canonical JSON / 最小数量熔断 / 脱敏 /
 * 排序与回退 / 序号单调。
 */
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import { test } from 'node:test'
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import {
  CLOUDFLARE_V4_CIDRS,
  DEFAULT_SOURCE_IDS,
  buildOfficialManifest,
  canonicalJson,
  canonicalPayload,
  cloudflareCidrs,
  collectCandidates,
  computeSeq,
  filterCandidates,
  isCloudflareIp,
  isPublicIp,
  keyIdFor,
  loadBuiltinSources,
  parseCandidatesFromText,
  parseInjectedProbes,
  parseIpToken,
  parseSignKey,
  probeAll,
  rankVerified,
  rawPublicKey,
  redactText,
  regionForColo,
  runBuild,
  signManifest,
  writeManifest,
} from './build-official-edge-ips.mjs'

function tempDir() {
  return mkdtempSync(join(tmpdir(), 'mh-official-ips-'))
}

function testKey() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519')
  return { privateKey, publicKey }
}

function manifestBase(entries = ['104.16.1.1', '104.16.2.2']) {
  return {
    schemaVersion: 1,
    seq: 2026121601,
    generatedAtMs: 1_797_364_800_000,
    expiresAtMs: 1_797_364_800_000 + 7 * 24 * 60 * 60 * 1000,
    port: 443,
    entries: entries.map((ip) => ({
      ip,
      colo: 'HKG',
      region: 'apac',
      healthMs: 28,
      sources: ['test'],
    })),
  }
}

test('canonicalJson 递归排序对象键、无多余空白', () => {
  const value = { z: 1, a: { y: true, b: [3, { d: 4, c: 5 }] } }
  assert.equal(canonicalJson(value), '{"a":{"b":[3,{"c":5,"d":4}],"y":true},"z":1}')
  // 去掉 signature 后签名载荷不含该键。
  const withSig = { ...manifestBase(), signature: { alg: 'ed25519', keyId: 'aa', sig: 'bb' } }
  const payload = canonicalPayload(withSig)
  assert.ok(!payload.includes('"signature"'))
  assert.ok(payload.startsWith('{"entries":'))
})

test('Ed25519 签名可被 Node 公钥验证，keyId 为 16 位 hex', () => {
  const { privateKey, publicKey } = testKey()
  const signed = signManifest(manifestBase(), privateKey)
  assert.equal(signed.signature.alg, 'ed25519')
  assert.match(signed.signature.keyId, /^[0-9a-f]{16}$/)
  assert.equal(signed.signature.keyId, keyIdFor(privateKey))
  assert.equal(rawPublicKey(privateKey).length, 32)
  const ok = crypto.verify(
    null,
    Buffer.from(canonicalPayload(signed), 'utf8'),
    publicKey,
    Buffer.from(signed.signature.sig, 'base64'),
  )
  assert.equal(ok, true)
  // 篡改 IP 后验签失败。
  const tampered = { ...signed, entries: signed.entries.map((e, i) => (i === 0 ? { ...e, ip: '104.16.9.9' } : e)) }
  const bad = crypto.verify(
    null,
    Buffer.from(canonicalPayload(tampered), 'utf8'),
    publicKey,
    Buffer.from(signed.signature.sig, 'base64'),
  )
  assert.equal(bad, false)
})

test('签名私钥支持 64 位 hex 与 base64 种子', () => {
  const { privateKey } = testKey()
  const jwk = privateKey.export({ format: 'jwk' })
  const seed = Buffer.from(jwk.d, 'base64url')
  const fromHex = parseSignKey(seed.toString('hex'))
  const fromB64 = parseSignKey(seed.toString('base64'))
  assert.deepEqual(rawPublicKey(fromHex), rawPublicKey(fromB64))
  assert.throws(() => parseSignKey(''), /缺少|格式非法/)
  assert.throws(() => parseSignKey('not-a-key'), /格式非法/)
})

test('IP 解析支持裸 IP、ip:port、[ipv6]:port 与非法输入', () => {
  assert.deepEqual(parseIpToken('104.16.1.1'), { ip: '104.16.1.1', port: null })
  assert.deepEqual(parseIpToken('104.16.1.1:2053'), { ip: '104.16.1.1', port: 2053 })
  assert.deepEqual(parseIpToken('[2606:4700::1]:443'), { ip: '2606:4700::1', port: 443 })
  assert.equal(parseIpToken('example.com'), null)
  assert.equal(parseIpToken(''), null)
})

test('源文本解析：逐行 / 注释 / JSON 数组 / 逗号分隔', () => {
  const text = [
    '# comment',
    '104.16.1.1#HKG',
    '104.16.2.2:2053 # note',
    '104.16.3.3 443',
    'not-an-ip',
    '',
    '104.16.1.1',
  ].join('\n')
  const parsed = parseCandidatesFromText(text, 'src-a')
  const ips = parsed.map((c) => c.ip)
  assert.deepEqual(ips, ['104.16.1.1', '104.16.2.2', '104.16.3.3', '104.16.1.1'])
  assert.equal(parsed[1].port, 2053)
  assert.equal(parsed[0].source, 'src-a')

  const json = parseCandidatesFromText('["104.16.1.1", {"ip":"104.16.2.2"}]', 'src-b')
  assert.deepEqual(json.map((c) => c.ip), ['104.16.1.1', '104.16.2.2'])
})

test('注入探针 JSON 支持字符串数组与对象数组', () => {
  const dir = tempDir()
  try {
    const file = join(dir, 'probes.json')
    writeFileSync(
      file,
      JSON.stringify({ entries: ['104.16.1.1', { ip: '104.16.2.2', colo: 'SIN', healthMs: 40 }] }),
    )
    const probes = parseInjectedProbes(readFileSync(file, 'utf8'))
    assert.equal(probes.length, 2)
    assert.equal(probes[1].ip, '104.16.2.2')
    assert.equal(probes[1].probeColo, 'SIN')
    assert.equal(probes[1].probeHealthMs, 40)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('公网过滤拒绝私网 / 回环 / 保留 / 组播；Cloudflare CIDR 只收官方段', () => {
  for (const ip of ['104.16.1.1', '172.64.0.1', '2606:4700::1']) {
    assert.equal(isPublicIp(ip), true, `${ip} 应为公网`)
  }
  for (const ip of ['10.0.0.1', '127.0.0.1', '192.168.1.1', '100.64.0.1', '169.254.1.1', '224.0.0.1', '::1', 'fc00::1', 'fe80::1']) {
    assert.equal(isPublicIp(ip), false, `${ip} 应被拒绝`)
  }
  assert.equal(isCloudflareIp('104.16.1.1'), true)
  assert.equal(isCloudflareIp('2606:4700::1'), true)
  assert.equal(isCloudflareIp('8.8.8.8'), false)
  assert.equal(isCloudflareIp('2001:db8::1'), false)
  assert.ok(CLOUDFLARE_V4_CIDRS.length >= 10)
  assert.ok(cloudflareCidrs().includes('104.16.0.0/13'))
})

test('候选过滤去重聚合来源并限制上限', () => {
  const candidates = [
    { ip: '104.16.1.1', port: null, sources: new Set(['a']) },
    { ip: '104.16.2.2', port: null, sources: new Set(['a', 'b', 'c']) },
    { ip: '8.8.8.8', port: null, sources: new Set(['a']) },
    { ip: '10.0.0.1', port: null, sources: new Set(['a']) },
  ]
  const filtered = filterCandidates(candidates, cloudflareCidrs(), 10)
  assert.deepEqual(filtered.map((c) => c.ip), ['104.16.2.2', '104.16.1.1'], '来源命中多的排前')
  assert.equal(filterCandidates(candidates, cloudflareCidrs(), 1).length, 1)
})

test('内置源子集全部存在于 edge-sources-builtin.json', () => {
  const sources = loadBuiltinSources()
  assert.ok(sources.length >= 10, `精炼子集过小：${sources.length}`)
  assert.ok(DEFAULT_SOURCE_IDS.every((id) => sources.some((s) => s.id === id)))
  for (const source of sources) {
    assert.ok(source.url.startsWith('https://'), `${source.id} 主链接应为 https`)
  }
})

test('排序：Colo 权重 + 来源命中 + 健康度，取 Top N', () => {
  const verified = [
    { ip: '104.16.1.1', colo: 'FRA', healthMs: 20, sources: ['a'] },
    { ip: '104.16.2.2', colo: 'HKG', healthMs: 40, sources: ['a', 'b'] },
    { ip: '104.16.3.3', colo: 'HKG', healthMs: 30, sources: ['a'] },
    { ip: '104.16.4.4', colo: null, healthMs: 5, sources: ['a'] },
  ]
  const ranked = rankVerified(verified, 2)
  assert.equal(ranked.length, 2)
  assert.equal(ranked[0].ip, '104.16.2.2', 'HKG + 多源命中应排第一')
  assert.equal(ranked[1].ip, '104.16.3.3', '同 Colo 时健康度更好者排前')
  assert.equal(regionForColo('HKG'), 'apac')
  assert.equal(regionForColo('SJC'), 'us-west')
  assert.equal(regionForColo(null), 'unknown')
})

test('通过验活不足最小值时中止（不产出清单）', () => {
  const { privateKey } = testKey()
  const verified = [
    { ip: '104.16.1.1', colo: 'HKG', healthMs: 10, sources: ['a'] },
    { ip: '104.16.2.2', colo: 'HKG', healthMs: 20, sources: ['a'] },
  ]
  assert.throws(
    () =>
      buildOfficialManifest({
        verified,
        host: 'edge.example.test',
        nowMs: 1_797_364_800_000,
        privateKey,
        minHealthy: 5,
      }),
    /不足 5 个/,
  )
  // 达到阈值可构建。
  const enough = [...verified, ...['104.16.3.3', '104.16.4.4', '104.16.5.5'].map((ip) => ({
    ip, colo: 'SIN', healthMs: 30, sources: ['a'],
  }))]
  const manifest = buildOfficialManifest({
    verified: enough,
    host: 'edge.example.test',
    nowMs: 1_797_364_800_000,
    privateKey,
    minHealthy: 5,
  })
  assert.equal(manifest.entries.length, 5)
  assert.equal(manifest.schemaVersion, 1)
  assert.equal(manifest.port, 443)
  assert.ok(manifest.expiresAtMs > manifest.generatedAtMs)
  assert.ok(manifest.entries.every((e) => e.ip && e.region && e.healthMs != null))
})

test('seq 单调递增：同日追加，跨日按 YYYYMMDD01', () => {
  const day = Date.UTC(2026, 11, 16, 20, 0, 0)
  assert.equal(computeSeq(day, 0), 2026121601)
  assert.equal(computeSeq(day, 2026121601), 2026121602)
  const nextDay = Date.UTC(2026, 11, 17, 20, 0, 0)
  assert.equal(computeSeq(nextDay, 2026121602), 2026121701)
})

test('脱敏：替换官方域名与私钥，不泄露明文', () => {
  const out = redactText('connect edge.example.test failed key=SECRETKEY123456', 'edge.example.test', ['SECRETKEY123456'])
  assert.ok(!out.includes('edge.example.test'))
  assert.ok(!out.includes('SECRETKEY123456'))
  assert.ok(out.includes('<official-host>'))
  assert.ok(out.includes('<redacted>'))
})

test('collectCandidates 聚合多源与注入探针并去重', async () => {
  const sources = [
    { id: 's1', url: 'https://a.test/1', mirrors: [] },
    { id: 's2', url: 'https://b.test/1', mirrors: ['https://b.test/mirror'] },
  ]
  const responses = new Map([
    ['https://a.test/1', '104.16.1.1\n104.16.2.2'],
    ['https://b.test/1', '104.16.2.2\n104.16.3.3'],
  ])
  const fetchImpl = async (url) => {
    if (!responses.has(url)) throw new Error('404')
    return responses.get(url)
  }
  const candidates = await collectCandidates(sources, {
    fetchImpl,
    injected: [{ ip: '104.16.9.9', port: 443, source: 'probe' }],
  })
  const byIp = new Map(candidates.map((c) => [c.ip, c]))
  assert.equal(byIp.size, 4)
  assert.deepEqual([...byIp.get('104.16.2.2').sources].sort(), ['s1', 's2'])
  assert.ok(byIp.has('104.16.9.9'))
})

test('probeAll 并发探测并保留成功条目', async () => {
  const candidates = [
    { ip: '104.16.1.1', port: null, sources: new Set(['a']) },
    { ip: '104.16.2.2', port: null, sources: new Set(['a', 'b']) },
    { ip: '104.16.3.3', port: null, sources: new Set(['a']) },
  ]
  const probeImpl = async ({ ip }) => {
    if (ip === '104.16.2.2') return { ok: false }
    return { ok: true, colo: 'HKG', healthMs: 25, tcpMs: 10, tlsMs: 12, httpMs: 3 }
  }
  const verified = await probeAll(candidates, { host: 'edge.example.test', probeImpl })
  assert.equal(verified.length, 2)
  assert.deepEqual(verified.find((v) => v.ip === '104.16.1.1').sources, ['a'])
  assert.equal(verified[0].colo, 'HKG')
})

test('runBuild 端到端（mock 抓取与探测）并写盘后签名可验', async () => {
  const { privateKey, publicKey } = testKey()
  const dir = tempDir()
  try {
    const out = join(dir, 'official-edge-ips.json')
    const probes = join(dir, 'probes.json')
    writeFileSync(
      probes,
      JSON.stringify({
        entries: ['104.16.1.1', '104.16.2.2', '104.16.3.3', '104.16.4.4', '104.16.5.5', '8.8.8.8'],
      }),
    )
    const fetchImpl = async (url) => {
      if (url.includes('ips-v4')) return CLOUDFLARE_V4_CIDRS.join('\n')
      if (url.includes('ips-v6')) return '2606:4700::/32\n'
      throw new Error('offline')
    }
    const probeImpl = async ({ ip }) => {
      if (ip === '104.16.5.5') return { ok: false }
      return { ok: true, colo: 'HKG', healthMs: 20, tcpMs: 5, tlsMs: 6, httpMs: 2 }
    }
    const nowMs = 1_797_364_800_000
    const { manifest, verified } = await runBuild({
      host: 'edge.example.test',
      signKey: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('hex'),
      probes,
      fetchImpl,
      probeImpl,
      nowMs,
      minHealthy: 4,
      top: 5,
      cfFetch: false,
    })
    assert.equal(verified.length, 4, '8.8.8.8 应在 CIDR 过滤阶段被剔除')
    writeManifest(out, manifest)
    const written = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(written.entries.length, 4)
    assert.ok(written.entries.every((e) => e.ip.startsWith('104.16.')))
    const ok = crypto.verify(
      null,
      Buffer.from(canonicalPayload(written), 'utf8'),
      publicKey,
      Buffer.from(written.signature.sig, 'base64'),
    )
    assert.equal(ok, true, '产物必须通过公钥验签')
    assert.equal(written.signature.keyId, keyIdFor(privateKey))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('runBuild 在验活不足时抛错且不写盘', async () => {
  const { privateKey } = testKey()
  const dir = tempDir()
  try {
    const probes = join(dir, 'probes.json')
    writeFileSync(probes, JSON.stringify(['104.16.1.1', '104.16.2.2']))
    const probeImpl = async () => ({ ok: true, colo: 'HKG', healthMs: 20 })
    await assert.rejects(
      runBuild({
        host: 'edge.example.test',
        signKey: Buffer.from(privateKey.export({ format: 'jwk' }).d, 'base64url').toString('hex'),
        probes,
        fetchImpl: async () => '',
        probeImpl,
        nowMs: 1_797_364_800_000,
        minHealthy: 5,
        cfFetch: false,
      }),
      /不足 5 个/,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('writeManifest 覆盖已有文件（原子替换）', () => {
  const { privateKey } = testKey()
  const dir = tempDir()
  try {
    const out = join(dir, 'manifest.json')
    const make = (seq) => signManifest({ ...manifestBase(), seq }, privateKey)
    writeManifest(out, make(1))
    assert.ok(existsSync(out))
    writeManifest(out, make(2))
    const written = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(written.seq, 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
