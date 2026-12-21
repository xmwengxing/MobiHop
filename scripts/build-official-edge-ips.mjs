#!/usr/bin/env node
/**
 * 官方盲中继每日优选 IP 清单生成器（Phase 2）。
 *
 * 目标：无人值守地聚合社区候选源 → 过滤（公网 + Cloudflare CIDR）→ 本机
 * TCP/TLS(SNI=官方域名)/`GET /health` 验活 → 排序取 Top N → Ed25519 签名 →
 * 产出 `official-edge-ips.json`。
 *
 * 安全纪律：
 * - 官方域名只从 `MHOP_OFFICIAL_EDGE_HOST` 读取，脚本输出 / 日志绝不打印域名；
 * - 签名私钥只从 `MHOP_OFFICIAL_EDGE_SIGN_KEY` 读取，绝不出现在日志或产物里；
 * - 通过验活的 IP 少于 `--min-healthy`（默认 5）时**中止覆盖**，不写输出文件；
 * - 只用 Node 22 内置模块（无第三方依赖）。
 *
 * 用法：
 *   MHOP_OFFICIAL_EDGE_HOST=... MHOP_OFFICIAL_EDGE_SIGN_KEY=... \
 *     node scripts/build-official-edge-ips.mjs --out official-edge-ips.json
 *
 * 常用参数：
 *   --out <file>          输出清单路径（默认 official-edge-ips.json）
 *   --previous <file>     上一日清单（仅用于保证 seq 单调递增）
 *   --sources <file>      内置源清单（默认 crates/mobihop-node/assets/edge-sources-builtin.json）
 *   --probes <file>       额外注入的自有探针 JSON（字符串数组或 {entries:[...]}）
 *   --cf-cidrs <file>     覆盖 Cloudflare CIDR（JSON {ipv4:[], ipv6:[]} 或逐行 CIDR）
 *   --port <n>            探测端口（默认 443）
 *   --top <n>             入选条目上限（默认 25）
 *   --min-healthy <n>     最低验活数量（默认 5）
 *   --timeout-ms <n>      单条探测超时（默认 3000）
 *   --concurrency <n>     并发探测数（默认 24）
 *   --max-candidates <n>  探测前候选上限（默认 240）
 *   --now <ms>            覆盖当前时间（测试用）
 *   --no-cf-fetch         不拉取 Cloudflare 官方 CIDR 列表（只用内置 / --cf-cidrs）
 */

import crypto from 'node:crypto'
import net from 'node:net'
import tls from 'node:tls'
import {
  readFileSync,
  writeFileSync,
  existsSync,
  mkdirSync,
  renameSync,
  unlinkSync,
} from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DEFAULT_SOURCES = join(ROOT, 'crates/mobihop-node/assets/edge-sources-builtin.json')
const SCHEMA_VERSION = 1
const MANIFEST_TTL_MS = 7 * 24 * 60 * 60 * 1000
const MAX_RESPONSE_BYTES = 2 * 1024 * 1024
const HEALTH_SERVICE = 'mobihop-edge-relay'
const USER_AGENT = 'MobiHop-EdgeProbe/1'

/** 内置 Cloudflare 公网 CIDR（与 crates/mobihop-node/src/official_edge.rs 保持一致）。 */
export const CLOUDFLARE_V4_CIDRS = [
  '173.245.48.0/20',
  '103.21.244.0/22',
  '103.22.200.0/22',
  '103.31.4.0/22',
  '141.101.64.0/18',
  '108.162.192.0/18',
  '190.93.240.0/20',
  '188.114.96.0/20',
  '197.234.240.0/22',
  '198.41.128.0/17',
  '162.158.0.0/15',
  '104.16.0.0/13',
  '104.24.0.0/14',
  '172.64.0.0/13',
  '131.0.72.0/22',
]
export const CLOUDFLARE_V6_CIDRS = [
  '2400:cb00::/32',
  '2606:4700::/32',
  '2803:f800::/32',
  '2405:b500::/32',
  '2405:8100::/32',
  '2a06:98c0::/29',
  '2c0f:f248::/32',
]

/**
 * 精炼的国内三网社区源子集（来自 edge-sources-builtin.json 中稳定活跃源）。
 * 覆盖三网、亚太 / 美西多来源；避免拉取全部 88 源拖慢每日任务。
 */
export const DEFAULT_SOURCE_IDS = [
  'bestcf-wetest-ipv4',
  'bestcf-uouin-all',
  'bestcf-mia-ipv4',
  'bestcf-cfyes-ipv4',
  'bestcf-zhixuan-ipv4',
  'bestcf-vvhan-ipv4',
  'bestcf-mingyu-ipv4',
  'bestcf-yuanxiawan',
  'bestcf-cmliu-all',
  'bestcf-ircf-ipv4',
  'bestcf-nirevil-ipv4',
  'bestcf-tc1-all',
  'bestcf-tc1-mini',
  'bestcf-tc1-hk',
  'bestcf-tc1-sg',
  'bestcf-tc1-jp',
  'bestcf-tc1-us',
  'bestcf-tc2-all',
  'bestcf-s5gy-all',
  'bestcf-gslege-all',
  'bestcf-mjz-cu',
  'bestcf-mjz-ct',
  'bestcf-ss-cmcc',
  'bestcf-lz-ct',
  'bestcf-lz-cu',
  'bestcf-lancelot-top20',
  'bestcf-lancelot-top50',
  'bestcf-joname-ipv4',
  'bestcf-ahang',
  'bestcf-hubbylei',
  'bestcf-warp-mini',
]

/** Colo 权重：亚太 / 美西优先。 */
export const COLO_WEIGHTS = {
  HKG: 10, SIN: 9, NRT: 9, KIX: 8, TPE: 8, ICN: 7, KHH: 7,
  SJC: 7, LAX: 7, SEA: 6, PDX: 6, SFO: 6, DFW: 5, ORD: 4, IAD: 4,
  FRA: 3, AMS: 3, LHR: 3, CDG: 3, SYD: 4, MEL: 4,
}

/** 根据 Colo 推断大区。 */
export function regionForColo(colo) {
  if (!colo) return 'unknown'
  const c = String(colo).toUpperCase()
  if (['HKG', 'SIN', 'NRT', 'KIX', 'TPE', 'ICN', 'KHH', 'BKK', 'MNL', 'SYD', 'MEL'].includes(c)) return 'apac'
  if (['SJC', 'LAX', 'SEA', 'PDX', 'SFO'].includes(c)) return 'us-west'
  if (['DFW', 'ORD', 'IAD', 'ATL', 'MIA', 'EWR'].includes(c)) return 'us-east'
  if (['FRA', 'AMS', 'LHR', 'CDG', 'MAD', 'ARN', 'ZRH'].includes(c)) return 'eu'
  return 'other'
}

/* ------------------------------------------------------------------ */
/* 基础工具：IP 解析 / 公网 / CIDR 过滤 / 脱敏                          */
/* ------------------------------------------------------------------ */

/** 把 IPv4 或 IPv6 转为 BigInt（IPv4 映射到 32 位；非法返回 null）。 */
export function ipToBigInt(ip) {
  if (typeof ip !== 'string') return null
  const raw = ip.trim().replace(/^\[|\]$/g, '')
  const kind = net.isIP(raw)
  if (kind === 4) {
    return raw.split('.').reduce((acc, part) => (acc << 8n) + BigInt(Number(part)), 0n)
  }
  if (kind === 6) {
    let addr = raw
    // 展开 IPv4 映射后缀（::ffff:1.2.3.4）
    const lastColon = addr.lastIndexOf(':')
    const tail = addr.slice(lastColon + 1)
    if (tail.includes('.')) {
      const v4 = ipToBigInt(tail)
      if (v4 == null) return null
      const hi = Number((v4 >> 16n) & 0xffffn).toString(16)
      const lo = Number(v4 & 0xffffn).toString(16)
      addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`
    }
    const halves = addr.split('::')
    if (halves.length > 2) return null
    const left = halves[0] ? halves[0].split(':').filter(Boolean) : []
    const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : []
    const missing = 8 - left.length - right.length
    if (missing < 0) return null
    const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...right]
    if (groups.length !== 8) return null
    let value = 0n
    for (const group of groups) {
      const n = parseInt(group, 16)
      if (!Number.isFinite(n) || n < 0 || n > 0xffff) return null
      value = (value << 16n) + BigInt(n)
    }
    return value
  }
  return null
}

/** 判断 IP 是否为可安全探测的公网单播地址（拒绝私网 / 回环 / 保留 / 组播）。 */
export function isPublicIp(ip) {
  const raw = String(ip ?? '').trim().replace(/^\[|\]$/g, '')
  const kind = net.isIP(raw)
  if (kind === 4) {
    const parts = raw.split('.').map(Number)
    const [a, b, c] = parts
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false
    if (a === 100 && b >= 64 && b <= 127) return false // CGNAT 100.64.0.0/10
    if (a === 169 && b === 254) return false // link-local
    if (a === 172 && b >= 16 && b <= 31) return false // RFC1918
    if (a === 192 && (b === 168 || b === 0)) return false
    if (a === 198 && (b === 18 || b === 19)) return false // benchmarking
    if ((a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) return false // TEST-NET
    return true
  }
  if (kind === 6) {
    const lower = raw.toLowerCase()
    // IPv4-mapped：::ffff:a.b.c.d
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower)
    if (mapped) return isPublicIp(mapped[1])
    if (lower === '::' || lower === '::1') return false
    const first = lower.split(':')[0]
    const firstNum = parseInt(first || '0', 16)
    if (lower.startsWith('ff')) return false // multicast
    if ((firstNum & 0xfe00) === 0xfc00) return false // ULA fc00::/7
    if ((firstNum & 0xffc0) === 0xfe80) return false // link-local
    if ((firstNum & 0xffc0) === 0xfec0) return false // site-local
    if (lower.startsWith('2001:db8:')) return false // documentation
    return true
  }
  return false
}

/** 解析 CIDR（返回 {base: BigInt, prefix: number, bits: number}）。 */
export function parseCidr(cidr) {
  const [rawAddr, rawPrefix] = String(cidr).trim().split('/')
  const addr = rawAddr?.replace(/^\[|\]$/g, '')
  const kind = net.isIP(addr ?? '')
  if (!kind) return null
  const bits = kind === 4 ? 32 : 128
  const prefix = Number(rawPrefix ?? bits)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > bits) return null
  const base = ipToBigInt(addr)
  if (base == null) return null
  return { base, prefix, bits }
}

/** IP 是否落在任一 CIDR 内（仅同族匹配）。 */
export function ipInCidrs(ip, cidrs) {
  const value = ipToBigInt(ip)
  const kind = net.isIP(String(ip).trim().replace(/^\[|\]$/g, ''))
  if (value == null || !kind) return false
  const bits = kind === 4 ? 32 : 128
  for (const raw of cidrs) {
    const cidr = typeof raw === 'string' ? parseCidr(raw) : raw
    if (!cidr || cidr.bits !== bits) continue
    const shift = BigInt(bits - cidr.prefix)
    if ((value >> shift) === (cidr.base >> shift)) return true
  }
  return false
}

/** 内置 / 拉取合并后的 Cloudflare CIDR 列表。 */
export function cloudflareCidrs() {
  return [...CLOUDFLARE_V4_CIDRS, ...CLOUDFLARE_V6_CIDRS]
}

/** 是否落在 Cloudflare 官方 CIDR 内。 */
export function isCloudflareIp(ip, cidrs = cloudflareCidrs()) {
  return ipInCidrs(ip, cidrs)
}

/** 严格脱敏：替换官方域名（大小写不敏感），绝不输出私钥。 */
export function redactText(text, host, secrets = []) {
  let out = String(text ?? '')
  if (host) {
    const escaped = host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    out = out.replace(new RegExp(escaped, 'gi'), '<official-host>')
  }
  for (const secret of secrets) {
    if (secret && String(secret).length >= 8) {
      out = out.split(String(secret)).join('<redacted>')
    }
  }
  return out
}

/* ------------------------------------------------------------------ */
/* Canonical JSON / Ed25519 签名                                       */
/* ------------------------------------------------------------------ */

/** 与 Rust `official_edge::canonical_json` 同口径：键递归字典序、无多余空白。 */
export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`
  }
  const keys = Object.keys(value).filter((key) => value[key] !== undefined).sort()
  return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`
}

/** 去掉 signature 后的 Canonical JSON（签名覆盖范围）。 */
export function canonicalPayload(manifest) {
  const { signature: _signature, ...rest } = manifest
  return canonicalJson(rest)
}

/** 解析签名私钥：64 位 hex / base64（32 字节）/ PKCS8 PEM / 文件路径。 */
export function parseSignKey(raw) {
  let input = String(raw ?? '').trim()
  if (!input) throw new Error('缺少 MHOP_OFFICIAL_EDGE_SIGN_KEY（Ed25519 私钥）')
  if (!input.includes('-----BEGIN') && input.length < 4096 && existsSync(input)) {
    input = readFileSync(input, 'utf8').trim()
  }
  if (input.includes('-----BEGIN')) {
    return crypto.createPrivateKey(input)
  }
  let seed
  if (/^[0-9a-fA-F]{64}$/.test(input)) {
    seed = Buffer.from(input, 'hex')
  } else {
    const decoded = Buffer.from(input, 'base64')
    if (decoded.length === 32) seed = decoded
  }
  if (!seed || seed.length !== 32) {
    throw new Error('Ed25519 私钥格式非法（需 64 位 hex 或 base64 的 32 字节种子）')
  }
  // PKCS8 包装 32 字节 Ed25519 种子：302e020100300506032b657004220420 + seed
  const prefix = Buffer.from('302e020100300506032b657004220420', 'hex')
  return crypto.createPrivateKey({
    key: Buffer.concat([prefix, seed]),
    format: 'der',
    type: 'pkcs8',
  })
}

/** 由私钥导出原始 32 字节公钥。 */
export function rawPublicKey(privateKey) {
  const spki = crypto.createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
  return spki.subarray(spki.length - 32)
}

/** keyId：sha256(公钥原始字节) 前 8 字节的 16 位 hex。 */
export function keyIdFor(privateKey) {
  return crypto.createHash('sha256').update(rawPublicKey(privateKey)).digest().subarray(0, 8).toString('hex')
}

/** 对清单（不含 signature）做 Ed25519 签名，返回带 signature 的完整清单。 */
export function signManifest(manifest, privateKey) {
  const payload = canonicalPayload(manifest)
  const sig = crypto.sign(null, Buffer.from(payload, 'utf8'), privateKey).toString('base64')
  return {
    ...manifest,
    signature: {
      alg: 'ed25519',
      keyId: keyIdFor(privateKey),
      sig,
    },
  }
}

/* ------------------------------------------------------------------ */
/* 候选源解析 / 探测 / 排序                                            */
/* ------------------------------------------------------------------ */

/** 解析单个 token 为 {ip, port}；支持裸 IP、`ip:port`、`[ipv6]:port`。 */
export function parseIpToken(raw) {
  const cleaned = String(raw ?? '').trim().replace(/^["']|["']$/g, '').replace(/^\[|\]$/g, '')
  if (!cleaned) return null
  if (net.isIP(cleaned)) return { ip: cleaned.toLowerCase(), port: null }
  const bracket = /^\[([^\]]+)\](?::(\d+))?$/.exec(String(raw ?? '').trim())
  if (bracket && net.isIP(bracket[1])) {
    const p = bracket[2] ? Number(bracket[2]) : null
    return {
      ip: bracket[1].toLowerCase(),
      port: Number.isInteger(p) && p > 0 && p <= 65535 ? p : null,
    }
  }
  const colon = cleaned.lastIndexOf(':')
  if (colon > 0 && cleaned.indexOf(':') === colon) {
    const host = cleaned.slice(0, colon)
    const p = Number(cleaned.slice(colon + 1))
    if (net.isIP(host) === 4 && Number.isInteger(p) && p > 0 && p <= 65535) {
      return { ip: host.toLowerCase(), port: p }
    }
  }
  return null
}

/** 从源文本中解析候选 IP（支持裸 IP、ip:port、[ipv6]:port、JSON 数组、# 注释）。 */
export function parseCandidatesFromText(text, sourceId) {
  const out = []
  const pushIp = (raw) => {
    const parsed = parseIpToken(raw)
    if (!parsed) return
    out.push({ ip: parsed.ip, port: parsed.port, source: sourceId })
  }

  const trimmed = String(text ?? '').trim()
  if (!trimmed) return out
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed)
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (typeof item === 'string') pushIp(item)
          else if (item && typeof item === 'object' && typeof item.ip === 'string') pushIp(item.ip)
        }
        return out
      }
    } catch {
      /* 不是完整 JSON，继续按行解析 */
    }
  }
  for (const rawLine of trimmed.split(/\r?\n/)) {
    let line = rawLine.trim()
    if (!line || line.startsWith('#') || line.startsWith('//')) continue
    const hash = line.indexOf('#')
    if (hash >= 0) line = line.slice(0, hash).trim()
    if (!line) continue
    // 常见格式：`ip port note` / `ip,port` / `ip:port` / `[ipv6]:port`
    const tokens = line.split(/[\s,;]+/).filter(Boolean)
    if (tokens.length === 0) continue
    const first = tokens[0]
    const direct = parseIpToken(first)
    if (direct) {
      out.push({ ip: direct.ip, port: direct.port, source: sourceId })
    } else if (tokens[1] && /^\d+$/.test(tokens[1]) && net.isIP(first)) {
      pushIp(first)
    }
  }
  return out
}

/** 解析注入的自有探针 JSON（字符串数组 / 对象数组 / {entries: [...]}）。 */
export function parseInjectedProbes(text) {
  const parsed = JSON.parse(text)
  const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.entries) ? parsed.entries : []
  const out = []
  for (const item of list) {
    if (typeof item === 'string') {
      for (const cand of parseCandidatesFromText(item, 'probe')) out.push(cand)
    } else if (item && typeof item === 'object' && typeof item.ip === 'string') {
      const kind = net.isIP(item.ip.trim())
      if (!kind) continue
      out.push({
        ip: item.ip.trim().toLowerCase(),
        port: Number.isInteger(item.port) && item.port > 0 ? item.port : null,
        source: 'probe',
        probeColo: typeof item.colo === 'string' ? item.colo : null,
        probeHealthMs: Number.isFinite(item.healthMs) ? Number(item.healthMs) : null,
      })
    }
  }
  return out
}

/** 读取内置源清单并选出精炼子集；返回 [{id, name, url, mirrors}]。 */
export function loadBuiltinSources(file = DEFAULT_SOURCES, ids = DEFAULT_SOURCE_IDS) {
  const data = JSON.parse(readFileSync(file, 'utf8'))
  if (!Array.isArray(data?.sources)) throw new Error('内置源清单格式非法')
  const wanted = new Set(ids)
  const out = []
  for (const row of data.sources) {
    if (!Array.isArray(row) || row.length < 3) continue
    const [id, name, url, , mirrors] = row
    if (!wanted.has(id)) continue
    out.push({
      id,
      name,
      url,
      mirrors: Array.isArray(mirrors) ? mirrors.filter((m) => typeof m === 'string') : [],
    })
  }
  return out
}

/** 拉取文本（带大小与超时限制）。 */
export async function fetchText(url, timeoutMs = 15000) {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), timeoutMs)
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      redirect: 'follow',
      headers: { 'User-Agent': USER_AGENT, Accept: 'text/plain, application/json, */*' },
    })
    if (!res.ok) throw new Error(`HTTP ${res.status}`)
    const text = await res.text()
    if (text.length > MAX_RESPONSE_BYTES) throw new Error('响应过大')
    return text
  } finally {
    clearTimeout(timer)
  }
}

/** 拉取 Cloudflare 官方 CIDR 列表；失败时回退内置列表。 */
export async function fetchCloudflareCidrs(timeoutMs = 10000) {
  const fallback = cloudflareCidrs()
  try {
    const [v4, v6] = await Promise.all([
      fetchText('https://www.cloudflare.com/ips-v4', timeoutMs),
      fetchText('https://www.cloudflare.com/ips-v6', timeoutMs),
    ])
    const list = [...v4.split(/\s+/), ...v6.split(/\s+/)]
      .map((line) => line.trim())
      .filter((line) => parseCidr(line))
    return list.length > 0 ? list : fallback
  } catch {
    return fallback
  }
}

/** 从源拉取候选并按 IP 聚合来源命中次数。 */
export async function collectCandidates(sources, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetchText
  const injected = options.injected ?? []
  const byIp = new Map()
  const add = (cand) => {
    if (!cand?.ip) return
    const existing = byIp.get(cand.ip) ?? {
      ip: cand.ip,
      port: cand.port,
      sources: new Set(),
      probeColo: cand.probeColo ?? null,
      probeHealthMs: cand.probeHealthMs ?? null,
    }
    if (!existing.port && cand.port) existing.port = cand.port
    if (cand.source) existing.sources.add(cand.source)
    if (cand.probeColo) existing.probeColo = cand.probeColo
    if (cand.probeHealthMs != null) existing.probeHealthMs = cand.probeHealthMs
    byIp.set(cand.ip, existing)
  }
  const tasks = sources.map(async (source) => {
    const urls = [source.url, ...(source.mirrors ?? [])]
    for (const url of urls) {
      try {
        const text = await fetchImpl(url)
        const candidates = parseCandidatesFromText(text, source.id)
        for (const cand of candidates) add(cand)
        return
      } catch {
        /* 尝试镜像 / 下一个源 */
      }
    }
  })
  await Promise.allSettled(tasks)
  for (const cand of injected) add(cand)
  return [...byIp.values()]
}

/** 过滤非公网 / 非 Cloudflare CIDR 的候选，并限制探测数量。 */
export function filterCandidates(candidates, cidrs = cloudflareCidrs(), maxCandidates = 240) {
  const filtered = []
  for (const cand of candidates) {
    if (!isPublicIp(cand.ip)) continue
    if (!isCloudflareIp(cand.ip, cidrs)) continue
    filtered.push(cand)
  }
  filtered.sort((a, b) => b.sources.size - a.sources.size || a.ip.localeCompare(b.ip))
  return filtered.slice(0, maxCandidates)
}

/** 探测单个 IP：TCP → TLS(SNI) → HTTP GET /health → 解析 Colo。 */
export function probeCandidate({ ip, port, host, timeoutMs = 3000, servername }) {
  return new Promise((resolveProbe) => {
    const started = Date.now()
    let tcpMs = null
    let tlsMs = null
    let done = false
    const finish = (result) => {
      if (done) return
      done = true
      try {
        socket?.destroy()
      } catch {
        /* ignore */
      }
      clearTimeout(timer)
      resolveProbe(result)
    }
    const timer = setTimeout(() => finish({ ok: false, reason: 'timeout' }), timeoutMs)
    const socket = net.connect({ host: ip, port })
    socket.once('error', () => finish({ ok: false, reason: 'tcp' }))
    socket.once('connect', () => {
      tcpMs = Date.now() - started
      const tlsStarted = Date.now()
      const tlsSocket = tls.connect({
        socket,
        servername: servername ?? host,
        rejectUnauthorized: true,
        ALPNProtocols: ['http/1.1'],
      })
      tlsSocket.once('error', () => finish({ ok: false, reason: 'tls' }))
      tlsSocket.once('secureConnect', () => {
        tlsMs = Date.now() - tlsStarted
        const httpStarted = Date.now()
        const request =
          `GET /health HTTP/1.1\r\n` +
          `Host: ${host}${port === 443 ? '' : `:${port}`}\r\n` +
          `User-Agent: ${USER_AGENT}\r\n` +
          `Accept: application/json\r\n` +
          `Connection: close\r\n\r\n`
        tlsSocket.write(request)
        let buffer = ''
        tlsSocket.on('data', (chunk) => {
          buffer += chunk.toString('utf8')
          if (buffer.length > MAX_RESPONSE_BYTES) {
            finish({ ok: false, reason: 'oversize' })
          }
        })
        tlsSocket.once('error', () => finish({ ok: false, reason: 'http' }))
        tlsSocket.once('end', () => {
          const httpMs = Date.now() - httpStarted
          try {
            const split = buffer.indexOf('\r\n\r\n')
            const head = split >= 0 ? buffer.slice(0, split) : buffer
            const body = split >= 0 ? buffer.slice(split + 4) : ''
            const statusLine = head.split('\r\n')[0] ?? ''
            const status = Number(statusLine.split(' ')[1] ?? 0)
            if (status !== 200) return finish({ ok: false, reason: `http-${status}` })
            const headers = {}
            for (const line of head.split('\r\n').slice(1)) {
              const idx = line.indexOf(':')
              if (idx > 0) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim()
            }
            const json = JSON.parse(body)
            if (json?.ok !== true || json?.service !== HEALTH_SERVICE) {
              return finish({ ok: false, reason: 'health-payload' })
            }
            const cfRay = headers['cf-ray'] ?? ''
            const coloMatch = /-([A-Za-z]{3})$/.exec(cfRay)
            const colo = coloMatch ? coloMatch[1].toUpperCase() : null
            finish({
              ok: true,
              ip,
              tcpMs,
              tlsMs,
              httpMs,
              healthMs: Date.now() - started,
              colo,
              mode: typeof json.mode === 'string' ? json.mode : null,
            })
          } catch {
            finish({ ok: false, reason: 'parse' })
          }
        })
      })
    })
  })
}

/** 并发探测候选，返回通过验活的条目。 */
export async function probeAll(candidates, options = {}) {
  const host = options.host
  const port = options.port ?? 443
  const timeoutMs = options.timeoutMs ?? 3000
  const concurrency = Math.max(1, options.concurrency ?? 24)
  const probeImpl = options.probeImpl ?? probeCandidate
  const results = []
  let index = 0
  async function worker() {
    while (index < candidates.length) {
      const current = candidates[index++]
      const candPort = current.port ?? port
      let result
      try {
        result = await probeImpl({ ip: current.ip, port: candPort, host, timeoutMs })
      } catch {
        result = { ok: false }
      }
      if (result?.ok) {
        results.push({
          ip: current.ip,
          colo: result.colo ?? current.probeColo ?? null,
          healthMs: result.healthMs ?? current.probeHealthMs ?? null,
          sources: [...current.sources].sort(),
          tcpMs: result.tcpMs ?? null,
          tlsMs: result.tlsMs ?? null,
          httpMs: result.httpMs ?? null,
        })
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, candidates.length) }, () => worker()))
  return results
}

/** 按 Colo 权重 + 源命中频次 + 健康度排序取 Top N。 */
export function rankVerified(verified, top = 25) {
  const scored = verified.map((item) => {
    const colo = item.colo ? String(item.colo).toUpperCase() : null
    const weight = colo ? (COLO_WEIGHTS[colo] ?? 1) : 1
    const sourceHits = Math.min(item.sources?.length ?? 0, 10)
    const health = Number.isFinite(item.healthMs) ? item.healthMs : 9999
    const score = weight * 1000 + sourceHits * 50 - Math.min(health, 5000)
    return { ...item, colo, score }
  })
  scored.sort(
    (a, b) =>
      b.score - a.score ||
      (a.healthMs ?? 9999) - (b.healthMs ?? 9999) ||
      a.ip.localeCompare(b.ip),
  )
  return scored.slice(0, top)
}

/* ------------------------------------------------------------------ */
/* 清单构建 / 安全门禁                                                 */
/* ------------------------------------------------------------------ */

/** 由日期与上一日 seq 计算单调递增序号（YYYYMMDD01 起）。 */
export function computeSeq(nowMs, previousSeq = 0) {
  const d = new Date(nowMs)
  const date =
    `${d.getUTCFullYear()}` +
    `${String(d.getUTCMonth() + 1).padStart(2, '0')}` +
    `${String(d.getUTCDate()).padStart(2, '0')}`
  const base = Number(`${date}01`)
  return Math.max(base, Number(previousSeq ?? 0) + 1)
}

/** 读取上一日清单的 seq（不存在 / 损坏时为 0）。 */
export function readPreviousSeq(file) {
  if (!file || !existsSync(file)) return 0
  try {
    const data = JSON.parse(readFileSync(file, 'utf8'))
    return Number.isInteger(data?.seq) ? data.seq : 0
  } catch {
    return 0
  }
}

/**
 * 构建并签名清单；通过验活数量低于 `minHealthy` 时抛出（调用方不得写文件）。
 */
export function buildOfficialManifest({
  verified,
  host,
  port = 443,
  nowMs = Date.now(),
  previousSeq = 0,
  top = 25,
  minHealthy = 5,
  privateKey,
  expiresAtMs,
}) {
  if (!host) throw new Error('缺少官方边缘域名（MHOP_OFFICIAL_EDGE_HOST）')
  if (!privateKey) throw new Error('缺少官方清单签名私钥')
  if (!Array.isArray(verified) || verified.length < minHealthy) {
    throw new Error(
      `通过验活的 IP 不足 ${minHealthy} 个（实际 ${verified?.length ?? 0}），中止覆盖，保留上一日有效清单`,
    )
  }
  const ranked = rankVerified(verified, top)
  const entries = ranked.map((item) => ({
    ip: item.ip,
    colo: item.colo ?? null,
    region: regionForColo(item.colo),
    healthMs: Number.isFinite(item.healthMs) ? Math.round(item.healthMs) : null,
    sources: item.sources ?? [],
  }))
  const generatedAtMs = nowMs
  const manifest = {
    schemaVersion: SCHEMA_VERSION,
    seq: computeSeq(nowMs, previousSeq),
    generatedAtMs,
    expiresAtMs: expiresAtMs ?? nowMs + MANIFEST_TTL_MS,
    port,
    entries,
  }
  return signManifest(manifest, privateKey)
}

/** 写输出文件（原子替换：tmp + rename）。 */
export function writeManifest(outFile, manifest) {
  const dir = dirname(resolve(outFile))
  mkdirSync(dir, { recursive: true })
  const tmp = `${outFile}.tmp`
  writeFileSync(tmp, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  try {
    renameSync(tmp, outFile)
  } catch {
    // Windows 上 rename 覆盖已存在文件可能失败：先删目标再 rename。
    if (existsSync(outFile)) unlinkSync(outFile)
    renameSync(tmp, outFile)
  }
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

function parseArgs(argv) {
  const args = {
    out: 'official-edge-ips.json',
    previous: null,
    sources: DEFAULT_SOURCES,
    probes: null,
    cfCidrs: null,
    port: 443,
    top: 25,
    minHealthy: 5,
    timeoutMs: 3000,
    concurrency: 24,
    maxCandidates: 240,
    now: null,
    cfFetch: true,
  }
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    const next = () => argv[++i]
    switch (arg) {
      case '--out':
        args.out = next()
        break
      case '--previous':
        args.previous = next()
        break
      case '--sources':
        args.sources = next()
        break
      case '--probes':
        args.probes = next()
        break
      case '--cf-cidrs':
        args.cfCidrs = next()
        break
      case '--port':
        args.port = Number(next())
        break
      case '--top':
        args.top = Number(next())
        break
      case '--min-healthy':
        args.minHealthy = Number(next())
        break
      case '--timeout-ms':
        args.timeoutMs = Number(next())
        break
      case '--concurrency':
        args.concurrency = Number(next())
        break
      case '--max-candidates':
        args.maxCandidates = Number(next())
        break
      case '--now':
        args.now = Number(next())
        break
      case '--no-cf-fetch':
        args.cfFetch = false
        break
      default:
        if (arg.startsWith('--')) throw new Error(`未知参数：${arg}`)
    }
  }
  return args
}

function readCfCidrsFile(file) {
  const text = readFileSync(file, 'utf8').trim()
  try {
    const data = JSON.parse(text)
    if (Array.isArray(data)) return data
    if (Array.isArray(data?.ipv4) || Array.isArray(data?.ipv6)) {
      return [...(data.ipv4 ?? []), ...(data.ipv6 ?? [])]
    }
  } catch {
    /* 逐行格式 */
  }
  return text.split(/\r?\n/).map((line) => line.trim()).filter((line) => parseCidr(line))
}

/** 主流程（可注入 fetchImpl / probeImpl 供测试）。 */
export async function runBuild(options = {}) {
  const host = options.host ?? process.env.MHOP_OFFICIAL_EDGE_HOST
  if (!host) throw new Error('缺少官方边缘域名（MHOP_OFFICIAL_EDGE_HOST）')
  const rawKey = options.signKey ?? process.env.MHOP_OFFICIAL_EDGE_SIGN_KEY
  const privateKey = parseSignKey(rawKey)
  const nowMs = options.nowMs ?? Date.now()
  const previousSeq = options.previousSeq ?? readPreviousSeq(options.previous)
  const port = options.port ?? 443

  const sources = loadBuiltinSources(options.sources ?? DEFAULT_SOURCES, options.sourceIds ?? DEFAULT_SOURCE_IDS)
  const injected = options.probes
    ? parseInjectedProbes(readFileSync(options.probes, 'utf8'))
    : []
  const candidates = await collectCandidates(sources, {
    fetchImpl: options.fetchImpl,
    injected,
  })
  const cidrs = options.cfCidrs
    ? readCfCidrsFile(options.cfCidrs)
    : options.cfFetch === false
      ? cloudflareCidrs()
      : await fetchCloudflareCidrs()
  const filtered = filterCandidates(candidates, cidrs, options.maxCandidates ?? 240)
  if (options.log) options.log(`[official-edge-ips] 候选 ${candidates.length}，过滤后 ${filtered.length}`)
  const verified = await probeAll(filtered, {
    host,
    port,
    timeoutMs: options.timeoutMs ?? 3000,
    concurrency: options.concurrency ?? 24,
    probeImpl: options.probeImpl,
  })
  const manifest = buildOfficialManifest({
    verified,
    host,
    port,
    nowMs,
    previousSeq,
    top: options.top ?? 25,
    minHealthy: options.minHealthy ?? 5,
    privateKey,
  })
  return { manifest, verified, filtered, candidates }
}

async function main() {
  const args = parseArgs(process.argv.slice(2))
  const host = process.env.MHOP_OFFICIAL_EDGE_HOST
  const rawKey = process.env.MHOP_OFFICIAL_EDGE_SIGN_KEY
  const log = (line) => console.log(redactText(line, host, [rawKey]))
  try {
    const { manifest, verified, filtered, candidates } = await runBuild({
      host,
      signKey: rawKey,
      previous: args.previous,
      sources: args.sources,
      probes: args.probes,
      cfCidrs: args.cfCidrs,
      port: args.port,
      top: args.top,
      minHealthy: args.minHealthy,
      timeoutMs: args.timeoutMs,
      concurrency: args.concurrency,
      maxCandidates: args.maxCandidates,
      nowMs: args.now ?? undefined,
      cfFetch: args.cfFetch,
      log,
    })
    // 安全门禁已在 buildOfficialManifest 内：< minHealthy 时抛错，不会执行到这里。
    writeManifest(args.out, manifest)
    log(
      `[official-edge-ips] 候选 ${candidates.length}，过滤后 ${filtered.length}，验活通过 ${verified.length}，` +
        `入选 ${manifest.entries.length}，seq=${manifest.seq}，已写入 ${args.out}`,
    )
  } catch (error) {
    console.error(redactText(`[official-edge-ips] 失败：${error?.message ?? error}`, host, [rawKey]))
    process.exitCode = 1
  }
}

const isDirect =
  process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href
if (isDirect) {
  await main()
}
