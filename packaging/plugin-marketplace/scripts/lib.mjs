import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import zlib from 'node:zlib';

export const CATEGORIES = [
  'productivity',
  'file-transfer',
  'remote-access',
  'networking',
  'developer-tools',
  'media',
  'security',
  'other',
];
export const RUNTIMES = ['declarative', 'wasm-component', 'native-companion', 'external-service'];
export const PLATFORMS = ['windows', 'linux', 'macos', 'android'];
export const DEFAULT_REGISTRY = 'https://registry.npmjs.org';
export const MAX_TARBALL_BYTES = 64 * 1024 * 1024;

export function marketplaceRoot() {
  return path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')), '..');
}

export function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || line[i - 1] === ' ')) {
      return line.slice(0, i);
    }
  }
  return line;
}

export function unquote(raw, lineNo) {
  const value = raw.trim();
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    try {
      return JSON.parse(value);
    } catch (error) {
      throw new Error(`line ${lineNo}: invalid double-quoted string (${error.message})`);
    }
  }
  if (value.length >= 2 && value.startsWith("'") && value.endsWith("'")) {
    return value.slice(1, -1).replaceAll("''", "'");
  }
  if (value.includes('"') || value.includes("'")) {
    throw new Error(`line ${lineNo}: unmatched quote in ${value}`);
  }
  return value;
}

export function parseFlowList(raw, lineNo) {
  const value = raw.trim();
  if (!value.startsWith('[') || !value.endsWith(']')) {
    throw new Error(`line ${lineNo}: list must use [a, b] syntax`);
  }
  const inner = value.slice(1, -1).trim();
  if (!inner) return [];
  const out = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  for (const ch of inner) {
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
      current += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      current += ch;
    } else if (ch === ',' && !inSingle && !inDouble) {
      out.push(unquote(current, lineNo));
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) out.push(unquote(current, lineNo));
  return out;
}

/**
 * Parse the controlled YAML subset used by marketplace entries.
 * Supported: top-level scalars, nested maps, flow lists, block lists, comments.
 */
export function parseEntryYaml(text) {
  const scalar = new Map();
  const name = new Map();
  const description = new Map();
  let platforms = [];
  let tags = [];
  let section = '';
  let subsection = '';
  let listKey = '';
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const raw = lines[i].replace(/\s+$/, '');
    if (!raw.trim() || raw.trimStart().startsWith('#')) continue;
    const indent = raw.length - raw.trimStart().length;
    const content = stripYamlComment(raw.trimStart()).trim();
    if (!content) continue;
    if (content.startsWith('- ')) {
      const item = unquote(content.slice(2), lineNo);
      if (listKey === 'platforms') platforms.push(item);
      else if (listKey === 'tags') tags.push(item);
      else throw new Error(`line ${lineNo}: unexpected list item`);
      continue;
    }
    listKey = '';
    const colon = content.indexOf(':');
    if (colon < 0) throw new Error(`line ${lineNo}: missing colon`);
    const key = content.slice(0, colon).trim();
    const rest = content.slice(colon + 1).trim();
    if (indent === 0) {
      subsection = '';
      if (['name', 'description', 'source'].includes(key)) {
        if (rest) throw new Error(`line ${lineNo}: ${key} must be a nested map`);
        section = key;
      } else if (key === 'platforms' || key === 'tags') {
        section = '';
        if (rest) {
          const values = parseFlowList(rest, lineNo);
          if (key === 'platforms') platforms = values;
          else tags = values;
        } else {
          listKey = key;
        }
      } else {
        section = '';
        scalar.set(key, unquote(rest, lineNo));
      }
    } else if (indent === 2) {
      if (section === 'name') name.set(key, unquote(rest, lineNo));
      else if (section === 'description') description.set(key, unquote(rest, lineNo));
      else if (section === 'source') {
        if (key !== 'npm' && key !== 'bundle') throw new Error(`line ${lineNo}: unknown source field ${key}`);
        if (rest) throw new Error(`line ${lineNo}: source.${key} must be a nested map`);
        subsection = key;
      } else {
        throw new Error(`line ${lineNo}: unexpected nested field ${key}`);
      }
    } else {
      if (section === 'source' && subsection === 'npm' && key === 'package') {
        scalar.set('source.npm.package', unquote(rest, lineNo));
      } else if (section === 'source' && subsection === 'bundle' && key === 'url') {
        scalar.set('source.bundle.url', unquote(rest, lineNo));
      } else if (section === 'source' && subsection === 'bundle' && key === 'sha256') {
        scalar.set('source.bundle.sha256', unquote(rest, lineNo));
      } else {
        throw new Error(`line ${lineNo}: unknown deep field ${key}`);
      }
    }
  }
  const required = (key) => {
    const value = scalar.get(key);
    if (!value || !value.trim()) throw new Error(`missing required field ${key}`);
    return value;
  };
  const localized = (map, label) => {
    if (!map.get('en')) throw new Error(`missing ${label}.en`);
    if (!map.get('zh-CN')) throw new Error(`missing ${label}.zh-CN`);
    return { en: map.get('en'), 'zh-CN': map.get('zh-CN') };
  };
  const npmPackage = scalar.get('source.npm.package');
  const bundleUrl = scalar.get('source.bundle.url');
  const bundleSha = scalar.get('source.bundle.sha256');
  let source;
  if (npmPackage && !bundleUrl && !bundleSha) source = { npm: { package: npmPackage } };
  else if (!npmPackage && bundleUrl && bundleSha) source = { bundle: { url: bundleUrl, sha256: bundleSha } };
  else if (npmPackage) throw new Error('source may declare only one of npm or bundle');
  else if (!npmPackage && !bundleUrl && !bundleSha) throw new Error('missing source.npm.package or source.bundle');
  else throw new Error('source.bundle requires both url and sha256');

  let official = false;
  if (scalar.has('official')) {
    if (scalar.get('official') === 'true') official = true;
    else if (scalar.get('official') === 'false') official = false;
    else throw new Error('official must be true or false');
  }
  const entry = {
    id: required('id'),
    slug: required('slug'),
    name: localized(name, 'name'),
    description: localized(description, 'description'),
    version: required('version'),
    category: required('category'),
    runtime: required('runtime'),
    platforms,
    tags,
    license: required('license'),
    publisher: required('publisher'),
    homepage: scalar.get('homepage') || '',
    repository: scalar.get('repository') || '',
    official,
    source,
  };
  const keyId = scalar.get('signatureKeyId');
  if (keyId) entry.signatureKeyId = keyId;
  return entry;
}

export function validateEntry(entry, fileLabel = '') {
  const where = fileLabel ? `${fileLabel}: ` : '';
  const fail = (message) => {
    throw new Error(`${where}${message}`);
  };
  if (
    typeof entry.id !== 'string' ||
    !/^[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+$/.test(entry.id) ||
    entry.id.length > 160
  ) {
    fail('id must be a lowercase reverse-domain identifier');
  }
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(entry.slug) || entry.slug.length > 64) {
    fail('slug must be lowercase kebab-case');
  }
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(entry.version)) {
    fail('version must be exact semver');
  }
  if (!CATEGORIES.includes(entry.category)) fail(`unknown category ${entry.category}`);
  if (!RUNTIMES.includes(entry.runtime)) fail(`unknown runtime ${entry.runtime}`);
  if (!Array.isArray(entry.platforms) || entry.platforms.length === 0) fail('platforms must not be empty');
  if (new Set(entry.platforms).size !== entry.platforms.length) fail('platforms contains duplicates');
  for (const platform of entry.platforms) {
    if (!PLATFORMS.includes(platform)) fail(`unknown platform ${platform}`);
  }
  if (!Array.isArray(entry.tags) || entry.tags.length > 12) fail('tags must be an array of at most 12 items');
  if (new Set(entry.tags).size !== entry.tags.length) fail('tags contains duplicates');
  for (const tag of entry.tags) {
    if (!/^[a-z0-9][a-z0-9_-]{0,31}$/.test(tag)) fail(`invalid tag ${tag}`);
  }
  for (const [label, value] of [
    ['name.en', entry.name.en],
    ['name.zh-CN', entry.name['zh-CN']],
    ['description.en', entry.description.en],
    ['description.zh-CN', entry.description['zh-CN']],
  ]) {
    if (!value || !value.trim()) fail(`${label} must not be empty`);
    if (value.length > (label.startsWith('name') ? 80 : 600)) fail(`${label} is too long`);
  }
  if (!entry.license || entry.license.length > 32) fail('license is required (<=32 chars)');
  if (!entry.publisher || entry.publisher.length > 80) fail('publisher is required (<=80 chars)');
  for (const key of ['homepage', 'repository']) {
    const value = entry[key];
    if (value && !/^https:\/\/[^\s]+$/.test(value)) fail(`${key} must be an https URL`);
  }
  if (typeof entry.official !== 'boolean') fail('official must be boolean');
  if (entry.official && !entry.signatureKeyId) fail('official entries require signatureKeyId');
  if (entry.signatureKeyId && !/^[0-9A-Fa-f]{16}$/.test(entry.signatureKeyId)) {
    fail('signatureKeyId must be 16 hex characters');
  }
  if ('npm' in entry.source) {
    const pkg = entry.source.npm.package;
    if (typeof pkg !== 'string' || pkg.length > 214) fail('source.npm.package is invalid');
    const scoped = pkg.startsWith('@')
      ? /^@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*$/.test(pkg)
      : /^[a-z0-9][a-z0-9._-]*$/.test(pkg);
    if (!scoped || pkg.includes('..')) fail(`source.npm.package is invalid: ${pkg}`);
    if (entry.official && !pkg.startsWith('@mobihop/')) fail('official npm package must use the @mobihop/ scope');
  } else if ('bundle' in entry.source) {
    const { url, sha256 } = entry.source.bundle;
    if (!/^https:\/\/[^\s]+$/.test(url || '')) fail('source.bundle.url must be an https URL');
    if (!/^[0-9a-f]{64}$/.test(sha256 || '')) fail('source.bundle.sha256 must be 64 lowercase hex characters');
  } else {
    fail('source must declare npm or bundle');
  }
  // Reject unknown top-level fields so typos fail loudly.
  const known = new Set([
    'id', 'slug', 'name', 'description', 'version', 'category', 'runtime',
    'platforms', 'tags', 'license', 'publisher', 'homepage', 'repository',
    'official', 'signatureKeyId', 'source',
  ]);
  for (const key of Object.keys(entry)) {
    if (!known.has(key)) fail(`unknown field ${key}`);
  }
}

export function loadEntries(dir, fileList = null) {
  const files = fileList
    ? fileList
    : fs
        .readdirSync(dir, { withFileTypes: true })
        .filter((entry) => entry.isFile() && /\.(ya?ml)$/.test(entry.name))
        .map((entry) => path.join(dir, entry.name))
        .sort();
  const entries = [];
  const errors = [];
  const seenIds = new Map();
  const seenSlugs = new Map();
  for (const file of files) {
    const label = path.basename(file);
    try {
      const text = fs.readFileSync(file, 'utf8');
      const entry = parseEntryYaml(text);
      validateEntry(entry, label);
      if (!/\.ya?ml$/.test(label)) throw new Error(`${label}: file must be .yml or .yaml`);
      const base = label.replace(/\.ya?ml$/, '');
      if (base !== entry.slug) throw new Error(`${label}: filename must match slug (${entry.slug}.yml)`);
      if (seenIds.has(entry.id)) throw new Error(`${label}: duplicate id ${entry.id} (also ${seenIds.get(entry.id)})`);
      if (seenSlugs.has(entry.slug)) {
        throw new Error(`${label}: duplicate slug ${entry.slug} (also ${seenSlugs.get(entry.slug)})`);
      }
      seenIds.set(entry.id, label);
      seenSlugs.set(entry.slug, label);
      entries.push({ entry, file });
    } catch (error) {
      errors.push(`${label}: ${error.message}`);
    }
  }
  entries.sort((a, b) => a.entry.id.localeCompare(b.entry.id));
  return { entries, errors };
}

export function renderIndex(entries) {
  const plugins = entries.map(({ entry }) => {
    const item = {
      id: entry.id,
      name: entry.name.en,
      version: entry.version,
      description: entry.description.en,
      publisher: entry.publisher,
      homepage: entry.homepage,
      permissions: [],
      packageUrl: '',
      packageSha256: '',
      minMobihopVersion: '',
      category: entry.category,
      runtime: entry.runtime,
      platforms: entry.platforms,
      tags: entry.tags,
      descriptionI18n: {
        en: entry.description.en,
        'zh-CN': entry.description['zh-CN'],
      },
      official: entry.official,
    };
    if (entry.signatureKeyId) item.signatureKeyId = entry.signatureKeyId;
    if ('npm' in entry.source) item.npm = { package: entry.source.npm.package };
    if ('bundle' in entry.source) {
      item.packageUrl = entry.source.bundle.url;
      item.packageSha256 = entry.source.bundle.sha256;
    }
    return item;
  });
  return `${JSON.stringify({ schemaVersion: 2, name: 'MobiHop Plugins', plugins }, null, 2)}\n`;
}

export function renderReadmes(entries) {
  const headerEn =
    '# MobiHop Plugin Marketplace\n\n' +
    '> Generated file — do not edit by hand. Change `data/plugins/*.yml` and run `npm run build`.\n\n' +
    'Submit plugins via YAML-only pull requests. Every package is installed only after Ed25519 signature verification against the local trust store; unsigned remote/npm plugins are rejected.\n\n';
  const headerZh =
    '# MobiHop 插件市场\n\n' +
    '> 自动生成文件，请勿手工修改。修改 `data/plugins/*.yml` 后运行 `npm run build`。\n\n' +
    '插件通过仅修改 YAML 的 Pull Request 提交。所有发布包必须通过 Ed25519 签名并在本机可信公钥库中验签；未签名的远程/npm 插件会被拒绝安装。\n\n';

  const rowEn = ({ entry }) => {
    const source = 'npm' in entry.source ? `npm:${entry.source.npm.package}` : 'static bundle';
    return `| [${entry.name.en}](${entry.homepage || '#'}) | \`${entry.id}\` | ${entry.version} | ${entry.category} | ${entry.runtime} | ${entry.platforms.join(', ')} | ${entry.official ? 'Official' : 'Community'} | ${source} |`;
  };
  const rowZh = ({ entry }) => {
    const source = 'npm' in entry.source ? `npm:${entry.source.npm.package}` : '静态 bundle';
    return `| [${entry.name['zh-CN']}](${entry.homepage || '#'}) | \`${entry.id}\` | ${entry.version} | ${entry.category} | ${entry.runtime} | ${entry.platforms.join(', ')} | ${entry.official ? '官方' : '社区'} | ${source} |`;
  };
  const tableEn =
    '| Plugin | ID | Version | Category | Runtime | Platforms | Publisher | Source |\n' +
    '| --- | --- | --- | --- | --- | --- | --- | --- |\n' +
    entries.map(rowEn).join('\n') +
    '\n\n## Install\n\n' +
    '```bash\n' +
    '# Search the official index\n' +
    'mobihop plugin search file\n\n' +
    '# Install a signed npm package (requires trust in the signing key)\n' +
    'mobihop plugin trust add official-plugin-sign.pub --name official-plugin-sign\n' +
    'mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --yes\n' +
    '```\n\n' +
    'See [CONTRIBUTING.md](CONTRIBUTING.md) for submission rules and `index.json` for the machine-readable catalog.\n';
  const tableZh =
    '| 插件 | ID | 版本 | 分类 | 运行时 | 平台 | 发布者 | 来源 |\n' +
    '| --- | --- | --- | --- | --- | --- | --- | --- |\n' +
    entries.map(rowZh).join('\n') +
    '\n\n## 安装\n\n' +
    '```bash\n' +
    '# 搜索官方索引\n' +
    'mobihop plugin search 文件\n\n' +
    '# 安装已签名的 npm 包（需先信任官方签名公钥）\n' +
    'mobihop plugin trust add official-plugin-sign.pub --name official-plugin-sign\n' +
    'mobihop plugin install npm:@mobihop/plugin-file-transfer@0.6.2 --yes\n' +
    '```\n\n' +
    '提交规范见 [CONTRIBUTING.zh-CN.md](CONTRIBUTING.zh-CN.md)，机器可读索引见 `index.json`。\n';
  return { en: headerEn + tableEn, zh: headerZh + tableZh };
}

export function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

export function sha512Sri(bytes) {
  return `sha512-${crypto.createHash('sha512').update(bytes).digest('base64')}`;
}

export function verifyIntegrity(bytes, integrity) {
  const candidates = String(integrity || '')
    .split(/\s+/)
    .filter(Boolean)
    .map((token) => token.split('-'))
    .filter(([algorithm]) => algorithm === 'sha512');
  if (candidates.length === 0) throw new Error('dist.integrity has no sha512 entry');
  const actual = crypto.createHash('sha512').update(bytes).digest();
  const matched = candidates.some(([, b64]) => {
    const expected = Buffer.from(String(b64).split('?')[0], 'base64');
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  });
  if (!matched) throw new Error('tarball failed sha512 SRI verification');
}

/** Minimal tar reader for npm tarballs (ustar + GNU longname + PAX path). */
export function extractTar(tarBytes) {
  const files = new Map();
  let pos = 0;
  let longName = null;
  let paxPath = null;
  while (pos + 512 <= tarBytes.length) {
    const header = tarBytes.subarray(pos, pos + 512);
    if (header.every((byte) => byte === 0)) break;
    const field = (start, length) => header.subarray(start, start + length).toString('utf8').replace(/\0.*$/s, '');
    const name = field(0, 100);
    const prefix = field(345, 155);
    const size = parseInt(field(124, 12).trim() || '0', 8);
    const type = String.fromCharCode(header[156] || 48);
    const dataStart = pos + 512;
    const dataEnd = dataStart + size;
    if (dataEnd > tarBytes.length) throw new Error('truncated tar entry');
    const data = tarBytes.subarray(dataStart, dataEnd);
    pos = dataStart + Math.ceil(size / 512) * 512;
    if (type === 'L') {
      longName = data.toString('utf8').replace(/\0.*$/s, '');
      continue;
    }
    if (type === 'x') {
      const match = data.toString('utf8').match(/\d+ path=([^\n]+)/);
      if (match) paxPath = match[1];
      continue;
    }
    if (type !== '0' && type !== '\0') {
      if (type !== '5') throw new Error(`unsupported tar entry type ${JSON.stringify(type)}`);
      continue;
    }
    const fullName = (paxPath || longName || (prefix ? `${prefix}/${name}` : name)).replace(/^\.\//, '');
    paxPath = null;
    longName = null;
    if (fullName.startsWith('package/')) files.set(fullName.slice('package/'.length), Buffer.from(data));
  }
  return files;
}

export function parseManifestMetadata(text) {
  const grab = (key) => {
    const match = text.match(new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, 'm'));
    return match ? match[1] : '';
  };
  const pubMatch = text.match(/^public_key\s*=\s*"([^"]+)"/m);
  let signatureKeyId = '';
  if (pubMatch) {
    try {
      const raw = Buffer.from(pubMatch[1], 'base64');
      // minisign public key record: 2-byte algorithm marker + 8-byte key id.
      signatureKeyId = raw.subarray(2, 10).toString('hex').toUpperCase();
    } catch {
      signatureKeyId = '';
    }
  }
  return {
    id: grab('id'),
    version: grab('version'),
    signatureKeyId,
  };
}

export function npmPackageUrl(registry, pkg) {
  const encoded = pkg.startsWith('@') ? pkg.replace('/', '%2f') : pkg;
  return `${registry.replace(/\/+$/, '')}/${encoded}`;
}

export async function fetchLimited(url, limit) {
  const response = await fetch(url, {
    redirect: 'follow',
    signal: AbortSignal.timeout(45000),
    headers: { 'user-agent': 'mobihop-marketplace-validator' },
  });
  if (!response.ok) throw new Error(`GET ${url} returned HTTP ${response.status}`);
  const length = Number(response.headers.get('content-length') || 0);
  if (length > limit) throw new Error(`${url} exceeds ${limit} bytes`);
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > limit) throw new Error(`${url} exceeds ${limit} bytes`);
  return bytes;
}

export async function verifyNpmEntry(entry, registry = DEFAULT_REGISTRY) {
  const pkg = entry.source.npm.package;
  const packumentBytes = await fetchLimited(npmPackageUrl(registry, pkg), 8 * 1024 * 1024);
  const packument = JSON.parse(packumentBytes.toString('utf8'));
  const version = packument.versions?.[entry.version];
  if (!version) throw new Error(`npm package ${pkg} has no version ${entry.version}`);
  const integrity = version.dist?.integrity || '';
  if (!integrity.includes('sha512-')) throw new Error(`npm package ${pkg}@${entry.version} has no sha512 integrity`);
  const tarballUrl = version.dist?.tarball || '';
  if (!/^https:\/\//.test(tarballUrl)) throw new Error(`npm tarball URL must be https: ${tarballUrl}`);
  const tgz = await fetchLimited(tarballUrl, MAX_TARBALL_BYTES);
  verifyIntegrity(tgz, integrity);
  const files = extractTar(zlib.gunzipSync(tgz));
  let root = '';
  if (files.has('package.json')) {
    try {
      const pkgJson = JSON.parse(files.get('package.json').toString('utf8'));
      root = pkgJson?.mobihop?.pluginRoot || '';
    } catch (error) {
      throw new Error(`invalid package.json: ${error.message}`);
    }
  }
  const manifestPath = root ? `${root.replace(/^\/+|\/+$/g, '')}/mhop-plugin.toml` : 'mhop-plugin.toml';
  const manifestBytes = files.get(manifestPath);
  if (!manifestBytes) throw new Error(`npm package ${pkg}@${entry.version} does not contain ${manifestPath}`);
  const manifest = parseManifestMetadata(manifestBytes.toString('utf8'));
  if (manifest.id !== entry.id) throw new Error(`Manifest id ${manifest.id} != entry id ${entry.id}`);
  if (manifest.version !== entry.version) throw new Error(`Manifest version ${manifest.version} != entry ${entry.version}`);
  if (entry.signatureKeyId && manifest.signatureKeyId !== entry.signatureKeyId.toUpperCase()) {
    throw new Error(`Manifest signature key ${manifest.signatureKeyId || '(unsigned)'} != ${entry.signatureKeyId}`);
  }
  return { source: `npm:${pkg}@${entry.version}`, integrity };
}

export async function verifyBundleEntry(entry) {
  const { url, sha256 } = entry.source.bundle;
  const bytes = await fetchLimited(url, 96 * 1024 * 1024);
  const actual = sha256Hex(bytes);
  if (actual !== sha256) throw new Error(`bundle sha256 mismatch (expected ${sha256}, actual ${actual})`);
  const bundle = JSON.parse(bytes.toString('utf8'));
  if (bundle.id !== entry.id || bundle.version !== entry.version) {
    throw new Error(`bundle identity ${bundle.id}@${bundle.version} != ${entry.id}@${entry.version}`);
  }
  const manifestFile = (bundle.files || []).find((file) => file.path === 'mhop-plugin.toml');
  if (!manifestFile) throw new Error('bundle is missing mhop-plugin.toml');
  const manifestBytes = Buffer.from(manifestFile.contentBase64, 'base64');
  if (sha256Hex(manifestBytes) !== manifestFile.sha256) throw new Error('bundle manifest sha256 mismatch');
  const manifest = parseManifestMetadata(manifestBytes.toString('utf8'));
  if (manifest.id !== entry.id || manifest.version !== entry.version) {
    throw new Error(`Manifest identity ${manifest.id}@${manifest.version} != ${entry.id}@${entry.version}`);
  }
  if (entry.signatureKeyId && manifest.signatureKeyId !== entry.signatureKeyId.toUpperCase()) {
    throw new Error(`Manifest signature key ${manifest.signatureKeyId || '(unsigned)'} != ${entry.signatureKeyId}`);
  }
  return { source: 'bundle', sha256 };
}

export function listYamlFiles(target) {
  const stat = fs.statSync(target);
  if (stat.isFile()) return [target];
  return fs
    .readdirSync(target)
    .filter((name) => /\.ya?ml$/.test(name))
    .map((name) => path.join(target, name))
    .sort();
}