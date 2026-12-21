#!/usr/bin/env node
// Marketplace health check: generated files freshness + optional remote source probes.
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_REGISTRY,
  loadEntries,
  marketplaceRoot,
  renderIndex,
  renderReadmes,
  verifyBundleEntry,
  verifyNpmEntry,
} from './lib.mjs';

const args = process.argv.slice(2);
let remote = false;
let strict = false;
let json = false;
let registry = process.env.MHOP_NPM_REGISTRY || DEFAULT_REGISTRY;
let root = marketplaceRoot();
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--remote') remote = true;
  else if (args[i] === '--strict') strict = true;
  else if (args[i] === '--json') json = true;
  else if (args[i] === '--registry') registry = args[++i] || registry;
  else if (args[i] === '--root') root = path.resolve(args[++i] || '.');
  else if (args[i] === '--help' || args[i] === '-h') {
    console.log('Usage: check-health.mjs [--remote] [--strict] [--json] [--registry URL]');
    process.exit(0);
  } else {
    console.error(`unknown option: ${args[i]}`);
    process.exit(2);
  }
}
const results = [];
const add = (name, ok, detail = '') => results.push({ name, ok, detail });
const pluginsDir = path.join(root, 'data', 'plugins');
const { entries, errors } = loadEntries(pluginsDir);
add('schema', errors.length === 0, errors.join('; '));
add('entry-count', entries.length > 0, `${entries.length} entries`);

const expected = new Map([
  ['index.json', renderIndex(entries)],
  ['README.md', renderReadmes(entries).en],
  ['README.zh-CN.md', renderReadmes(entries).zh],
]);
for (const [name, content] of expected) {
  const file = path.join(root, name);
  const current = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
  add(`generated:${name}`, current === content, current === content ? '' : 'stale; run npm run build');
}

if (remote) {
  for (const { entry, file } of entries) {
    try {
      const info =
        'npm' in entry.source
          ? await verifyNpmEntry(entry, registry)
          : await verifyBundleEntry(entry);
      add(`remote:${entry.id}`, true, info.source);
    } catch (error) {
      add(`remote:${entry.id}`, false, error.message);
    }
  }
}

const failed = results.filter((item) => !item.ok);
if (json) {
  console.log(JSON.stringify({ ok: failed.length === 0, remote, results }, null, 2));
} else {
  for (const item of results) {
    console.log(`${item.ok ? 'OK  ' : 'FAIL'} ${item.name}${item.detail ? ` — ${item.detail}` : ''}`);
  }
}
if (failed.length > 0 && (strict || !remote)) process.exit(1);