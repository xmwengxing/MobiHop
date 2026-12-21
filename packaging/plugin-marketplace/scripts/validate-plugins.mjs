#!/usr/bin/env node
// Validate marketplace YAML entries.
// Default: structural validation only (offline). --remote also checks npm/bundle
// sources and manifest identity/signature key id against the published package.
import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_REGISTRY,
  loadEntries,
  listYamlFiles,
  marketplaceRoot,
  verifyBundleEntry,
  verifyNpmEntry,
} from './lib.mjs';

const args = process.argv.slice(2);
let remote = false;
let json = false;
let registry = process.env.MHOP_NPM_REGISTRY || DEFAULT_REGISTRY;
let root = marketplaceRoot();
const files = [];
for (let i = 0; i < args.length; i += 1) {
  const arg = args[i];
  if (arg === '--remote') remote = true;
  else if (arg === '--offline') remote = false;
  else if (arg === '--json') json = true;
  else if (arg === '--registry') registry = args[++i] || registry;
  else if (arg === '--root') root = path.resolve(args[++i] || '.');
  else if (arg === '--help' || arg === '-h') {
    console.log('Usage: validate-plugins.mjs [--remote] [--registry URL] [--json] [files...]');
    process.exit(0);
  } else {
    files.push(path.resolve(arg));
  }
}
const targets = files.length > 0 ? files : [path.join(root, 'data', 'plugins')];
const yamlFiles = targets.flatMap((target) => listYamlFiles(target));
const { entries, errors } = loadEntries(path.dirname(yamlFiles[0] || root), yamlFiles);

if (remote) {
  for (const { entry, file } of entries) {
    try {
      if ('npm' in entry.source) await verifyNpmEntry(entry, registry);
      else await verifyBundleEntry(entry);
    } catch (error) {
      errors.push(`${path.basename(file)}: remote check failed: ${error.message}`);
    }
  }
}

if (json) {
  console.log(JSON.stringify({ ok: errors.length === 0, checked: entries.length, errors }, null, 2));
} else if (errors.length === 0) {
  console.log(`validate-plugins: OK (${entries.length} entries, ${remote ? 'remote' : 'offline'})`);
} else {
  for (const error of errors) console.error(`ERROR: ${error}`);
}
if (errors.length > 0) process.exit(1);