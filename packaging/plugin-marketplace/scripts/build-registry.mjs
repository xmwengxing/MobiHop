#!/usr/bin/env node
// Generate index.json + README.md + README.zh-CN.md from data/plugins/*.yml.
// --check verifies generated files are up to date without writing them.
import fs from 'node:fs';
import path from 'node:path';
import { loadEntries, marketplaceRoot, renderIndex, renderReadmes } from './lib.mjs';

const args = process.argv.slice(2);
let check = false;
let root = marketplaceRoot();
let outDir = null;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--check') check = true;
  else if (args[i] === '--root') root = path.resolve(args[++i] || '.');
  else if (args[i] === '--out-dir') outDir = path.resolve(args[++i] || '.');
  else if (args[i] === '--help' || args[i] === '-h') {
    console.log('Usage: build-registry.mjs [--check] [--root DIR] [--out-dir DIR]');
    process.exit(0);
  } else {
    console.error(`unknown option: ${args[i]}`);
    process.exit(2);
  }
}
const pluginsDir = path.join(root, 'data', 'plugins');
if (!fs.existsSync(pluginsDir)) {
  console.error(`missing ${pluginsDir}`);
  process.exit(1);
}
const { entries, errors } = loadEntries(pluginsDir);
if (errors.length > 0) {
  for (const error of errors) console.error(`ERROR: ${error}`);
  process.exit(1);
}
const targetDir = outDir || root;
const outputs = new Map([
  ['index.json', renderIndex(entries)],
  ['README.md', renderReadmes(entries).en],
  ['README.zh-CN.md', renderReadmes(entries).zh],
]);
let stale = 0;
for (const [name, content] of outputs) {
  const target = path.join(targetDir, name);
  if (check) {
    const current = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : '';
    if (current !== content) {
      console.error(`out of date: ${name} (run npm run build)`);
      stale += 1;
    }
  } else {
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, content, 'utf8');
    console.log(`wrote ${path.relative(root, target)}`);
  }
}
if (stale > 0) process.exit(1);
if (check) console.log(`build-registry: up to date (${entries.length} entries)`);