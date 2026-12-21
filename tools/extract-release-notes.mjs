#!/usr/bin/env node
/**
 * Resolve release notes from an annotated git tag or an explicit Markdown file.
 *
 * Usage:
 *   node tools/extract-release-notes.mjs <version> --from-tag <tag> [--out <file>]
 *   node tools/extract-release-notes.mjs <version> --file <markdown> [--out <file>]
 */
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function fail(message) {
  console.error(`extract-release-notes: ${message}`);
  process.exit(1);
}

const args = process.argv.slice(2);
let version = null;
let out = null;
let fromTag = null;
let file = null;
for (let i = 0; i < args.length; i += 1) {
  if (args[i] === '--out') {
    out = args[++i];
    if (!out) fail('--out requires a path');
  } else if (args[i] === '--from-tag') {
    fromTag = args[++i];
    if (!fromTag) fail('--from-tag requires a tag name');
  } else if (args[i] === '--file') {
    file = args[++i];
    if (!file) fail('--file requires a path');
  } else if (!version) {
    version = args[i];
  } else {
    fail(`unknown argument: ${args[i]}`);
  }
}
if (!version || (!fromTag && !file)) {
  fail('usage: node tools/extract-release-notes.mjs <version> (--from-tag <tag> | --file <path>) [--out <file>]');
}

let output;
if (fromTag) {
  let raw = '';
  try {
    // Some CI checkouts expose the pushed tag as a lightweight ref. Force-fetch
    // the annotated tag object before reading its annotation body.
    let kind = '';
    try {
      kind = execFileSync('git', ['-C', ROOT, 'cat-file', '-t', `refs/tags/${fromTag}`], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      }).trim();
    } catch {
      kind = '';
    }
    if (kind !== 'tag') {
      execFileSync(
        'git',
        ['-C', ROOT, 'fetch', '--force', '--no-tags', 'origin', `+refs/tags/${fromTag}:refs/tags/${fromTag}`],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
      );
    }
    raw = execFileSync('git', ['-C', ROOT, 'tag', '-l', fromTag, '--format=%(contents)'], {
      encoding: 'utf8',
    });
  } catch (error) {
    fail(`failed to read annotation for tag ${fromTag}: ${error.message}`);
  }
  const body = raw.trim();
  if (!body) fail(`tag ${fromTag} has no annotation contents`);
  output = `${body}\n`;
} else {
  if (!existsSync(file)) fail(`release notes file not found: ${file}`);
  const body = readFileSync(file, 'utf8').trim();
  if (!body) fail(`release notes file is empty: ${file}`);
  output = body.startsWith('#') ? `${body}\n` : `## MobiHop ${version}\n\n${body}\n`;
}

if (out) {
  writeFileSync(out, output, 'utf8');
  console.log(`wrote ${out} (${output.length} chars)`);
} else {
  process.stdout.write(output);
}