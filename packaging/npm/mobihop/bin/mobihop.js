#!/usr/bin/env node
/**
 * @mobihop/cli launcher.
 *
 * Resolves the precompiled native binary from the matching optionalDependency
 * package and executes it directly without a shell or any install scripts.
 */
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';

const PLATFORM_PACKAGES = new Map([
  ['win32-x64', { pkg: '@mobihop/cli-win32-x64', bin: 'bin/mobihop.exe' }],
  ['linux-x64', { pkg: '@mobihop/cli-linux-x64', bin: 'bin/mobihop' }],
  ['linux-arm64', { pkg: '@mobihop/cli-linux-arm64', bin: 'bin/mobihop' }],
  ['linux-arm', { pkg: '@mobihop/cli-linux-armv7', bin: 'bin/mobihop' }],
  ['darwin-x64', { pkg: '@mobihop/cli-darwin-x64', bin: 'bin/mobihop' }],
  ['darwin-arm64', { pkg: '@mobihop/cli-darwin-arm64', bin: 'bin/mobihop' }],
]);

const key = `${process.platform}-${process.arch}`;
const target = PLATFORM_PACKAGES.get(key);

if (!target) {
  console.error(
    `[mobihop] Unsupported platform: ${key}.\n` +
      `Supported targets: ${[...PLATFORM_PACKAGES.keys()].join(', ')}.\n` +
      `Download a release archive or build from source: https://github.com/xmwengxing/MobiHop`,
  );
  process.exit(1);
}

const require = createRequire(import.meta.url);
let binaryPath;

try {
  const pkgJsonPath = require.resolve(`${target.pkg}/package.json`);
  binaryPath = path.join(path.dirname(pkgJsonPath), target.bin);
} catch {
  console.error(
    `[mobihop] Missing optional platform package: ${target.pkg}.\n` +
      `Ensure optional dependencies were not skipped (do not pass --no-optional / --omit=optional),\n` +
      `or reinstall with: npm install -g @mobihop/cli`,
  );
  process.exit(1);
}

if (!existsSync(binaryPath)) {
  console.error(
    `[mobihop] Binary not found inside ${target.pkg}: ${binaryPath}.\n` +
      `Try reinstalling @mobihop/cli or check antivirus quarantine logs.`,
  );
  process.exit(1);
}

const child = spawn(binaryPath, process.argv.slice(2), {
  stdio: 'inherit',
  shell: false,
  windowsHide: false,
});

const FORWARDED_SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP'];
for (const sig of FORWARDED_SIGNALS) {
  process.on(sig, () => {
    if (!child.killed) {
      try {
        child.kill(sig);
      } catch {
        /* ignore if process already exited */
      }
    }
  });
}

child.on('error', (err) => {
  console.error(`[mobihop] Failed to launch ${binaryPath}: ${err.message}`);
  process.exit(1);
});

child.on('exit', (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
