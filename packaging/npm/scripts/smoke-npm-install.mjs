/**
 * Offline smoke test for `@mobihop/cli` npm packaging.
 *
 * 1. Stages the current host platform binary (+ Wintun assets on Windows) into a
 *    temporary directory using `prepare-npm-packages.mjs --allow-partial`.
 * 2. Runs `npm pack` on the host platform package and `@mobihop/cli`.
 * 3. Installs both tarballs into an isolated temp directory with `--ignore-scripts`.
 * 4. Runs `mobihop --version`, `mobihop --help`, and `mobihop plugin inspect --json`.
 *
 * Usage:
 *   node packaging/npm/scripts/smoke-npm-install.mjs [--binary <path>] [--wintun-dir <dir>]
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const NPM_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(NPM_ROOT, '..', '..');

const HOST_MAP = new Map([
  ['win32-x64', { dir: 'cli-win32-x64', inputBin: 'mobihop-win32-x64.exe', isWin: true }],
  ['linux-x64', { dir: 'cli-linux-x64', inputBin: 'mobihop-linux-x64', isWin: false }],
  ['linux-arm64', { dir: 'cli-linux-arm64', inputBin: 'mobihop-linux-arm64', isWin: false }],
  ['linux-arm', { dir: 'cli-linux-armv7', inputBin: 'mobihop-linux-armv7', isWin: false }],
  ['darwin-x64', { dir: 'cli-darwin-x64', inputBin: 'mobihop-darwin-x64', isWin: false }],
  ['darwin-arm64', { dir: 'cli-darwin-arm64', inputBin: 'mobihop-darwin-arm64', isWin: false }],
]);

function parseArgs(argv) {
  const out = { binary: null, wintunDir: null };
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === '--binary') out.binary = argv[++i];
    else if (argv[i] === '--wintun-dir') out.wintunDir = argv[++i];
    else throw new Error(`Unknown argument: ${argv[i]}`);
  }
  return out;
}

function run(cmd, args, cwd, label) {
  let execCmd = cmd;
  let execArgs = args;
  let useShell = false;
  if (process.platform === 'win32' && cmd === 'npm') {
    const npmCli = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
    if (existsSync(npmCli)) {
      execCmd = process.execPath;
      execArgs = [npmCli, ...args];
    } else {
      useShell = true;
    }
  }
  const result = spawnSync(execCmd, execArgs, {
    cwd,
    encoding: 'utf8',
    shell: useShell,
  });
  if (result.status !== 0) {
    throw new Error(`${label} failed (exit ${result.status}):\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  }
  return result;
}

const args = parseArgs(process.argv.slice(2));
const hostKey = `${process.platform}-${process.arch}`;
const host = HOST_MAP.get(hostKey);
if (!host) throw new Error(`Unsupported host for smoke test: ${hostKey}`);

const cargo = readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
const wsVersion = cargo.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
assert.ok(wsVersion, 'Cannot read Cargo.toml version');

const exeName = host.isWin ? 'mobihop.exe' : 'mobihop';
const candidateBins = [
  args.binary ? path.resolve(args.binary) : null,
  path.join(REPO_ROOT, 'target', 'release', exeName),
  path.join(REPO_ROOT, 'target', 'debug', exeName),
].filter(Boolean);
const binary = candidateBins.find((p) => existsSync(p));
if (!binary) {
  throw new Error(`No mobihop binary found. Checked:\n${candidateBins.join('\n')}\nBuild mobihop-cli first or pass --binary <path>.`);
}

const tmpRoot = mkdtempSync(path.join(os.tmpdir(), 'mobihop-npm-smoke-'));
try {
  const binsDir = path.join(tmpRoot, 'bins');
  const stageDir = path.join(tmpRoot, 'stage');
  const packsDir = path.join(tmpRoot, 'packs');
  const installDir = path.join(tmpRoot, 'install');
  mkdirSync(binsDir, { recursive: true });
  mkdirSync(packsDir, { recursive: true });
  mkdirSync(installDir, { recursive: true });

  copyFileSync(binary, path.join(binsDir, host.inputBin));

  const prepareArgs = [
    path.join(NPM_ROOT, 'scripts', 'prepare-npm-packages.mjs'),
    '--version', wsVersion,
    '--binaries-dir', binsDir,
    '--out', stageDir,
    '--allow-partial',
  ];

  let wintunStage = null;
  if (host.isWin) {
    if (args.wintunDir) {
      wintunStage = path.resolve(args.wintunDir);
    } else {
      wintunStage = path.join(tmpRoot, 'wintun');
      mkdirSync(wintunStage, { recursive: true });
      const stagePs1 = path.join(REPO_ROOT, 'tools', 'stage-wintun.ps1');
      run('pwsh', ['-File', stagePs1, '-Destination', wintunStage, '-BundleVersion', wsVersion], REPO_ROOT, 'stage-wintun.ps1');
    }
    prepareArgs.push('--wintun-dir', wintunStage);
  }

  run(process.execPath, prepareArgs, REPO_ROOT, 'prepare-npm-packages.mjs');

  const platStageDir = path.join(stageDir, host.dir);
  const mainStageDir = path.join(stageDir, 'mobihop');

  run('npm', ['pack', '--pack-destination', packsDir], platStageDir, `npm pack ${host.dir}`);
  run('npm', ['pack', '--pack-destination', packsDir], mainStageDir, 'npm pack @mobihop/cli');

  const tgzFiles = readdirSync(packsDir).filter((f) => f.endsWith('.tgz')).map((f) => path.join(packsDir, f));
  assert.equal(tgzFiles.length, 2, `Expected 2 tarballs, got ${tgzFiles.length}`);

  run('npm', ['init', '-y'], installDir, 'npm init');
  run('npm', ['install', '--ignore-scripts', '--no-audit', '--no-fund', ...tgzFiles], installDir, 'npm install tarballs');

  const wrapperBin = path.join(installDir, 'node_modules', '@mobihop', 'cli', 'bin', 'mobihop.js');
  assert.ok(existsSync(wrapperBin), `Missing installed wrapper: ${wrapperBin}`);

  const verOut = run(process.execPath, [wrapperBin, '--version'], installDir, 'mobihop --version').stdout.trim();
  assert.equal(verOut, `mobihop ${wsVersion}`, `Unexpected --version output: ${verOut}`);

  const helpOut = run(process.execPath, [wrapperBin, '--help'], installDir, 'mobihop --help').stdout;
  assert.ok(helpOut.includes('status') && helpOut.includes('plugin'), 'Missing expected subcommands in --help');

  const samplePluginDir = path.join(tmpRoot, 'sample-plugin');
  mkdirSync(samplePluginDir, { recursive: true });
  copyFileSync(
    path.join(REPO_ROOT, 'docs', 'mhop-plugin.example.toml'),
    path.join(samplePluginDir, 'mhop-plugin.toml'),
  );

  const inspectRaw = run(
    process.execPath,
    [wrapperBin, 'plugin', 'inspect', samplePluginDir, '--json'],
    installDir,
    'mobihop plugin inspect --json',
  ).stdout;
  const parsed = JSON.parse(inspectRaw);
  assert.equal(parsed.manifest.id, 'com.example.lan-broadcast');
  assert.equal(parsed.trust.status, 'unsigned');

  const hashRaw = run(
    process.execPath,
    [wrapperBin, 'plugin', 'hash', samplePluginDir, '--json'],
    installDir,
    'mobihop plugin hash --json',
  ).stdout;
  const hashParsed = JSON.parse(hashRaw);
  assert.equal(hashParsed.id, 'com.example.lan-broadcast');
  assert.match(hashParsed.sha256, /^[0-9a-f]{64}$/);

  const hashPlain = run(
    process.execPath,
    [wrapperBin, 'plugin', 'hash', samplePluginDir],
    installDir,
    'mobihop plugin hash (plain)',
  ).stdout.trim();
  assert.equal(hashPlain, hashParsed.sha256, 'Plain plugin hash stdout must match JSON sha256');

  // Verify the staged platform package includes checksums.json + Wintun notices on Windows.
  const checksumsPath = path.join(installDir, 'node_modules', '@mobihop', host.dir, 'checksums.json');
  assert.ok(existsSync(checksumsPath), `Missing checksums.json: ${checksumsPath}`);
  const checksums = JSON.parse(readFileSync(checksumsPath, 'utf8'));
  assert.equal(checksums.version, wsVersion);
  if (host.isWin) {
    for (const rel of ['bin/wintun.dll', 'WINTUN-LICENSE.txt', 'WINTUN-NOTICE.txt', 'WINTUN-SBOM.cdx.json']) {
      assert.ok(checksums.files[rel], `checksums.json missing ${rel}`);
      assert.ok(existsSync(path.join(installDir, 'node_modules', '@mobihop', host.dir, rel)), `Missing ${rel}`);
    }
  }

  console.log(`SMOKE PASS: ${hostKey} @mobihop/cli@${wsVersion} (binary: ${binary})`);
  console.log(`  --version: ${verOut}`);
  console.log(`  plugin inspect --json: manifest.id=${parsed.manifest.id}, trust=${parsed.trust.status}`);
  console.log(`  plugin hash (--json & plain): sha256=${hashParsed.sha256.slice(0, 16)}...`);
} finally {
  rmSync(tmpRoot, { recursive: true, force: true });
}
