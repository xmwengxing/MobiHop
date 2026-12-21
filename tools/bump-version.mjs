#!/usr/bin/env node
/**
 * MobiHop version bump / consistency checker.
 *
 * Usage:
 *   node tools/bump-version.mjs <x.y.z[-prerelease]>   Atomically update every
 *                                                      version source.
 *   node tools/bump-version.mjs --check [--expect <ver>]
 *                                                      Check that every source agrees.
 *
 * Version sources (single source of truth is Cargo.toml [workspace.package].version):
 *   - Cargo.toml
 *   - crates/mhop-desktop/Cargo.toml
 *   - crates/mhop-desktop/tauri.conf.json
 *   - ui/package.json, ui/package-lock.json
 *   - android/app/build.gradle.kts (versionName + derived versionCode)
 *   - packaging/npm/mobihop/package.json (+ optionalDependencies)
 *   - packaging/npm/platforms/cli-{platform}/package.json
 *   - Cargo.lock and crates/mhop-desktop/Cargo.lock (workspace member versions)
 */
import { existsSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const FILES = {
  rootCargo: 'Cargo.toml',
  desktopCargo: 'crates/mhop-desktop/Cargo.toml',
  tauriConf: 'crates/mhop-desktop/tauri.conf.json',
  uiPkg: 'ui/package.json',
  uiLock: 'ui/package-lock.json',
  androidGradle: 'android/app/build.gradle.kts',
  rootLock: 'Cargo.lock',
  desktopLock: 'crates/mhop-desktop/Cargo.lock',
  npmMain: 'packaging/npm/mobihop/package.json',
};

function fail(message) {
  console.error(`bump-version: ${message}`);
  process.exit(1);
}

function abs(rel) {
  return path.join(ROOT, rel);
}

function read(rel) {
  const file = abs(rel);
  if (!existsSync(file)) fail(`missing required file: ${rel}`);
  return readFileSync(file, 'utf8');
}

function parseSemver(version) {
  const m = SEMVER_RE.exec(version);
  if (!m) fail(`invalid semantic version: ${version} (expected x.y.z or x.y.z-prerelease)`);
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  if (minor > 99 || patch > 99) fail(`minor/patch must be <= 99 to encode Android versionCode: ${version}`);
  return { major, minor, patch, prerelease: m[4] ?? null };
}

function encodeVersionCode(version) {
  const { major, minor, patch } = parseSemver(version);
  return major * 10000 + minor * 100 + patch;
}

function replaceOnce(text, regex, replacement, label) {
  if (!regex.test(text)) fail(`could not locate ${label}`);
  return text.replace(regex, replacement);
}

function workspaceCargoVersion(text, label) {
  const section = /\[workspace\.package\]([\s\S]*?)(?=\n\[|$)/.exec(text);
  if (!section) fail(`${label}: missing [workspace.package] section`);
  const m = /^version\s*=\s*"([^"]+)"/m.exec(section[1]);
  if (!m) fail(`${label}: missing version in [workspace.package]`);
  return m[1];
}

function replaceWorkspaceCargoVersion(text, version, label) {
  const section = /\[workspace\.package\]([\s\S]*?)(?=\n\[|$)/.exec(text);
  if (!section) fail(`${label}: missing [workspace.package] section`);
  const updatedSection = replaceOnce(
    section[1],
    /^version\s*=\s*"([^"]+)"/m,
    `version = "${version}"`,
    `${label} [workspace.package].version`,
  );
  return text.slice(0, section.index) + section[0].replace(section[1], updatedSection) + text.slice(section.index + section[0].length);
}

function replaceJsonRootVersion(text, version, label) {
  const updated = replaceOnce(
    text,
    /^(\s*"version"\s*:\s*")([^"]+)(")/m,
    `$1${version}$3`,
    `${label} root version`,
  );
  const parsed = JSON.parse(updated);
  if (parsed.version !== version) fail(`${label}: root version did not update to ${version}`);
  return updated;
}

function replaceUiLockVersion(text, version) {
  let updated = replaceOnce(
    text,
    /^(\s{2}"version"\s*:\s*")([^"]+)(")/m,
    `$1${version}$3`,
    'ui/package-lock.json root version',
  );
  updated = replaceOnce(
    updated,
    /(""\s*:\s*\{\r?\n\s*"name"\s*:\s*"[^"]*",\r?\n\s*"version"\s*:\s*")([^"]+)(")/,
    `$1${version}$3`,
    'ui/package-lock.json packages[""].version',
  );
  const parsed = JSON.parse(updated);
  if (parsed.version !== version || parsed.packages?.['']?.version !== version) {
    fail('ui/package-lock.json: version update failed validation');
  }
  return updated;
}

function updateAndroidGradle(text, version) {
  const code = encodeVersionCode(version);
  let updated = replaceOnce(
    text,
    /(versionCode\s*=\s*\(project\.findProperty\("mhopVersionCode"\)\s+as\s+String\?\)\?\.toIntOrNull\(\)\s*\?:\s*)(\d+)/,
    `$1${code}`,
    'android/app/build.gradle.kts versionCode',
  );
  updated = replaceOnce(
    updated,
    /(versionName\s*=\s*\(project\.findProperty\("mhopVersionName"\)\s+as\s+String\?\)\s*\?:\s*")([^"]+)(")/,
    `$1${version}$3`,
    'android/app/build.gradle.kts versionName',
  );
  return updated;
}

function androidValues(text) {
  const versionName = /versionName\s*=\s*\(project\.findProperty\("mhopVersionName"\)\s+as\s+String\?\)\s*\?:\s*"([^"]+)"/.exec(text)?.[1];
  const versionCode = /versionCode\s*=\s*\(project\.findProperty\("mhopVersionCode"\)\s+as\s+String\?\)\?\.toIntOrNull\(\)\s*\?:\s*(\d+)/.exec(text)?.[1];
  return { versionName, versionCode: versionCode == null ? null : Number(versionCode) };
}

function workspaceMemberDirs() {
  const rootCargo = read(FILES.rootCargo);
  const membersBlock = /^\[workspace\]\s*[\s\S]*?^members\s*=\s*\[([\s\S]*?)\]/m.exec(rootCargo);
  if (!membersBlock) fail('Cargo.toml: missing [workspace].members');
  const members = [...membersBlock[1].matchAll(/"([^"]+)"/g)].map((m) => m[1]);
  if (members.length === 0) fail('Cargo.toml: empty [workspace].members');
  return members;
}

function workspaceMemberNames() {
  const names = [];
  for (const member of workspaceMemberDirs()) {
    const manifest = read(path.join(member, 'Cargo.toml'));
    const pkg = /\[package\]([\s\S]*?)(?=\n\[|$)/.exec(manifest);
    const name = pkg && /^name\s*=\s*"([^"]+)"/m.exec(pkg[1])?.[1];
    if (!name) fail(`${member}/Cargo.toml: missing [package].name`);
    names.push(name);
  }
  return names;
}

// 正常情况所有 member 都继承 workspace 版本；若某个 crate 显式写死了 version，
// 也把它纳入检查/升版范围，避免 Cargo.lock 与 manifest 漂移。
function explicitMemberVersionFiles() {
  const files = [];
  for (const member of workspaceMemberDirs()) {
    const rel = path.join(member, 'Cargo.toml');
    const manifest = read(rel);
    const pkg = /\[package\]([\s\S]*?)(?=\n\[|$)/.exec(manifest);
    if (pkg && /^version\s*=\s*"([^"]+)"/m.test(pkg[1])) files.push(rel);
  }
  return files;
}

function replaceCargoPackageVersion(text, version, rel) {
  const section = /\[package\]([\s\S]*?)(?=\n\[|$)/.exec(text);
  if (!section) fail(`${rel}: missing [package] section`);
  const updatedSection = replaceOnce(
    section[1],
    /^version\s*=\s*"([^"]+)"/m,
    `version = "${version}"`,
    `${rel} [package].version`,
  );
  return text.slice(0, section.index) + section[0].replace(section[1], updatedSection) + text.slice(section.index + section[0].length);
}

function cargoPackageVersion(text, rel) {
  const section = /\[package\]([\s\S]*?)(?=\n\[|$)/.exec(text);
  const m = section && /^version\s*=\s*"([^"]+)"/m.exec(section[1]);
  if (!m) fail(`${rel}: missing [package].version`);
  return m[1];
}

function lockVersions(text, names) {
  const found = new Map();
  for (const name of names) {
    const matches = [...text.matchAll(new RegExp(`\\[\\[package\\]\\]\\r?\\nname = "${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"\\r?\\nversion = "([^"]+)"`, 'g'))];
    if (matches.length === 0) fail(`Cargo.lock: package ${name} not found`);
    found.set(name, matches.map((m) => m[1]));
  }
  return found;
}

function replaceLockVersions(text, names, version) {
  let updated = text;
  for (const name of names) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`(\\[\\[package\\]\\]\\r?\\nname = "${escaped}"\\r?\\nversion = ")([^"]+)(")`, 'g');
    let count = 0;
    updated = updated.replace(re, (_m, a, _old, b) => {
      count += 1;
      return `${a}${version}${b}`;
    });
    if (count === 0) fail(`Cargo.lock: package ${name} not found`);
  }
  return updated;
}

function npmPackagePaths() {
  const paths = [FILES.npmMain];
  const platformsDir = abs('packaging/npm/platforms');
  if (!existsSync(platformsDir)) fail('packaging/npm/platforms directory missing');
  for (const entry of readdirSync(platformsDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    if (!entry.isDirectory()) continue;
    const rel = `packaging/npm/platforms/${entry.name}/package.json`;
    if (existsSync(abs(rel))) paths.push(rel);
  }
  if (paths.length !== 7) fail(`expected 7 npm package.json files (@mobihop/cli + 6 platforms), found ${paths.length}`);
  return paths;
}

function updateNpmMain(text, version) {
  const pkg = JSON.parse(text);
  if (!pkg.optionalDependencies || Object.keys(pkg.optionalDependencies).length !== 6) {
    fail('packaging/npm/mobihop/package.json: expected 6 optionalDependencies');
  }
  let updated = replaceOnce(
    text,
    /^(\s{2}"version"\s*:\s*")([^"]+)(")/m,
    `$1${version}$3`,
    'packaging/npm/mobihop/package.json version',
  );
  for (const dep of Object.keys(pkg.optionalDependencies)) {
    const escaped = dep.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    updated = replaceOnce(
      updated,
      new RegExp(`("${escaped}"\\s*:\\s*")([^"]+)(")`),
      `$1${version}$3`,
      `packaging/npm/mobihop/package.json optionalDependencies.${dep}`,
    );
  }
  const parsed = JSON.parse(updated);
  if (parsed.version !== version || Object.values(parsed.optionalDependencies).some((v) => v !== version)) {
    fail('packaging/npm/mobihop/package.json: version update failed validation');
  }
  return updated;
}

function updateNpmPlatform(text, version, rel) {
  const updated = replaceOnce(
    text,
    /^(\s{2}"version"\s*:\s*")([^"]+)(")/m,
    `$1${version}$3`,
    `${rel} version`,
  );
  if (JSON.parse(updated).version !== version) fail(`${rel}: version update failed validation`);
  return updated;
}


function collectCheckResults(expected) {
  const checks = [];
  const push = (ok, label, detail = '') => checks.push({ ok, label, detail });

  const rootCargo = read(FILES.rootCargo);
  const workspaceVersion = workspaceCargoVersion(rootCargo, FILES.rootCargo);
  push(workspaceVersion === expected, 'Cargo.toml [workspace.package].version', workspaceVersion);

  const desktopCargo = read(FILES.desktopCargo);
  const desktopVersion = workspaceCargoVersion(desktopCargo, FILES.desktopCargo);
  push(desktopVersion === expected, 'crates/mhop-desktop/Cargo.toml', desktopVersion);

  const tauri = JSON.parse(read(FILES.tauriConf));
  push(tauri.version === expected, 'crates/mhop-desktop/tauri.conf.json', String(tauri.version));

  const uiPkg = JSON.parse(read(FILES.uiPkg));
  push(uiPkg.version === expected, 'ui/package.json', String(uiPkg.version));

  const uiLock = JSON.parse(read(FILES.uiLock));
  const uiLockOk = uiLock.version === expected && uiLock.packages?.['']?.version === expected;
  push(uiLockOk, 'ui/package-lock.json', `${uiLock.version} / ${uiLock.packages?.['']?.version}`);

  const android = androidValues(read(FILES.androidGradle));
  push(android.versionName === expected, 'android versionName', String(android.versionName));
  const expectedCode = encodeVersionCode(expected);
  push(android.versionCode === expectedCode, 'android versionCode', `${android.versionCode} (expected ${expectedCode})`);

  const members = workspaceMemberNames();
  const rootLock = read(FILES.rootLock);
  const rootVersions = lockVersions(rootLock, members);
  const badRoot = [...rootVersions.entries()].filter(([, versions]) => versions.some((v) => v !== expected));
  push(badRoot.length === 0, `Cargo.lock (${members.length} workspace packages)`, badRoot.map(([n, v]) => `${n}=${v.join(',')}`).join(' '));

  const desktopLock = read(FILES.desktopLock);
  const desktopVersions = lockVersions(desktopLock, ['mhop-desktop']);
  const badDesktop = [...desktopVersions.entries()].filter(([, versions]) => versions.some((v) => v !== expected));
  push(badDesktop.length === 0, 'crates/mhop-desktop/Cargo.lock', badDesktop.map(([n, v]) => `${n}=${v.join(',')}`).join(' '));

  for (const rel of explicitMemberVersionFiles()) {
    const version = cargoPackageVersion(read(rel), rel);
    push(version === expected, rel, version);
  }

  const npmPaths = npmPackagePaths();
  for (const rel of npmPaths) {
    const pkg = JSON.parse(read(rel));
    push(pkg.version === expected, rel, String(pkg.version));
    if (rel === FILES.npmMain) {
      const opt = pkg.optionalDependencies ?? {};
      const badOpt = Object.entries(opt).filter(([, v]) => v !== expected);
      push(Object.keys(opt).length === 6 && badOpt.length === 0, 'packaging/npm/mobihop/package.json optionalDependencies', badOpt.map(([k, v]) => `${k}=${v}`).join(' '));
    }
  }


  return { checks, workspaceVersion };
}

function runCheck(expect) {
  const rootCargo = read(FILES.rootCargo);
  const workspaceVersion = workspaceCargoVersion(rootCargo, FILES.rootCargo);
  const expected = expect || workspaceVersion;
  if (!SEMVER_RE.test(expected)) fail(`--expect: invalid semantic version: ${expected}`);
  if (expect && workspaceVersion !== expect) {
    console.error(`bump-version: workspace Cargo.toml is ${workspaceVersion}, expected ${expect}`);
  }
  const { checks } = collectCheckResults(expected);
  const failures = checks.filter((c) => !c.ok);
  for (const c of checks) {
    if (c.ok) console.log(`  ✓ ${c.label} = ${c.detail}`);
    else console.error(`  ✗ ${c.label}: ${c.detail}`);
  }
  if (failures.length > 0) {
    console.error(`bump-version --check FAILED: ${failures.length} mismatch(es)`);
    process.exit(1);
  }
  console.log(`bump-version --check OK: ${checks.length} checks, version ${expected}, versionCode ${encodeVersionCode(expected)}`);
}

function readAllForBump() {
  const members = workspaceMemberNames();
  const files = new Map();
  for (const rel of [
    FILES.rootCargo,
    FILES.desktopCargo,
    FILES.tauriConf,
    FILES.uiPkg,
    FILES.uiLock,
    FILES.androidGradle,
    FILES.rootLock,
    FILES.desktopLock,
    ...explicitMemberVersionFiles(),
    ...npmPackagePaths(),
  ]) {
    files.set(rel, read(rel));
  }
  return { files, members };
}

function computeBumped(files, members, oldVersion, newVersion) {
  const next = new Map();
  next.set(FILES.rootCargo, replaceWorkspaceCargoVersion(files.get(FILES.rootCargo), newVersion, FILES.rootCargo));
  next.set(FILES.desktopCargo, replaceWorkspaceCargoVersion(files.get(FILES.desktopCargo), newVersion, FILES.desktopCargo));
  next.set(FILES.tauriConf, replaceJsonRootVersion(files.get(FILES.tauriConf), newVersion, FILES.tauriConf));
  next.set(FILES.uiPkg, replaceJsonRootVersion(files.get(FILES.uiPkg), newVersion, FILES.uiPkg));
  next.set(FILES.uiLock, replaceUiLockVersion(files.get(FILES.uiLock), newVersion));
  next.set(FILES.androidGradle, updateAndroidGradle(files.get(FILES.androidGradle), newVersion));
  next.set(FILES.rootLock, replaceLockVersions(files.get(FILES.rootLock), members, newVersion));
  next.set(FILES.desktopLock, replaceLockVersions(files.get(FILES.desktopLock), ['mhop-desktop'], newVersion));
  for (const rel of explicitMemberVersionFiles()) {
    next.set(rel, replaceCargoPackageVersion(files.get(rel), newVersion, rel));
  }
  for (const rel of npmPackagePaths()) {
    const content = files.get(rel);
    next.set(rel, rel === FILES.npmMain ? updateNpmMain(content, newVersion) : updateNpmPlatform(content, newVersion, rel));
  }

  // Validate every transformed payload before touching the disk.
  JSON.parse(next.get(FILES.tauriConf));
  JSON.parse(next.get(FILES.uiPkg));
  JSON.parse(next.get(FILES.uiLock));
  for (const rel of npmPackagePaths()) JSON.parse(next.get(rel));
  const android = androidValues(next.get(FILES.androidGradle));
  if (android.versionName !== newVersion || android.versionCode !== encodeVersionCode(newVersion)) {
    fail('internal error: transformed Android version did not validate');
  }
  // Ensure the old version no longer appears in version-defining fields.
  const check = collectCheckResultsAfter(files, next, members, newVersion);
  if (check.length > 0) fail(`internal validation after transformation failed: ${check.join('; ')}`);
  return next;
}

function collectCheckResultsAfter(_oldFiles, next, members, newVersion) {
  const errors = [];
  if (workspaceCargoVersion(next.get(FILES.rootCargo), FILES.rootCargo) !== newVersion) errors.push('root Cargo.toml');
  if (workspaceCargoVersion(next.get(FILES.desktopCargo), FILES.desktopCargo) !== newVersion) errors.push('desktop Cargo.toml');
  if (JSON.parse(next.get(FILES.tauriConf)).version !== newVersion) errors.push('tauri.conf.json');
  if (JSON.parse(next.get(FILES.uiPkg)).version !== newVersion) errors.push('ui/package.json');
  const uiLock = JSON.parse(next.get(FILES.uiLock));
  if (uiLock.version !== newVersion || uiLock.packages?.['']?.version !== newVersion) errors.push('ui/package-lock.json');
  for (const [name, versions] of lockVersions(next.get(FILES.rootLock), members)) {
    if (versions.some((v) => v !== newVersion)) errors.push(`Cargo.lock:${name}`);
  }
  for (const [name, versions] of lockVersions(next.get(FILES.desktopLock), ['mhop-desktop'])) {
    if (versions.some((v) => v !== newVersion)) errors.push(`desktop Cargo.lock:${name}`);
  }
  for (const rel of explicitMemberVersionFiles()) {
    if (cargoPackageVersion(next.get(rel), rel) !== newVersion) errors.push(`${rel}:package.version`);
  }
  for (const rel of npmPackagePaths()) {
    const pkg = JSON.parse(next.get(rel));
    if (pkg.version !== newVersion) errors.push(`${rel}:version`);
    if (rel === FILES.npmMain) {
      for (const [dep, depVersion] of Object.entries(pkg.optionalDependencies ?? {})) {
        if (depVersion !== newVersion) errors.push(`${rel}:optional:${dep}`);
      }
    }
  }
  return errors;
}

function writeAll(files, next) {
  const originals = new Map(files);
  const written = [];
  try {
    for (const [rel, content] of next) {
      const target = abs(rel);
      const temp = `${target}.bump-${process.pid}.tmp`;
      writeFileSync(temp, content, 'utf8');
      renameSync(temp, target);
      written.push(rel);
    }
  } catch (error) {
    // Best-effort rollback: restore every file we already replaced.
    for (const rel of written) {
      try { writeFileSync(abs(rel), originals.get(rel), 'utf8'); } catch { /* report original error below */ }
    }
    for (const rel of next.keys()) {
      try { rmSync(`${abs(rel)}.bump-${process.pid}.tmp`, { force: true }); } catch { /* ignore */ }
    }
    fail(`write failed, rolled back ${written.length} file(s): ${error.message}`);
  }
}

function runBump(newVersion) {
  parseSemver(newVersion);
  const oldVersion = workspaceCargoVersion(read(FILES.rootCargo), FILES.rootCargo);
  if (!SEMVER_RE.test(oldVersion)) fail(`existing workspace version is invalid: ${oldVersion}`);
  const oldCode = encodeVersionCode(oldVersion);
  const newCode = encodeVersionCode(newVersion);
  if (newCode < oldCode) {
    fail(`new Android versionCode ${newCode} would move backwards from ${oldCode} (${oldVersion} -> ${newVersion})`);
  }
  const { files, members } = readAllForBump();
  const next = computeBumped(files, members, oldVersion, newVersion);
  writeAll(files, next);
  console.log(`bump-version: ${oldVersion} -> ${newVersion} (Android versionCode ${oldCode} -> ${newCode})`);
  for (const rel of next.keys()) console.log(`  updated ${rel}`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.log('Usage: node tools/bump-version.mjs <x.y.z[-prerelease]>');
    console.log('       node tools/bump-version.mjs --check [--expect <version>]');
    process.exit(2);
  }
  if (args.includes('--check')) {
    let expect = null;
    for (let i = 0; i < args.length; i += 1) {
      if (args[i] === '--check') continue;
      if (args[i] === '--expect') {
        expect = args[++i];
        if (!expect) fail('--expect requires a version');
        continue;
      }
      fail(`unknown argument: ${args[i]}`);
    }
    runCheck(expect);
    return;
  }
  if (args.length !== 1 || args[0].startsWith('-')) fail(`unknown arguments: ${args.join(' ')}`);
  runBump(args[0]);
}

main();