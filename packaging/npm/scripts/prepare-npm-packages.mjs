/**
 * Assemble and validate `@mobihop/cli` and its 6 platform subpackages.
 *
 * Modes:
 *   node packaging/npm/scripts/prepare-npm-packages.mjs --check
 *     Validate all 7 package.json manifests (version sync with Cargo.toml, zero
 *     lifecycle scripts, strict files whitelist, matching optionalDependencies,
 *     no private tokens/URLs).
 *
 *   node packaging/npm/scripts/prepare-npm-packages.mjs \
 *     --version <ver> --binaries-dir <dir> --out <dir> [--wintun-dir <dir>]
 *     Copy templates + LICENSE + platform binaries into `<out>/` ready for
 *     `npm pack` / `npm publish`, writing `checksums.json` (SHA-256 + size)
 *     inside each platform package.
 *
 * Expected binary filenames inside `--binaries-dir`:
 *   mobihop-win32-x64.exe      -> @mobihop/cli-win32-x64/bin/mobihop.exe
 *   mobihop-linux-x64          -> @mobihop/cli-linux-x64/bin/mobihop
 *   mobihop-linux-arm64        -> @mobihop/cli-linux-arm64/bin/mobihop
 *   mobihop-linux-armv7        -> @mobihop/cli-linux-armv7/bin/mobihop
 *   mobihop-darwin-x64         -> @mobihop/cli-darwin-x64/bin/mobihop
 *   mobihop-darwin-arm64       -> @mobihop/cli-darwin-arm64/bin/mobihop
 */
import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const NPM_ROOT = path.resolve(SCRIPT_DIR, '..');
const REPO_ROOT = path.resolve(NPM_ROOT, '..', '..');

const MAIN_PKG_DIR = path.join(NPM_ROOT, 'mobihop');
const PLATFORMS_DIR = path.join(NPM_ROOT, 'platforms');

const PLATFORMS = [
  {
    dir: 'cli-win32-x64',
    name: '@mobihop/cli-win32-x64',
    os: 'win32',
    cpu: 'x64',
    inputBin: 'mobihop-win32-x64.exe',
    outputBin: 'bin/mobihop.exe',
    needsWintun: true,
  },
  {
    dir: 'cli-linux-x64',
    name: '@mobihop/cli-linux-x64',
    os: 'linux',
    cpu: 'x64',
    inputBin: 'mobihop-linux-x64',
    outputBin: 'bin/mobihop',
    needsWintun: false,
  },
  {
    dir: 'cli-linux-arm64',
    name: '@mobihop/cli-linux-arm64',
    os: 'linux',
    cpu: 'arm64',
    inputBin: 'mobihop-linux-arm64',
    outputBin: 'bin/mobihop',
    needsWintun: false,
  },
  {
    dir: 'cli-linux-armv7',
    name: '@mobihop/cli-linux-armv7',
    os: 'linux',
    cpu: 'arm',
    inputBin: 'mobihop-linux-armv7',
    outputBin: 'bin/mobihop',
    needsWintun: false,
  },
  {
    dir: 'cli-darwin-x64',
    name: '@mobihop/cli-darwin-x64',
    os: 'darwin',
    cpu: 'x64',
    inputBin: 'mobihop-darwin-x64',
    outputBin: 'bin/mobihop',
    needsWintun: false,
  },
  {
    dir: 'cli-darwin-arm64',
    name: '@mobihop/cli-darwin-arm64',
    os: 'darwin',
    cpu: 'arm64',
    inputBin: 'mobihop-darwin-arm64',
    outputBin: 'bin/mobihop',
    needsWintun: false,
  },
];

const FORBIDDEN_SCRIPTS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepack',
  'postpack',
];
const SECRET_RE = /(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|npm_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9._-]{20,})/;

function parseArgs(argv) {
  const args = { check: false, version: null, binariesDir: null, out: null, wintunDir: null, allowPartial: false };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === '--check') args.check = true;
    else if (flag === '--allow-partial') args.allowPartial = true;
    else if (flag === '--version') args.version = argv[++i];
    else if (flag === '--binaries-dir') args.binariesDir = argv[++i];
    else if (flag === '--out') args.out = argv[++i];
    else if (flag === '--wintun-dir') args.wintunDir = argv[++i];
    else throw new Error(`Unknown argument: ${flag}`);
  }
  return args;
}

function readWorkspaceVersion() {
  const cargo = readFileSync(path.join(REPO_ROOT, 'Cargo.toml'), 'utf8');
  const match = cargo.match(/^version\s*=\s*"([^"]+)"/m);
  if (!match) throw new Error('Unable to parse workspace version from Cargo.toml');
  return match[1];
}

function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(readFileSync(filePath));
  return hash.digest('hex');
}

function assertNoSecrets(text, label) {
  if (SECRET_RE.test(text)) {
    throw new Error(`${label}: detected secret-like token pattern`);
  }
}

function validateManifests() {
  const wsVersion = readWorkspaceVersion();
  const mainPkgPath = path.join(MAIN_PKG_DIR, 'package.json');
  const mainRaw = readFileSync(mainPkgPath, 'utf8');
  assertNoSecrets(mainRaw, mainPkgPath);
  const mainPkg = JSON.parse(mainRaw);
  const errors = [];

  if (mainPkg.name !== '@mobihop/cli') errors.push(`main package name must be @mobihop/cli (got ${mainPkg.name})`);
  if (mainPkg.version !== wsVersion) errors.push(`main version ${mainPkg.version} != workspace ${wsVersion}`);
  if (mainPkg.license !== 'AGPL-3.0-only') errors.push(`main license must be AGPL-3.0-only`);
  if (!mainPkg.bin?.mobihop) errors.push(`main package missing bin.mobihop`);
  if (!Array.isArray(mainPkg.files) || mainPkg.files.length === 0) errors.push(`main package must declare files whitelist`);
  if (mainPkg.publishConfig?.access !== 'public') errors.push(`main publishConfig.access must be public`);
  for (const hook of FORBIDDEN_SCRIPTS) {
    if (mainPkg.scripts?.[hook]) errors.push(`main package must not define lifecycle script: ${hook}`);
  }
  const wrapperPath = path.join(MAIN_PKG_DIR, 'bin', 'mobihop.js');
  if (!existsSync(wrapperPath)) errors.push(`missing wrapper: ${wrapperPath}`);
  else assertNoSecrets(readFileSync(wrapperPath, 'utf8'), wrapperPath);

  const optDeps = mainPkg.optionalDependencies ?? {};
  for (const plat of PLATFORMS) {
    if (optDeps[plat.name] !== wsVersion) {
      errors.push(`main optionalDependencies[${plat.name}] = ${optDeps[plat.name]} (expected ${wsVersion})`);
    }
    const pkgPath = path.join(PLATFORMS_DIR, plat.dir, 'package.json');
    if (!existsSync(pkgPath)) {
      errors.push(`missing platform package.json: ${pkgPath}`);
      continue;
    }
    const raw = readFileSync(pkgPath, 'utf8');
    assertNoSecrets(raw, pkgPath);
    const pkg = JSON.parse(raw);
    if (pkg.name !== plat.name) errors.push(`${plat.dir}: name ${pkg.name} != ${plat.name}`);
    if (pkg.version !== wsVersion) errors.push(`${plat.dir}: version ${pkg.version} != workspace ${wsVersion}`);
    if (pkg.license !== 'AGPL-3.0-only') errors.push(`${plat.dir}: license must be AGPL-3.0-only`);
    if (JSON.stringify(pkg.os) !== JSON.stringify([plat.os])) errors.push(`${plat.dir}: os mismatch ${JSON.stringify(pkg.os)}`);
    if (JSON.stringify(pkg.cpu) !== JSON.stringify([plat.cpu])) errors.push(`${plat.dir}: cpu mismatch ${JSON.stringify(pkg.cpu)}`);
    if (!Array.isArray(pkg.files) || !pkg.files.includes(plat.outputBin)) {
      errors.push(`${plat.dir}: files whitelist must include ${plat.outputBin}`);
    }
    if (pkg.publishConfig?.access !== 'public') errors.push(`${plat.dir}: publishConfig.access must be public`);
    for (const hook of FORBIDDEN_SCRIPTS) {
      if (pkg.scripts?.[hook]) errors.push(`${plat.dir}: must not define lifecycle script: ${hook}`);
    }
  }

  if (Object.keys(optDeps).length !== PLATFORMS.length) {
    errors.push(`main optionalDependencies count ${Object.keys(optDeps).length} != ${PLATFORMS.length}`);
  }

  if (errors.length > 0) {
    console.error('npm package check FAILED:');
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }
  console.log(`npm package check OK: @mobihop/cli + ${PLATFORMS.length} platform packages (version ${wsVersion}, 0 lifecycle scripts)`);
}

function assemblePackages(args) {
  const version = args.version || readWorkspaceVersion();
  if (!args.binariesDir) throw new Error('--binaries-dir is required when not using --check');
  if (!args.out) throw new Error('--out is required when not using --check');

  const binariesDir = path.resolve(args.binariesDir);
  const outDir = path.resolve(args.out);
  const licenseFile = path.join(REPO_ROOT, 'LICENSE');
  if (!existsSync(licenseFile)) throw new Error(`Missing repository LICENSE at ${licenseFile}`);

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });

  // Copy main wrapper package
  const mainDest = path.join(outDir, 'mobihop');
  cpSync(MAIN_PKG_DIR, mainDest, { recursive: true });
  copyFileSync(licenseFile, path.join(mainDest, 'LICENSE'));
  const mainPkgPath = path.join(mainDest, 'package.json');
  const mainPkg = JSON.parse(readFileSync(mainPkgPath, 'utf8'));
  mainPkg.version = version;
  mainPkg.optionalDependencies = Object.fromEntries(PLATFORMS.map((p) => [p.name, version]));
  writeFileSync(mainPkgPath, `${JSON.stringify(mainPkg, null, 2)}\n`);
  if (process.platform !== 'win32') {
    chmodSync(path.join(mainDest, 'bin', 'mobihop.js'), 0o755);
  }

  const assembled = [];
  const missing = [];
  for (const plat of PLATFORMS) {
    const srcBin = path.join(binariesDir, plat.inputBin);
    if (!existsSync(srcBin)) {
      missing.push(plat.inputBin);
      continue;
    }
    const platSrc = path.join(PLATFORMS_DIR, plat.dir);
    const platDest = path.join(outDir, plat.dir);
    cpSync(platSrc, platDest, { recursive: true });
    copyFileSync(licenseFile, path.join(platDest, 'LICENSE'));
    mkdirSync(path.join(platDest, 'bin'), { recursive: true });
    const destBin = path.join(platDest, plat.outputBin);
    copyFileSync(srcBin, destBin);
    if (!plat.outputBin.endsWith('.exe') && process.platform !== 'win32') {
      chmodSync(destBin, 0o755);
    }

    const checksumEntries = {
      [plat.outputBin]: { sha256: sha256File(destBin), size: statSync(destBin).size },
    };

    if (plat.needsWintun) {
      const wintunDir = args.wintunDir ? path.resolve(args.wintunDir) : binariesDir;
      const requiredWintun = [
        { src: ['wintun.dll'], dest: 'bin/wintun.dll' },
        { src: ['WINTUN-LICENSE.txt'], dest: 'WINTUN-LICENSE.txt' },
        { src: ['WINTUN-NOTICE.txt'], dest: 'WINTUN-NOTICE.txt' },
        { src: ['WINTUN-SBOM.cdx.json'], dest: 'WINTUN-SBOM.cdx.json' },
      ];
      for (const item of requiredWintun) {
        const candidates = item.src.map((rel) => path.join(wintunDir, rel));
        const src = candidates.find((candidate) => existsSync(candidate));
        if (!src) {
          throw new Error(`Missing required Wintun asset for ${plat.name}: checked ${candidates.join(', ')} (run tools/stage-wintun.ps1 first)`);
        }
        const dst = path.join(platDest, item.dest);
        copyFileSync(src, dst);
        checksumEntries[item.dest] = { sha256: sha256File(dst), size: statSync(dst).size };
      }
    }

    writeFileSync(
      path.join(platDest, 'checksums.json'),
      `${JSON.stringify({ schemaVersion: 1, package: plat.name, version, files: checksumEntries }, null, 2)}\n`,
    );

    const pkgJsonPath = path.join(platDest, 'package.json');
    const pkg = JSON.parse(readFileSync(pkgJsonPath, 'utf8'));
    pkg.version = version;
    writeFileSync(pkgJsonPath, `${JSON.stringify(pkg, null, 2)}\n`);
    assembled.push(plat.name);
  }

  if (missing.length > 0 && !args.allowPartial) {
    throw new Error(`Missing platform binaries in ${binariesDir}: ${missing.join(', ')}`);
  }

  console.log(`Assembled @mobihop/cli@${version} + ${assembled.length} platform package(s) -> ${outDir}`);
  if (missing.length > 0) {
    console.log(`Skipped (missing binaries, --allow-partial): ${missing.join(', ')}`);
  }
}

const args = parseArgs(process.argv.slice(2));
if (args.check) {
  validateManifests();
} else {
  assemblePackages(args);
}
