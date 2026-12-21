#!/usr/bin/env node
// 前端产物一致性戳（Phase A / 改进点 I3）。
//
// 背景：`crates/mhop-rpc/build.rs` 把 `ui/dist` 内嵌进二进制。改完 `ui/src`
// 忘记 `npm run build` 时，Rust 侧依然能编译成功，只是**静默使用旧界面**。
// 这里给产物打一个「源码指纹」，由 `tools/gate.ps1` 的 `ui build` 步骤比对。
//
// 用法：
//   node scripts/write-src-hash.mjs           # 构建后写入 dist/.src-hash
//   node scripts/write-src-hash.mjs --check   # 门禁比对（0 一致 / 1 不一致 / 2 无戳）
//
// 指纹口径：`ui/src` + `ui/public` 全部文件 + 构建输入（package.json /
// package-lock.json / vite.config.ts / tsconfig*.json / 三个 HTML 入口）的相对路径与
// 内容，按路径排序后拼接再取 SHA-256。只影响「是否重建」的判断，不参与运行时。

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const UI_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DIST = join(UI_ROOT, "dist");
const STAMP = join(DIST, ".src-hash");

const ROOT_FILES = [
  "package.json",
  "package-lock.json",
  "vite.config.ts",
  "tsconfig.json",
  "tsconfig.app.json",
  "tsconfig.node.json",
  "index.html",
  "gui.html",
  "cloud.html",
];

function walk(dir, out) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
}

function sourceFiles() {
  const files = [];
  walk(join(UI_ROOT, "src"), files);
  const publicDir = join(UI_ROOT, "public");
  if (existsSync(publicDir)) walk(publicDir, files);
  for (const name of ROOT_FILES) {
    try {
      if (statSync(join(UI_ROOT, name)).isFile()) files.push(join(UI_ROOT, name));
    } catch {
      // 可选输入（如 tsconfig.node.json）不存在就跳过，不伪造。
    }
  }
  return files.sort((a, b) => relative(UI_ROOT, a).localeCompare(relative(UI_ROOT, b)));
}

function fingerprint() {
  const hash = createHash("sha256");
  for (const file of sourceFiles()) {
    hash.update(relative(UI_ROOT, file).replaceAll("\\", "/"));
    hash.update("\0");
    hash.update(readFileSync(file));
    hash.update("\0");
  }
  return hash.digest("hex");
}

const current = fingerprint();

if (process.argv.includes("--check")) {
  let stamped = null;
  try {
    stamped = readFileSync(STAMP, "utf8").trim();
  } catch {
    console.log(
      "ui/dist 尚无 .src-hash：视为未构建前端（首次克隆/未跑过 npm run build），需要先构建。",
    );
    process.exit(2);
  }
  if (stamped === current) {
    console.log(`ui 产物与源码一致（${current.slice(0, 12)}）`);
    process.exit(0);
  }
  console.error(
    [
      "ui/dist 与 ui/src 不一致：源码改过但产物没重建。",
      `  源码指纹: ${current}`,
      `  产物指纹: ${stamped}`,
      "  修复: cd ui && npm run build  （随后按需提交 ui/dist 变更）",
    ].join("\n"),
  );
  process.exit(1);
}

writeFileSync(STAMP, current + "\n");
console.log(`已写入 ui/dist/.src-hash（${current.slice(0, 12)}）`);
