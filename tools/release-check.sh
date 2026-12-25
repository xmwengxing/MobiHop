#!/usr/bin/env bash
# MobiHop 发布前检查（release check）。
#
# 用法：bash tools/release-check.sh
#
# 逐项核对发布所需的条件；**任一硬性项失败即退出码非 0**。
# 只做检查，不做发布动作（打包/上传由人工执行）。
#
# 版本号**不在本脚本里硬编码**：期望版本从 `Cargo.toml` 读取，因此升版后不需要改本脚本。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# ---------------------------------------------------------------- Windows PATH 兜底
# 从资源管理器直接启动的 Git Bash 可能不带 cargo/node 目录（例如
# `.cargo\bin` 与系统级 Node.js），导致脚本把「工具链不在 PATH」误报成
# 版本/代码门禁失败。仅在缺失时追加常见安装位置，不覆盖调用方 PATH。
if [ "${OS:-}" = "Windows_NT" ] || command -v cygpath >/dev/null 2>&1; then
  _mh_add_path() {
    [ -d "$1" ] || return 0
    case ":$PATH:" in
      *":$1:"*) ;;
      *) PATH="$PATH:$1" ;;
    esac
  }
  if ! command -v cargo >/dev/null 2>&1 && command -v cygpath >/dev/null 2>&1; then
    _mh_add_path "$(cygpath -u "${USERPROFILE:-$HOME}/.cargo/bin")"
  fi
  if ! command -v node >/dev/null 2>&1; then
    _mh_add_path "/c/Program Files/nodejs"
    if command -v cygpath >/dev/null 2>&1; then
      _mh_add_path "$(cygpath -u "${LOCALAPPDATA:-$HOME/AppData/Local}/Programs/nodejs")"
    fi
  fi
  # `cargo deny` 会 spawn git 拉取 advisory-db；精简 PATH 的 Git Bash 可能只保留了
  # /usr/bin，缺少 Git 自带的 git.exe 所在目录。
  if ! command -v git >/dev/null 2>&1; then
    _mh_add_path "/cmd"
    _mh_add_path "/mingw64/bin"
    _mh_add_path "/mingw32/bin"
  fi
  export PATH
  unset -f _mh_add_path
fi

FAIL=0
WARN=0

# ---------------------------------------------------------------- 沙箱 TEMP 重定向
# 与 `tools/gate.ps1` 保持一致：沙箱环境下**子进程**不能写系统 `%TEMP%`
# （`create_dir_all` 返回 `PermissionDenied / os error 5`），而大量单测的
# 临时目录辅助函数都直接用 `std::env::temp_dir()`。
# 实测：TEMP 指向系统目录时 `mhop-plugin` 18 项失败、`mhop-android`
# 3 项失败；指向 `target/mh-tmp` 后分别 34/34 与 4/4 全绿。
# ⚠️ 不做这一步会让「代码门禁」把环境限制误报成代码缺陷。
export TEMP="$ROOT/target/mh-tmp"
export TMP="$TEMP"
mkdir -p "$TEMP"

# ---------------------------------------------------------------- build 缓存自愈
# `tools/clean.ps1 -Tier standard` 会删掉 `target/debug/build` 里超过保留期的产物；
# 某些 crate（如 `libsqlite3-sys`）用 build script 生成 `out/bindgen.rs`，缓存被删后
# cargo 的 freshness 判定仍认为「已是最新」⇒ 报
# `couldn't find file .../out/bindgen.rs`（与代码无关，实测）。
# 门禁自愈：检测到该症状就清掉该 crate 的缓存并重试一次。
heal_stale_build_cache() {
  local probe
  if probe=$(cargo build --workspace 2>&1); then
    return 0
  fi
  if printf '%s' "$probe" | grep -q "couldn't find file.*out/bindgen.rs"; then
    warn "检测到 build 缓存缺失（磁盘清理导致），正在自愈后重试"
    cargo clean -p libsqlite3-sys >/dev/null 2>&1 || true
    return 0
  fi
  printf '%s\n' "$probe" >&2
  return 1
}

# 保留调用环境的网络配置；本地回环集成测试必须直连。
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,localhost,::1"
export no_proxy="$NO_PROXY"

ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
bad()  { printf '  \033[31m✗\033[0m %s\n' "$*"; FAIL=$((FAIL+1)); }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; WARN=$((WARN+1)); }
head_() { printf '\n\033[1m== %s ==\033[0m\n' "$*"; }

# ---------------------------------------------------------------- 版本一致性
head_ "版本号一致性"
WS_VERSION=$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
echo "  workspace version = $WS_VERSION"

# ⚠️ 这里**不能**硬编码期望版本号（旧实现写死 `0.1.0`，workspace 升到 `0.1.2`
#    后该检查必然报 bad，等于发布门禁永久失效 —— 审查发现）。
#    改为两项与版本号无关、升版后依然成立的校验：
# workspace 版本必须符合语义化版本。
if printf '%s' "$WS_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  ok "workspace 版本符合语义化版本：$WS_VERSION"
else
  bad "workspace 版本不是合法语义化版本（实际 $WS_VERSION）"
fi

# 所有主 workspace crate 都应继承 workspace 版本（`version.workspace = true`）。
NON_INHERIT=$(grep -L '^version.workspace = true' crates/*/Cargo.toml 2>/dev/null)
if [ -n "$NON_INHERIT" ]; then
  bad "以下 crate 未继承 workspace 版本: $(echo "$NON_INHERIT" | tr '\n' ' ')"
else
  ok "所有主 workspace crate 均继承 workspace 版本"
fi

# 桌面端是**独立 workspace**（自己的 [workspace.package] + tauri.conf.json），
# 必须**无条件**核对（ISS-P2-11：旧实现把检查放在「有 crate 未继承版本」分支里，
# 而所有 crate 都继承 ⇒ 该分支永远是死代码，桌面端 0.0.1 漂移无人拦截）。
DESKTOP_VERSION=$(grep -m1 '^version = ' crates/mhop-desktop/Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
if [ -z "$DESKTOP_VERSION" ]; then
  bad "未能从 crates/mhop-desktop/Cargo.toml 解析版本号"
elif [ "$DESKTOP_VERSION" = "$WS_VERSION" ]; then
  ok "桌面端独立 workspace 版本 = $DESKTOP_VERSION"
else
  bad "桌面端版本漂移：Cargo.toml $DESKTOP_VERSION ≠ workspace $WS_VERSION"
fi
TAURI_VERSION=$(grep -m1 '"version"' crates/mhop-desktop/tauri.conf.json | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
if [ "$TAURI_VERSION" = "$WS_VERSION" ]; then
  ok "tauri.conf.json 版本 = $TAURI_VERSION"
else
  bad "tauri.conf.json 版本漂移：$TAURI_VERSION ≠ workspace $WS_VERSION"
fi
UI_VERSION=$(grep -m1 '"version"' ui/package.json | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
if [ "$UI_VERSION" = "$WS_VERSION" ]; then
  ok "ui/package.json 版本 = $UI_VERSION"
else
  bad "ui/package.json 版本漂移：$UI_VERSION ≠ workspace $WS_VERSION"
fi
UI_LOCK_VERSION=$(grep -m1 '"version"' ui/package-lock.json | sed 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
if [ "$UI_LOCK_VERSION" = "$WS_VERSION" ]; then
  ok "ui/package-lock.json 版本 = $UI_LOCK_VERSION"
else
  bad "ui/package-lock.json 版本漂移：$UI_LOCK_VERSION ≠ workspace $WS_VERSION"
fi
ANDROID_VERSION=$(grep -m1 'versionName = ' android/app/build.gradle.kts | sed 's/.*"\([^"]*\)".*/\1/')
if [ "$ANDROID_VERSION" = "$WS_VERSION" ]; then
  ok "Android versionName = $ANDROID_VERSION"
else
  bad "Android 版本漂移：$ANDROID_VERSION ≠ workspace $WS_VERSION"
fi
if [ -f packaging/npm/scripts/prepare-npm-packages.mjs ] && command -v node >/dev/null 2>&1; then
  if node packaging/npm/scripts/prepare-npm-packages.mjs --check >/dev/null 2>&1; then
    ok "@mobihop/cli npm 包清单与版本号一致（零生命周期脚本）"
  else
    bad "@mobihop/cli npm 包清单校验失败（跑 node packaging/npm/scripts/prepare-npm-packages.mjs --check 查看）"
  fi
fi

# 统一版本源校验：Cargo.toml / 桌面端 / tauri.conf.json / ui / Android(versionName+versionCode)
# / Cargo.lock / packaging/npm/** 全部在 tools/bump-version.mjs --check 中覆盖。
if [ -f tools/bump-version.mjs ] && command -v node >/dev/null 2>&1; then
  if node tools/bump-version.mjs --check >/dev/null 2>&1; then
    ok "全部版本源一致（tools/bump-version.mjs --check，含 packaging/npm/** 与 Android versionCode）"
  else
    bad "版本源不一致（跑 node tools/bump-version.mjs --check 查看）"
  fi
else
  bad "tools/bump-version.mjs 或 node 不可用，无法校验全部版本文件"
fi

# ---------------------------------------------------------------- 门禁
head_ "代码门禁（fmt / clippy / test / deny）"
export CARGO_TERM_COLOR=never
heal_stale_build_cache || bad "构建缓存自愈失败"
if cargo fmt --all -- --check >/dev/null 2>&1; then ok "cargo fmt"; else bad "cargo fmt"; fi
if cargo clippy --workspace --all-targets -- -D warnings >/dev/null 2>&1; then ok "cargo clippy"; else bad "cargo clippy"; fi

if TEST_OUT=$(cargo test -j 2 --workspace 2>&1); then
  PASSED=$(echo "$TEST_OUT" | grep -o 'test result: ok\. [0-9]* passed' | grep -o '[0-9]*' | awk '{s+=$1} END {print s+0}')
  ok "cargo test（$PASSED passed）"
else
  test_status=$?
  bad "cargo test（退出码 $test_status）"
  printf '%s\n' "$TEST_OUT" >&2
fi

if command -v cargo-deny >/dev/null 2>&1 || cargo deny --version >/dev/null 2>&1; then
  if cargo deny check licenses bans advisories >/dev/null 2>&1; then
    ok "cargo deny（licenses / bans / advisories）"
  else
    bad "cargo deny"
  fi
else
  bad "cargo deny 未安装，无法完成发布前供应链门禁"
fi

# ---------------------------------------------------------------- 前端产物
head_ "前端产物（内嵌控制台）"
if [ -d ui/dist ] && [ -f ui/dist/index.html ]; then
  JS_COUNT=$(find ui/dist -name '*.js' | wc -l | tr -d ' ')
  CSS_COUNT=$(find ui/dist -name '*.css' | wc -l | tr -d ' ')
  DIST_SIZE=$(du -sh ui/dist 2>/dev/null | awk '{print $1}')
  if [ "$JS_COUNT" -ge 1 ] && [ "$CSS_COUNT" -ge 1 ]; then
    ok "ui/dist 已就绪（$JS_COUNT 个 JS / $CSS_COUNT 个 CSS / $DIST_SIZE）"
  else
    bad "ui/dist 缺少 JS 或 CSS（前端未正确构建）"
  fi
  # 资源路径必须是相对的（内嵌后挂载点任意）。
  if grep -q 'src="\./assets/' ui/dist/index.html && grep -q 'href="\./assets/' ui/dist/index.html; then
    ok "前端资源使用相对路径"
  else
    bad "前端资源不是相对路径（内嵌后无法在任意挂载点工作）"
  fi
else
  bad "ui/dist 缺失（先执行 cd ui && npm install && npm run build）"
fi

# ---------------------------------------------------------------- 文档齐套
head_ "文档齐套"
for f in \
  README.md \
  README.zh-CN.md \
  docs/README.md \
  docs/ROADMAP.md \
  docs/guide/README.md \
  docs/guide/zh/README.md \
  docs/guide/en/README.md \
  docs/mhop-plugin.schema.json \
  LICENSE
do
  if [ -f "$f" ]; then ok "$f"; else bad "$f 缺失"; fi
done
if command -v node >/dev/null 2>&1; then
  if node scripts/check-docs.mjs >/dev/null 2>&1; then
    ok "官方双语指南与链接/截图门禁通过（scripts/check-docs.mjs）"
  else
    bad "文档门禁失败（跑 node scripts/check-docs.mjs 查看）"
  fi
  if node ui/scripts/capture-docs-screenshots.mjs --verify >/dev/null 2>&1; then
    ok "双语截图与 manifest 校验通过（capture-docs-screenshots.mjs --verify）"
  else
    bad "双语截图校验失败（跑 node ui/scripts/capture-docs-screenshots.mjs --verify 查看）"
  fi
else
  warn "node 不可用，跳过官方指南与截图门禁"
fi

# ---------------------------------------------------------------- 发布工作流
head_ "发布工作流"
RELEASE_WORKFLOW=.github/workflows/release.yml
if [ -f "$RELEASE_WORKFLOW" ]; then
  ok "$RELEASE_WORKFLOW 存在"
  if grep -Fq "v*.*.*" "$RELEASE_WORKFLOW"; then
    ok "release tag 触发器包含 v*.*.*"
  else
    bad "$RELEASE_WORKFLOW 缺少 v*.*.* tag 触发器"
  fi
  if grep -Fq "v*.*.*-*" "$RELEASE_WORKFLOW"; then
    ok "release tag 触发器包含预发布 v*.*.*-*"
  else
    bad "$RELEASE_WORKFLOW 缺少预发布 v*.*.*-* tag 触发器"
  fi
  if grep -Fq "workflow_dispatch" "$RELEASE_WORKFLOW" && grep -Fq "dry_run" "$RELEASE_WORKFLOW"; then
    ok "Release 支持 workflow_dispatch dry_run 演练模式"
  else
    bad "$RELEASE_WORKFLOW 缺少 workflow_dispatch / dry_run 演练入口"
  fi
  if grep -Fq "draft: true" "$RELEASE_WORKFLOW"; then
    ok "Release 保持 draft（不自动公开）"
  else
    bad "$RELEASE_WORKFLOW 未显式保持 draft"
  fi
  if grep -Fq "tools/bump-version.mjs --check --expect" "$RELEASE_WORKFLOW"; then
    ok "Release preflight 校验版本源（bump-version --check --expect）"
  else
    bad "$RELEASE_WORKFLOW preflight 未校验版本源"
  fi
else
  bad "$RELEASE_WORKFLOW 缺失"
fi

NPM_WORKFLOW=.github/workflows/npm-publish.yml
if [ -f "$NPM_WORKFLOW" ]; then
  ok "$NPM_WORKFLOW 存在"
  if grep -Fq "environment: npm-release" "$NPM_WORKFLOW"; then
    ok "npm 发布带人工审批环境（environment: npm-release）"
  else
    bad "$NPM_WORKFLOW 缺少 environment: npm-release 人工审批门"
  fi
  if grep -Fq "npm publish --dry-run" "$NPM_WORKFLOW"; then
    ok "npm 发布前包含 npm publish --dry-run 校验"
  else
    bad "$NPM_WORKFLOW 缺少 npm publish --dry-run 校验"
  fi
  if grep -Fq "npm publish --access public --tag \"\$dist_tag\" --provenance" "$NPM_WORKFLOW"; then
    ok "npm 发布使用单次 npm-release 环境审批后自动执行 npm publish --provenance"
  else
    bad "$NPM_WORKFLOW 缺少 npm publish --access public --tag \"\$dist_tag\" --provenance 发布步骤"
  fi
  if grep -Fq "uses: ./.github/workflows/npm-publish.yml" "$RELEASE_WORKFLOW" 2>/dev/null; then
    ok "release.yml 复用 npm-publish.yml"
  else
    bad "release.yml 未调用 npm-publish.yml"
  fi
else
  bad "$NPM_WORKFLOW 缺失"
fi

DOCKER_WORKFLOW=.github/workflows/docker-node.yml
if [ -f "$DOCKER_WORKFLOW" ]; then
  if grep -Fq "pre-release version" "$DOCKER_WORKFLOW" && grep -Fq "will NOT be updated" "$DOCKER_WORKFLOW"; then
    ok "docker-node.yml 预发布版本不覆盖 :latest"
  else
    bad "docker-node.yml 未显式保护 :latest 不被预发布覆盖"
  fi
else
  bad "$DOCKER_WORKFLOW 缺失"
fi



# ---------------------------------------------------------------- 许可证
head_ "许可证与供应链"
if [ -f THIRD-PARTY-LICENSES.txt ] || [ -f dist/sbom/THIRD-PARTY-LICENSES.txt ]; then
  ok "第三方许可证清单存在"
else
  warn "THIRD-PARTY-LICENSES.txt 缺失（发布前跑 bash tools/gen-sbom.sh）"
fi
if [ -f dist/sbom/sbom.spdx.json ] || [ -f dist/sbom/sbom.cdx.json ]; then
  ok "SBOM 存在"
else
  warn "SBOM 缺失（发布前跑 bash tools/gen-sbom.sh）"
fi
if grep -q "GNU AFFERO GENERAL PUBLIC LICENSE" LICENSE 2>/dev/null; then ok "LICENSE 为 AGPL-3.0-only"; else warn "LICENSE 内容异常"; fi

# ---------------------------------------------------------------- 打包规格
head_ "安装包规格"
if command -v cargo >/dev/null 2>&1; then
  if cargo run -q -p mobihop-bundle -- --target windows --version "$WS_VERSION" --out dist/bundle >/dev/null 2>&1; then
    ok "Windows NSIS 规格生成"
  else
    bad "Windows NSIS 规格生成失败"
  fi
  if cargo run -q -p mobihop-bundle -- --target linux --version "$WS_VERSION" --out dist/bundle >/dev/null 2>&1; then
    ok "Linux deb 规格生成"
  else
    bad "Linux deb 规格生成失败"
  fi
fi

# ---------------------------------------------------------------- 内置插件目录
head_ "内置插件目录"
BUNDLED_CATALOG=target/bundled-plugins/catalog.json
if [ -f "$BUNDLED_CATALOG" ]; then
  # 逐包核对哈希：与安装/签名同一个 package_hash 函数，防止 catalog 与包字节漂移。
  if command -v node >/dev/null 2>&1; then
    while IFS='|' read -r id rel sha; do
      [ -z "$id" ] && continue
      dir="target/bundled-plugins/$rel"
      actual=$(cargo run -q -p mobihop-cli -- plugin hash "$dir" 2>/dev/null | tail -1)
      if [ -n "$actual" ] && [ "$actual" = "$sha" ]; then
        ok "$id 包哈希与 catalog 一致"
      else
        bad "$id 包哈希不符（catalog=$sha actual=$actual）"
      fi
    done < <(node -e '
      const c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
      for (const e of c.entries || [])
        for (const p of Object.values(e.platforms || {}))
          console.log([e.id, p.path, p.sha256 || ""].join("|"));
    ' "$BUNDLED_CATALOG")
  else
    warn "node 不可用，跳过内置包哈希逐包核对"
  fi
else
  warn "未找到 $BUNDLED_CATALOG（发布前跑 pwsh -File tools/stage-bundled-plugins.ps1）"
fi

# ---------------------------------------------------------------- 总结
printf '\n\033[1m== 总结 ==\033[0m\n'
printf '  硬性失败: %s\n' "$FAIL"
printf '  警告项:   %s\n' "$WARN"
if [ "$FAIL" -eq 0 ]; then
  printf '\n\033[32m发布检查通过（注意：二进制封装与上传仍需人工执行）\033[0m\n'
  exit 0
fi
printf '\n\033[31m发布检查未通过\033[0m\n'
exit 1
