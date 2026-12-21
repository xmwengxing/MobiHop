#!/bin/bash
# MobiHop Linux 完整版安装包构建脚本（单个 deb：CLI + 桌面托盘 + 三个内置插件 + systemd）。
#
# 产物：<out>/MobiHop-<ver>-linux-amd64.deb
#   /usr/bin/mobihop、/usr/bin/mhop-desktop
#   /usr/share/mobihop/plugins-bundled/{catalog.json,file-transfer,relay-deploy,remote-desktop}
#   /lib/systemd/system/mobihop.service、/etc/mobihop/node.toml.default
#   /usr/share/applications/mobihop.desktop、/etc/xdg/autostart/mobihop-desktop.desktop
#   /usr/share/icons/hicolor/512x512/apps/mobihop.png、/usr/share/doc/mobihop/*
#
# 用法（仓库根目录，在 Linux / WSL 上运行；最终二进制须在目标发行版基线（Ubuntu 24.04）上构建）：
#   ./tools/build-linux.sh [--version <ver>] [--skip-build] [--skip-plugins] [--out <dir>]
#
# 环境变量：
#   CARGO                     cargo 路径（默认 $HOME/.cargo/bin/cargo）
#   CARGO_TARGET_DIR          主 workspace / 插件构建目录（默认 <repo>/target）
#   MHOP_DESKTOP_TARGET_DIR   桌面端构建目录（默认随 CARGO_TARGET_DIR，未设时 crates/mhop-desktop/target）
#   LINUX_WORK_DIR            打包中间目录（默认 <repo>/target/linux-full）
#   ESBUILD_BINARY            透传给 relay-deploy 的 esbuild 路径
#   MHOP_OFFICIAL_EDGE_URL / MHOP_OFFICIAL_EDGE_PUBKEY  可覆盖 tools/official-edge.json
#   MHOP_PLUGIN_SIGN_KEY / MHOP_PLUGIN_SIGN_KEY_B64  官方插件签名私钥（路径或文本 / base64 文本）；
#                             未设置时读取 .local/official-plugin-sign.key；缺失则失败
#   MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1  仅本地开发：允许缺少私钥时跳过签名
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

usage() {
  sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'
}

VER=""
SKIP_BUILD=0
SKIP_PLUGINS=0
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) VER="${2:-}"; shift 2 ;;
    --version=*) VER="${1#*=}"; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-plugins) SKIP_PLUGINS=1; shift ;;
    --out) OUT="${2:-}"; shift 2 ;;
    --out=*) OUT="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "unknown option: $1" >&2; exit 2 ;;
    *) if [ -z "$VER" ]; then VER="$1"; shift; else echo "unexpected argument: $1" >&2; exit 2; fi ;;
  esac
done
if [ -z "$VER" ]; then
  VER=$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
fi
OUT="${OUT:-$ROOT/dist/installers}"
case "$OUT" in /*) ;; *) OUT="$ROOT/$OUT" ;; esac

export PATH="$HOME/.cargo/bin:$PATH"
CARGO="${CARGO:-$(command -v cargo || true)}"
[ -n "$CARGO" ] || { echo "cargo not found; install rustup or set CARGO" >&2; exit 1; }

TARGET_ROOT="${CARGO_TARGET_DIR:-$ROOT/target}"
case "$TARGET_ROOT" in /*) ;; *) TARGET_ROOT="$ROOT/$TARGET_ROOT" ;; esac
if [ -n "${MHOP_DESKTOP_TARGET_DIR:-}" ]; then
  DESKTOP_TARGET="$MHOP_DESKTOP_TARGET_DIR"
elif [ -n "${CARGO_TARGET_DIR:-}" ]; then
  DESKTOP_TARGET="$CARGO_TARGET_DIR"
else
  DESKTOP_TARGET="$ROOT/crates/mhop-desktop/target"
fi
case "$DESKTOP_TARGET" in /*) ;; *) DESKTOP_TARGET="$ROOT/$DESKTOP_TARGET" ;; esac
WORK="${LINUX_WORK_DIR:-$ROOT/target/linux-full}"
case "$WORK" in /*) ;; *) WORK="$ROOT/$WORK" ;; esac

ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"
echo "== MobiHop Linux full build: version=$VER arch=$ARCH"
echo "   target=$TARGET_ROOT desktop=$DESKTOP_TARGET work=$WORK out=$OUT"

# ---------------------------------------------------------------------------
# 0) 官方默认盲中继端点（唯一真源：tools/official-edge.json）
# ---------------------------------------------------------------------------
if [ -f tools/official-edge.json ]; then
  if command -v python3 >/dev/null 2>&1; then
    OFFICIAL_URL=$(python3 -c "import json;print(json.load(open('tools/official-edge.json'))['url'])")
    OFFICIAL_PUBKEY=$(python3 -c "import json;print(json.load(open('tools/official-edge.json'))['pubkey'])")
    # URL 与公钥各自独立回退：只预设其中一个环境变量时，另一个仍从真源读取。
    if [ -n "${MHOP_OFFICIAL_EDGE_HOST:-}" ]; then OFFICIAL_URL="wss://${MHOP_OFFICIAL_EDGE_HOST}"; fi
    export MHOP_OFFICIAL_EDGE_URL="${MHOP_OFFICIAL_EDGE_URL:-$OFFICIAL_URL}"
    export MHOP_OFFICIAL_EDGE_PUBKEY="${MHOP_OFFICIAL_EDGE_PUBKEY:-$OFFICIAL_PUBKEY}"
    echo "== official edge: $MHOP_OFFICIAL_EDGE_URL (pubkey ${MHOP_OFFICIAL_EDGE_PUBKEY:0:8}...)"
  else
    echo "warning: python3 not found; skip tools/official-edge.json injection" >&2
  fi
fi

# ---------------------------------------------------------------------------
# 1) 前端产物：ui/dist 由 Windows 侧构建后同步，不在 Linux 重跑 npm
# ---------------------------------------------------------------------------
if [ ! -f ui/dist/index.html ]; then
  echo "missing ui/dist/index.html; build the console on a Node host (cd ui && npm ci && npm run build) and sync it here" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2) 编译 release：主 workspace mobihop、桌面端 mhop-desktop、mobihop-bundle
# ---------------------------------------------------------------------------
MOBIHOP_BIN="$TARGET_ROOT/release/mobihop"
DESKTOP_BIN="$DESKTOP_TARGET/release/mhop-desktop"
BUNDLE_BIN="$TARGET_ROOT/release/mobihop-bundle"

if [ "$SKIP_BUILD" -eq 0 ]; then
  echo "== cargo build mobihop =="
  "$CARGO" build --release --target-dir "$TARGET_ROOT" --bin mobihop
  echo "== cargo build mhop-desktop =="
  (cd crates/mhop-desktop && CARGO_TARGET_DIR="$DESKTOP_TARGET" "$CARGO" build --release --bin mhop-desktop)
  echo "== cargo build mobihop-bundle =="
  "$CARGO" build --release --target-dir "$TARGET_ROOT" -p mobihop-bundle --bin mobihop-bundle
fi
[ -x "$MOBIHOP_BIN" ] || { echo "missing $MOBIHOP_BIN (run without --skip-build)" >&2; exit 1; }
[ -x "$DESKTOP_BIN" ] || { echo "missing $DESKTOP_BIN (run without --skip-build)" >&2; exit 1; }
if [ ! -x "$BUNDLE_BIN" ]; then
  "$CARGO" build --release --target-dir "$TARGET_ROOT" -p mobihop-bundle --bin mobihop-bundle
fi

# ---------------------------------------------------------------------------
# 3) 三个内置插件：Linux companion 构建 + stage（supported_os=["linux"]）
# ---------------------------------------------------------------------------
BUNDLED="$WORK/plugins-bundled"
if [ "$SKIP_BUILD" -eq 0 ] && [ "$SKIP_PLUGINS" -eq 0 ]; then
  for slug in file-transfer relay-deploy remote-desktop; do
    echo "== plugin: $slug =="
    (cd "plugins/$slug" \
      && CARGO="$CARGO" CARGO_TARGET_DIR="$TARGET_ROOT/plugin-$slug" bash scripts/build-linux.sh \
      && bash scripts/stage-package-linux.sh)
  done
  rm -rf "$BUNDLED"
  mkdir -p "$BUNDLED"
  for slug in file-transfer relay-deploy remote-desktop; do
    src="plugins/$slug/dist/package-linux"
    [ -d "$src" ] || { echo "missing plugin package $src" >&2; exit 1; }
    mkdir -p "$BUNDLED/$slug"
    cp -R "$src" "$BUNDLED/$slug/linux"
  done
  # D7：官方内置插件就地签名（签名块不参与包哈希，catalog 哈希在签名后计算）。
  SIGNING_KEY_FILE=""
  SIGNING_KEY_TMP=""
  if [ -n "${MHOP_PLUGIN_SIGN_KEY_B64:-}" ]; then
    SIGNING_KEY_TMP=$(mktemp "${TMPDIR:-/tmp}/mhop-plugin-sign.XXXXXX")
    chmod 600 "$SIGNING_KEY_TMP"
    printf '%s' "$MHOP_PLUGIN_SIGN_KEY_B64" | base64 -d > "$SIGNING_KEY_TMP"
    SIGNING_KEY_FILE="$SIGNING_KEY_TMP"
  elif [ -n "${MHOP_PLUGIN_SIGN_KEY:-}" ]; then
    if [ -f "$MHOP_PLUGIN_SIGN_KEY" ]; then
      SIGNING_KEY_FILE="$MHOP_PLUGIN_SIGN_KEY"
    else
      SIGNING_KEY_TMP=$(mktemp "${TMPDIR:-/tmp}/mhop-plugin-sign.XXXXXX")
      chmod 600 "$SIGNING_KEY_TMP"
      printf '%s\n' "$MHOP_PLUGIN_SIGN_KEY" > "$SIGNING_KEY_TMP"
      SIGNING_KEY_FILE="$SIGNING_KEY_TMP"
    fi
  elif [ -f "$ROOT/.local/official-plugin-sign.key" ]; then
    SIGNING_KEY_FILE="$ROOT/.local/official-plugin-sign.key"
  fi
  if [ -z "$SIGNING_KEY_FILE" ]; then
    if [ "${MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS:-0}" = "1" ]; then
      echo "warning: official plugin signing key missing; producing unsigned bundled plugins (dev-only)" >&2
    else
      echo "missing official plugin signing key: set MHOP_PLUGIN_SIGN_KEY or place .local/official-plugin-sign.key (dev-only override: MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1)" >&2
      exit 1
    fi
  fi
  for slug in file-transfer relay-deploy remote-desktop; do
    dest="$BUNDLED/$slug/linux"
    if [ -n "$SIGNING_KEY_FILE" ]; then
      "$MOBIHOP_BIN" plugin sign "$dest" --key "$SIGNING_KEY_FILE"
    fi
    hash=$("$MOBIHOP_BIN" plugin hash "$dest" | tail -1 | tr -d '[:space:]')
    if [ ${#hash} -ne 64 ]; then echo "plugin hash failed for $slug: $hash" >&2; exit 1; fi
    if [ "${MHOP_PLUGIN_SIGN_VERIFY:-0}" = "1" ]; then
      "$MOBIHOP_BIN" plugin inspect "$dest" --json >/dev/null
    fi
  done
  if [ -n "$SIGNING_KEY_TMP" ]; then rm -f "$SIGNING_KEY_TMP"; fi
  {
    echo "{"
    echo "  \"schemaVersion\": 1,"
    echo "  \"name\": \"MobiHop 官方内置插件\","
    echo "  \"entries\": ["
    first=1
    for slug in file-transfer relay-deploy remote-desktop; do
      dest="$BUNDLED/$slug/linux"
      ver=$(grep -m1 '^version = ' "$dest/mhop-plugin.toml" | sed 's/.*"\(.*\)".*/\1/')
      id=$(grep -m1 '^id = ' "$dest/mhop-plugin.toml" | sed 's/.*"\(.*\)".*/\1/')
      hash=$("$MOBIHOP_BIN" plugin hash "$dest" | tail -1 | tr -d '[:space:]')
      if [ ${#hash} -ne 64 ]; then echo "plugin hash failed for $slug: $hash" >&2; exit 1; fi
      if [ "$first" -eq 1 ]; then first=0; else echo ","; fi
      key_id=$("$MOBIHOP_BIN" plugin inspect "$dest" --json 2>/dev/null | grep -m1 '"keyId"' | sed -n 's/.*"keyId": *"\([0-9A-Fa-f]\{16\}\)".*/\1/p')
      sig_field=""
      if [ -n "$key_id" ]; then sig_field=", \"signatureKeyId\": \"$key_id\""; fi
      printf '    {"id": "%s", "version": "%s", "description": "MobiHop 官方内置插件（plugins/%s）", "publisher": "MobiHop"%s, "platforms": {"linux": {"path": "%s/linux", "sha256": "%s"}}}' \
        "$id" "$ver" "$slug" "$sig_field" "$slug" "$hash"
    done
    echo ""
    echo "  ]"
    echo "}"
  } > "$BUNDLED/catalog.json"
  echo "--- bundled plugins catalog ---"
  cat "$BUNDLED/catalog.json"
elif [ -d "$BUNDLED" ] && [ -f "$BUNDLED/catalog.json" ]; then
  echo "== reusing existing $BUNDLED (--skip-build/--skip-plugins) =="
else
  echo "missing $BUNDLED/catalog.json (build without --skip-build/--skip-plugins first)" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 4) 实测依赖与 glibc 下限
# ---------------------------------------------------------------------------
libc_floor() {
  local max=""
  local bin v
  for bin in "$@"; do
    [ -f "$bin" ] || continue
    v=$(objdump -T "$bin" 2>/dev/null | grep -o 'GLIBC_[0-9][0-9.]*' \
      | sed 's/^GLIBC_//' | sort -Vu | tail -1 || true)
    if [ -n "$v" ]; then
      max=$(printf '%s\n%s\n' "$max" "$v" | sed '/^$/d' | sort -Vu | tail -1)
    fi
  done
  echo "${max:-2.31}"
}
LIBC_FLOOR=$(libc_floor "$MOBIHOP_BIN" "$DESKTOP_BIN" \
  "$BUNDLED"/*/linux/bin/* 2>/dev/null || libc_floor "$MOBIHOP_BIN" "$DESKTOP_BIN")
echo "== libc6 floor: $LIBC_FLOOR"

desktop_depends() {
  local pkgs=""
  if command -v ldd >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
    local lib resolved pkg
    while read -r lib; do
      [ -n "$lib" ] || continue
      resolved=$(readlink -f "$lib" 2>/dev/null || echo "$lib")
      pkg=$(dpkg -S "$resolved" 2>/dev/null | head -1 | cut -d: -f1 || true)
      case "$pkg" in
        ""|libc6|libc-bin) continue ;;
      esac
      pkgs="$pkgs,$pkg"
    done < <(ldd "$DESKTOP_BIN" 2>/dev/null | awk '/=> \//{print $3}' | sort -u)
  fi
  local result
  result=$(printf '%s\n' "$pkgs" | tr ',' '\n' | sed '/^$/d' | sort -u | paste -sd, -)
  if [ -z "$result" ]; then
    result="libgtk-3-0t64,libwebkit2gtk-4.1-0,libayatana-appindicator3-1,librsvg2-2"
  fi
  echo "$result"
}
DESKTOP_DEPENDS=$(desktop_depends)
RECOMMENDS="gstreamer1.0-tools,gstreamer1.0-plugins-good,gstreamer1.0-plugins-ugly,pulseaudio-utils,libpam0g,xdg-utils"
echo "== desktop Depends: $DESKTOP_DEPENDS"

# ---------------------------------------------------------------------------
# 5) 生成 deb 打包树
# ---------------------------------------------------------------------------
TREE_OUT="$WORK/bundle"
rm -rf "$TREE_OUT"
"$BUNDLE_BIN" --target linux --version "$VER" --out "$TREE_OUT" \
  --cli-bin "$MOBIHOP_BIN" --desktop-bin "$DESKTOP_BIN" \
  --plugins-dir "$BUNDLED" --icon crates/mhop-desktop/icons/icon.png --docs "$ROOT" \
  --depends "$DESKTOP_DEPENDS" --recommends "$RECOMMENDS" --libc-floor "$LIBC_FLOOR"
TREE="$TREE_OUT/MobiHop-$VER-linux"
[ -d "$TREE" ] || { echo "missing deb tree $TREE" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 6) 拷贝到原生临时目录（避开 /mnt 的 777 权限）并 dpkg-deb 打包
# ---------------------------------------------------------------------------
DEB_ROOT=$(mktemp -d "${TMPDIR:-/tmp}/mobihop-deb.XXXXXX")
trap 'rm -rf "$DEB_ROOT"' EXIT
cp -R "$TREE/." "$DEB_ROOT/"
# 统一权限：先全部 0644/0755，再恢复可执行位（避免 /mnt 9P 的 777 权限泄漏进 deb）。
find "$DEB_ROOT" -type d -exec chmod 0755 {} +
find "$DEB_ROOT" -type f -exec chmod 0644 {} +
for f in postinst prerm postrm; do chmod 0755 "$DEB_ROOT/DEBIAN/$f"; done
chmod 0755 "$DEB_ROOT/usr/bin/mobihop" "$DEB_ROOT/usr/bin/mhop-desktop"
# 用 if 而不是 `[ -f ] && chmod`：set -e 下循环末尾条件为假会让整个脚本静默退出。
for b in "$DEB_ROOT"/usr/share/mobihop/plugins-bundled/*/linux/bin/*; do
  if [ -f "$b" ]; then chmod 0755 "$b"; fi
done

mkdir -p "$OUT"
DEB_OUT="$OUT/MobiHop-$VER-linux-$ARCH.deb"
rm -f "$DEB_OUT"
dpkg-deb --build --root-owner-group "$DEB_ROOT" "$DEB_OUT" >/dev/null
echo "--- deb info ---"
dpkg-deb --field "$DEB_OUT" Package Version Architecture Maintainer Depends Recommends
echo "--- deb contents (top) ---"
dpkg-deb --contents "$DEB_OUT" | awk 'NR<=40'
echo "--- artifact ---"
ls -lh "$DEB_OUT"
sha256sum "$DEB_OUT"
echo "== done: $DEB_OUT"