#!/bin/bash
# MobiHop macOS 完整版安装包构建脚本（Universal .app + LaunchDaemon .pkg + DMG）。
#
# 产物：dist/installers/MobiHop-<ver>-macos-<arch>.dmg
#   DMG 内含：
#     - 安装 MobiHop.pkg   （/Applications/MobiHop.app、/usr/local/bin/mobihop 符号链接、
#                           /Library/Application Support/MobiHop/node.toml.default；
#                           preinstall 停旧服务，postinstall 写默认配置 + `service install`
#                           注册 root LaunchDaemon + 为当前登录用户装桌面托盘 LaunchAgent）
#     - 卸载 MobiHop.command（默认保留配置/数据；`--purge` 一并删除）
#     - 使用说明.txt
#
# 用法（在 macOS 仓库根目录，需要 macOS + CommandLineTools + rustup 两个 target）：
#   ./tools/build-macos.sh [--arch universal|x86_64|arm64] [--version 0.2.0]
#                          [--skip-build] [--skip-plugins]
#   也可直接传版本号位置参数：./tools/build-macos.sh 0.2.0
#
# 环境变量：
#   MHOP_MACOS_SIGN_IDENTITY  签名身份，默认 "-"（ad-hoc）；填 "Developer ID Application: xxx (TEAMID)"
#                             时启用 hardened runtime + 时间戳，并对 .pkg 用 productsign 签名
#   MHOP_MACOS_NOTARY_PROFILE notarytool keychain profile 名；给出时对最终 DMG 提交公证并 staple
#   CARGO                     cargo 路径（默认 $HOME/.cargo/bin/cargo 或在 PATH 的 cargo）
#   MHOP_OFFICIAL_EDGE_URL / MHOP_OFFICIAL_EDGE_PUBKEY  可覆盖 tools/official-edge.json
#   MHOP_BUILD_PROBE=0        不构建 remote-desktop 的 mrd-probe 开发探针（默认 1）
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

usage() {
  sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
}

ARCH="universal"
VER=""
SKIP_BUILD=0
SKIP_PLUGINS=0
while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH="${2:-}"; shift 2 ;;
    --arch=*) ARCH="${1#*=}"; shift ;;
    --version) VER="${2:-}"; shift 2 ;;
    --version=*) VER="${1#*=}"; shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --skip-plugins) SKIP_PLUGINS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "unknown option: $1" >&2; exit 2 ;;
    *) if [ -z "$VER" ]; then VER="$1"; shift; else echo "unexpected argument: $1" >&2; exit 2; fi ;;
  esac
done
if [ -z "$VER" ]; then
  VER=$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/')
fi
case "$ARCH" in
  universal) TARGETS="x86_64-apple-darwin aarch64-apple-darwin" ;;
  x86_64|intel) ARCH="x86_64"; TARGETS="x86_64-apple-darwin" ;;
  arm64|aarch64) ARCH="arm64"; TARGETS="aarch64-apple-darwin" ;;
  *) echo "invalid --arch: $ARCH (universal|x86_64|arm64)" >&2; exit 2 ;;
esac

export PATH="$HOME/.cargo/bin:$PATH"
CARGO="${CARGO:-$(command -v cargo || true)}"
[ -n "$CARGO" ] || { echo "cargo not found; install rustup or set CARGO" >&2; exit 1; }
IDENTITY="${MHOP_MACOS_SIGN_IDENTITY:--}"
NOTARY_PROFILE="${MHOP_MACOS_NOTARY_PROFILE:-}"

echo "== MobiHop macOS build: version=$VER arch=$ARCH targets=[$TARGETS] identity=$IDENTITY"

# ---------------------------------------------------------------------------
# 0) 检查 rust targets
# ---------------------------------------------------------------------------
if [ "$SKIP_BUILD" -eq 0 ]; then
  for t in $TARGETS; do
    if ! rustup target list --installed 2>/dev/null | grep -qx "$t"; then
      echo "== installing rust target $t =="
      rustup target add "$t"
    fi
  done
fi

# 官方默认盲中继端点与优选清单验签公钥（唯一真源：tools/official-edge.json）。
if [ -f tools/official-edge.json ]; then
  NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
  if [ -z "$NODE_BIN" ]; then
    NODE_BIN=$(ls -1 "$HOME"/.nvm/versions/node/*/bin/node 2>/dev/null | tail -1 || true)
  fi
  if [ -n "$NODE_BIN" ]; then
    OFFICIAL_URL=$("$NODE_BIN" -e "console.log(JSON.parse(require('fs').readFileSync('tools/official-edge.json','utf8')).url)")
    OFFICIAL_PUBKEY=$("$NODE_BIN" -e "console.log(JSON.parse(require('fs').readFileSync('tools/official-edge.json','utf8')).pubkey)")
    if [ -n "${MHOP_OFFICIAL_EDGE_HOST:-}" ]; then OFFICIAL_URL="wss://${MHOP_OFFICIAL_EDGE_HOST}"; fi
    export MHOP_OFFICIAL_EDGE_URL="${MHOP_OFFICIAL_EDGE_URL:-$OFFICIAL_URL}"
    export MHOP_OFFICIAL_EDGE_PUBKEY="${MHOP_OFFICIAL_EDGE_PUBKEY:-$OFFICIAL_PUBKEY}"
    echo "== official edge: $MHOP_OFFICIAL_EDGE_URL (pubkey ${MHOP_OFFICIAL_EDGE_PUBKEY:0:8}...)"
  fi
fi

# ---------------------------------------------------------------------------
# 1) 前端产物：mhop-rpc/build.rs 会把它内嵌进二进制；缺失时安装包里没有界面。
# ---------------------------------------------------------------------------
if [ ! -f ui/dist/index.html ]; then
  echo "== ui/dist 缺失，先构建前端 =="
  NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
  if [ -z "$NODE_BIN" ]; then
    NODE_BIN=$(ls -1 "$HOME"/.nvm/versions/node/*/bin/node 2>/dev/null | tail -1 || true)
  fi
  [ -n "$NODE_BIN" ] || { echo "node not found; cannot build ui/dist" >&2; exit 1; }
  (cd ui && PATH="$(dirname "$NODE_BIN"):$PATH" npm ci && PATH="$(dirname "$NODE_BIN"):$PATH" npm run build)
fi

UNIV=target/macos-universal
mkdir -p "$UNIV"

lipo_combine() { # out in1 [in2 ...]
  out="$1"; shift
  if [ "$#" -eq 1 ]; then
    cp "$1" "$out.tmp"
  else
    lipo -create "$@" -output "$out.tmp"
  fi
  mv -f "$out.tmp" "$out"
  chmod 755 "$out"
}

# ---------------------------------------------------------------------------
# 2) 编译 release：主 workspace `mobihop`、桌面端 `mhop-desktop`、三个插件
# ---------------------------------------------------------------------------
if [ "$SKIP_BUILD" -eq 0 ]; then
  MOBIN=(); DESKIN=()
  for t in $TARGETS; do
    echo "== cargo build mobihop ($t) =="
    "$CARGO" build --release --target "$t" --bin mobihop
    MOBIN+=("target/$t/release/mobihop")

    echo "== cargo build mhop-desktop ($t) =="
    (cd crates/mhop-desktop && "$CARGO" build --release --target "$t")
    DESKIN+=("crates/mhop-desktop/target/$t/release/mhop-desktop")
  done
  lipo_combine "$UNIV/mobihop" "${MOBIN[@]}"
  lipo_combine "$UNIV/mhop-desktop" "${DESKIN[@]}"
fi
[ -x "$UNIV/mobihop" ] || { echo "missing $UNIV/mobihop (run without --skip-build)" >&2; exit 1; }
[ -x "$UNIV/mhop-desktop" ] || { echo "missing $UNIV/mhop-desktop (run without --skip-build)" >&2; exit 1; }
lipo -info "$UNIV/mobihop"
lipo -info "$UNIV/mhop-desktop"

# ---------------------------------------------------------------------------
# 3) 内置插件：分别构建 universal companion 并 stage 为 macOS 包，再组 catalog.json
# ---------------------------------------------------------------------------
# 签名辅助函数（步骤 3 内置插件与步骤 5 主程序共用）。
# 必须在生成 catalog.json 之前先签插件二进制：codesign 会改写 Mach-O，
# 若先算哈希后签名，app 内的实际包哈希必然与 catalog 不一致（安装/完整性校验失败）。
sign_file() {
  if [ "$IDENTITY" = "-" ]; then
    codesign --force --sign - "$1"
  else
    codesign --force --options runtime --timestamp --sign "$IDENTITY" "$1"
  fi
}
BUNDLED="$UNIV/plugins-bundled"
if [ "$SKIP_BUILD" -eq 0 ] && [ "$SKIP_PLUGINS" -eq 0 ]; then
  export MHOP_MACOS_TARGETS="$TARGETS"
  export CARGO
  echo "== plugins: file-transfer =="
  (cd plugins/file-transfer && bash scripts/build-macos.sh && bash scripts/stage-package-macos.sh)
  echo "== plugins: relay-deploy =="
  (cd plugins/relay-deploy && bash scripts/build-macos.sh && bash scripts/stage-package-macos.sh)
  echo "== plugins: remote-desktop =="
  (cd plugins/remote-desktop && bash scripts/build-macos.sh)
  rm -rf "$BUNDLED"
  mkdir -p "$BUNDLED"
  for slug in file-transfer relay-deploy remote-desktop; do
    src="plugins/$slug/dist/package-macos"
    [ -d "$src" ] || { echo "missing plugin package $src" >&2; exit 1; }
    mkdir -p "$BUNDLED/$slug"
    cp -R "$src" "$BUNDLED/$slug/macos"
  done
  # 先签内置插件 companion，再计算 catalog 包哈希，保证签名后哈希与安装时一致。
  for slug in file-transfer relay-deploy remote-desktop; do
    for b in "$BUNDLED/$slug/macos/bin/"*; do
      [ -f "$b" ] && sign_file "$b"
    done
  done
  # D7：官方内置插件 Ed25519 就地签名（签名块不参与包哈希，catalog 哈希在签名后计算）。
  PLUGIN_KEY_FILE=""
  PLUGIN_KEY_TMP=""
  cleanup_plugin_key() { if [ -n "$PLUGIN_KEY_TMP" ]; then rm -f "$PLUGIN_KEY_TMP"; fi; }
  trap cleanup_plugin_key EXIT
  if [ -n "${MHOP_PLUGIN_SIGN_KEY_B64:-}" ]; then
    PLUGIN_KEY_TMP=$(mktemp "${TMPDIR:-/tmp}/mhop-plugin-sign.XXXXXX")
    chmod 600 "$PLUGIN_KEY_TMP"
    printf '%s' "$MHOP_PLUGIN_SIGN_KEY_B64" | base64 -d > "$PLUGIN_KEY_TMP"
    PLUGIN_KEY_FILE="$PLUGIN_KEY_TMP"
  elif [ -n "${MHOP_PLUGIN_SIGN_KEY:-}" ]; then
    if [ -f "$MHOP_PLUGIN_SIGN_KEY" ]; then
      PLUGIN_KEY_FILE="$MHOP_PLUGIN_SIGN_KEY"
    else
      PLUGIN_KEY_TMP=$(mktemp "${TMPDIR:-/tmp}/mhop-plugin-sign.XXXXXX")
      chmod 600 "$PLUGIN_KEY_TMP"
      printf '%s\n' "$MHOP_PLUGIN_SIGN_KEY" > "$PLUGIN_KEY_TMP"
      PLUGIN_KEY_FILE="$PLUGIN_KEY_TMP"
    fi
  elif [ -f "$ROOT/.local/official-plugin-sign.key" ]; then
    PLUGIN_KEY_FILE="$ROOT/.local/official-plugin-sign.key"
  fi
  if [ -z "$PLUGIN_KEY_FILE" ]; then
    if [ "${MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS:-0}" = "1" ]; then
      echo "warning: official plugin signing key missing; producing unsigned bundled plugins (dev-only)" >&2
    else
      echo "missing official plugin signing key: set MHOP_PLUGIN_SIGN_KEY or place .local/official-plugin-sign.key (dev-only override: MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1)" >&2
      exit 1
    fi
  fi
  for slug in file-transfer relay-deploy remote-desktop; do
    dest="$BUNDLED/$slug/macos"
    if [ -n "$PLUGIN_KEY_FILE" ]; then
      "$UNIV/mobihop" plugin sign "$dest" --key "$PLUGIN_KEY_FILE"
    fi
    hash=$("$UNIV/mobihop" plugin hash "$dest" | tail -1 | tr -d '[:space:]')
    if [ ${#hash} -ne 64 ]; then echo "plugin hash failed for $slug: $hash" >&2; exit 1; fi
    if [ "${MHOP_PLUGIN_SIGN_VERIFY:-0}" = "1" ]; then
      "$UNIV/mobihop" plugin inspect "$dest" --json >/dev/null
    fi
  done
  if [ -n "$PLUGIN_KEY_TMP" ]; then rm -f "$PLUGIN_KEY_TMP"; fi
  # 组装 catalog.json（逐条追加，避免 bash 3.2 的数组/逗号细节）
  {
    echo "{"
    echo "  \"schemaVersion\": 1,"
    echo "  \"name\": \"MobiHop 官方内置插件\","
    echo "  \"entries\": ["
    first=1
    for slug in file-transfer relay-deploy remote-desktop; do
      dest="$BUNDLED/$slug/macos"
      ver=$(grep -m1 '^version = ' "$dest/mhop-plugin.toml" | sed 's/.*"\(.*\)".*/\1/')
      id=$(grep -m1 '^id = ' "$dest/mhop-plugin.toml" | sed 's/.*"\(.*\)".*/\1/')
      hash=$("$UNIV/mobihop" plugin hash "$dest" | tail -1 | tr -d '[:space:]')
      if [ ${#hash} -ne 64 ]; then echo "plugin hash failed for $slug: $hash" >&2; exit 1; fi
      key_id=$("$UNIV/mobihop" plugin inspect "$dest" --json 2>/dev/null | grep -m1 '"keyId"' | sed -n 's/.*"keyId": *"\([0-9A-Fa-f]\{16\}\)".*/\1/p' || true)
      sig_field=""
      if [ -n "$key_id" ]; then sig_field=", \"signatureKeyId\": \"$key_id\""; fi
      if [ "$first" -eq 1 ]; then first=0; else echo ","; fi
      printf '    {"id": "%s", "version": "%s", "description": "MobiHop 官方内置插件（plugins/%s）", "publisher": "MobiHop"%s, "platforms": {"macos": {"path": "%s/macos", "sha256": "%s"}}}' \
        "$id" "$ver" "$slug" "$sig_field" "$slug" "$hash"
    done
    echo ""
    echo "  ]"
    echo "}"
  } > "$BUNDLED/catalog.json"
  echo "--- bundled plugins catalog ---"
  cat "$BUNDLED/catalog.json"
elif [ -d "$BUNDLED" ]; then
  echo "== reusing existing $BUNDLED (--skip-build/--skip-plugins) =="
else
  echo "missing $BUNDLED (build without --skip-build/--skip-plugins first)" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 4) 组装 MobiHop.app（Info.plist + PkgInfo + MacOS/ + Resources/）
# ---------------------------------------------------------------------------
APP_ROOT=target/macos-app
APP="$APP_ROOT/MobiHop.app"
rm -rf "$APP_ROOT"
APP="$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources/docs"

install -m 755 "$UNIV/mobihop" "$APP/Contents/MacOS/mobihop"
install -m 755 "$UNIV/mhop-desktop" "$APP/Contents/MacOS/mhop-desktop"
cp -R "$BUNDLED" "$APP/Contents/Resources/plugins-bundled"

# icon.icns（sips + iconutil，从桌面端 icon.png 生成）
ICONSET="$APP_ROOT/AppIcon.iconset"
mkdir -p "$ICONSET"
ICON_SRC="crates/mhop-desktop/icons/icon.png"
for sz in 16 32 128 256 512; do
  sips -z "$sz" "$sz" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
  dbl=$((sz * 2))
  sips -z "$dbl" "$dbl" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/icon.icns"
rm -rf "$ICONSET"

for doc in README.md LICENSE; do
  [ -f "$doc" ] && cp "$doc" "$APP/Contents/Resources/docs/$doc"
done

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>MobiHop</string>
    <key>CFBundleDisplayName</key><string>MobiHop</string>
    <key>CFBundleIdentifier</key><string>dev.mobihop.desktop</string>
    <key>CFBundleExecutable</key><string>mhop-desktop</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$VER</string>
    <key>CFBundleVersion</key><string>$VER</string>
    <key>CFBundleIconFile</key><string>icon.icns</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleDevelopmentRegion</key><string>zh_CN</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>LSUIElement</key><true/>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSPrincipalClass</key><string>NSApplication</string>
    <key>NSHumanReadableCopyright</key><string>MobiHop</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsLocalNetworking</key><true/>
        <key>NSExceptionDomains</key>
        <dict>
            <key>127.0.0.1</key>
            <dict>
                <key>NSExceptionAllowsInsecureHTTPLoads</key><true/>
                <key>NSIncludesSubdomains</key><true/>
            </dict>
        </dict>
    </dict>
</dict>
</plist>
PLIST
printf 'APPL????' > "$APP/Contents/PkgInfo"

# ---------------------------------------------------------------------------
# 5) 签名：插件 companion 已在步骤 3 生成 catalog 前签好；这里只签主可执行文件与 .app
# ---------------------------------------------------------------------------
sign_file "$APP/Contents/MacOS/mobihop"
sign_file "$APP/Contents/MacOS/mhop-desktop"
if [ "$IDENTITY" = "-" ]; then
  codesign --force --sign - "$APP"
else
  codesign --force --options runtime --timestamp --sign "$IDENTITY" "$APP"
fi
codesign --verify --strict --verbose=2 "$APP"

# ---------------------------------------------------------------------------
# 6) 组装 .pkg（root payload + Scripts/{preinstall,postinstall}）
# ---------------------------------------------------------------------------
STAGE=target/macos-pkgroot
SCRIPTS=target/macos-pkgscripts
rm -rf "$STAGE" "$SCRIPTS"
mkdir -p "$STAGE/Applications" "$STAGE/usr/local/bin" "$STAGE/Library/Application Support/MobiHop" "$SCRIPTS"
ditto "$APP" "$STAGE/Applications/MobiHop.app"
ln -s /Applications/MobiHop.app/Contents/MacOS/mobihop "$STAGE/usr/local/bin/mobihop"
cat > "$STAGE/Library/Application Support/MobiHop/node.toml.default" <<'TOML'
# MobiHop 节点配置（桌面客户端）
# 首次安装保持**未入网**：network_name / psk 留空，节点只提供本地控制 API。
# 启动时仍会创建一个空 TUN 占位，但**不下发下面的 virtual_ipv4 / 路由**；
# 由控制台引导「创建网络」或「加入网络」后写入这两项并重启（运行态由面板控制）。
network_name = ""
psk = ""
listen = "0.0.0.0:52018"
# 默认开启 TCP 直连回退（与 UDP 同端口）；留空/删除地址并设 tcp_listen_enabled = false 可关闭。
tcp_listen = "0.0.0.0:52018"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop0"
data_dir = '/Library/Application Support/MobiHop/data'

# 桌面托盘 / Web 控制台需要本地控制 API（仅回环，不暴露到局域网）。
local_api_listen = "127.0.0.1:19900"

# M7：控制面（不配置则保持去中心化 PSK 入网）。
# control_endpoint = "https://control.example.com:19900"
TOML
chmod 644 "$STAGE/Library/Application Support/MobiHop/node.toml.default"

cat > "$SCRIPTS/preinstall" <<'SH'
#!/bin/sh
# 升级/重装前停掉旧服务与旧托盘（失败忽略）。
launchctl bootout system/dev.mobihop.node >/dev/null 2>&1 || true
pkill -x mhop-desktop >/dev/null 2>&1 || true
exit 0
SH
chmod 755 "$SCRIPTS/preinstall"

cat > "$SCRIPTS/postinstall" <<'SH'
#!/bin/sh
set -e
APP="/Applications/MobiHop.app"
CLI="$APP/Contents/MacOS/mobihop"
CONFIG_DIR="/Library/Application Support/MobiHop"
CONFIG="$CONFIG_DIR/node.toml"
DATA_DIR="$CONFIG_DIR/data"
LOG_DIR="/Library/Logs/MobiHop"

mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
chmod 755 "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"
chown root:wheel "$CONFIG_DIR" "$DATA_DIR" "$LOG_DIR"

# 首次安装写入默认配置；升级保留已有 node.toml。
if [ ! -f "$CONFIG" ] && [ -f "$CONFIG_DIR/node.toml.default" ]; then
  cp "$CONFIG_DIR/node.toml.default" "$CONFIG"
  chown root:wheel "$CONFIG"
  chmod 644 "$CONFIG"
fi
if [ -f "$CONFIG" ]; then
  chmod 644 "$CONFIG"
  chown root:wheel "$CONFIG"
fi
chmod 755 "$CLI" "$APP/Contents/MacOS/mhop-desktop"

# 旧版本地控制 API 字段补齐（缺失才写，不改已有值）。
"$CLI" config-ensure --config "$CONFIG" >/dev/null 2>&1 || true

# 注册并启动 root LaunchDaemon（dev.mobihop.node）：写 plist 0644 + launchctl bootstrap system。
"$CLI" service install --config "$CONFIG" || {
  echo "MobiHop: LaunchDaemon install failed (service install)" >&2
  exit 1
}

# 为当前图形登录用户安装桌面托盘 LaunchAgent（失败不阻塞安装，用户仍可手动打开 App）。
CONSOLE_USER=$(stat -f%Su /dev/console 2>/dev/null || true)
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ] && [ "$CONSOLE_USER" != "loginwindow" ]; then
  HOME_DIR=$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
  UID_NUM=$(id -u "$CONSOLE_USER" 2>/dev/null || true)
  if [ -n "$HOME_DIR" ] && [ -n "$UID_NUM" ]; then
    LA_DIR="$HOME_DIR/Library/LaunchAgents"
    LA_PLIST="$LA_DIR/dev.mobihop.desktop.plist"
    mkdir -p "$LA_DIR"
    cat > "$LA_PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>dev.mobihop.desktop</string>
    <key>ProgramArguments</key>
    <array>
        <string>$APP/Contents/MacOS/mhop-desktop</string>
        <string>--silent</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>LimitLoadToSessionType</key><string>Aqua</string>
    <key>ProcessType</key><string>Interactive</string>
    <key>StandardOutPath</key><string>/dev/null</string>
    <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
PLIST
    chown "$CONSOLE_USER" "$LA_PLIST" 2>/dev/null || true
    chmod 644 "$LA_PLIST"
    launchctl asuser "$UID_NUM" launchctl bootout "gui/$UID_NUM/dev.mobihop.desktop" >/dev/null 2>&1 || true
    launchctl asuser "$UID_NUM" launchctl bootstrap "gui/$UID_NUM" "$LA_PLIST" >/dev/null 2>&1 || {
      launchctl asuser "$UID_NUM" launchctl load -w "$LA_PLIST" >/dev/null 2>&1 || true
    }
    echo "MobiHop: desktop LaunchAgent installed for $CONSOLE_USER"
  fi
fi

echo "MobiHop $VER installed: $APP"
echo "  config: $CONFIG"
echo "  logs:   $LOG_DIR (node), ~/Library/Logs/MobiHop (desktop fallback)"
exit 0
SH
# 注入版本号（postinstall 里的 $VER 在单引号 heredoc 中未展开）
sed -i '' "s/MobiHop \\\$VER installed/MobiHop $VER installed/" "$SCRIPTS/postinstall"
chmod 755 "$SCRIPTS/postinstall"

PKG_STAGE=target/macos-dmg
rm -rf "$PKG_STAGE"
mkdir -p "$PKG_STAGE"
PKG_NAME="安装 MobiHop.pkg"
PKG_OUT="$PKG_STAGE/$PKG_NAME"
# 禁止 Installer 把 .app 重定位到构建机上的其他 MobiHop.app 副本（同 CFBundleIdentifier
# 会被 LaunchServices 当成「旧版本已移动」），否则 postinstall 会找不到 /Applications/MobiHop.app。
COMP_PLIST=target/macos-components.plist
rm -f "$COMP_PLIST"
pkgbuild --analyze --root "$STAGE" "$COMP_PLIST" >/dev/null
i=0
while /usr/libexec/PlistBuddy -c "Print :$i" "$COMP_PLIST" >/dev/null 2>&1; do
  rel=$(/usr/libexec/PlistBuddy -c "Print :$i:RootRelativeBundlePath" "$COMP_PLIST" 2>/dev/null || true)
  if [ "$rel" = "Applications/MobiHop.app" ]; then
    /usr/libexec/PlistBuddy -c "Set :$i:BundleIsRelocatable false" "$COMP_PLIST" || true
    /usr/libexec/PlistBuddy -c "Set :$i:BundleIsVersionChecked false" "$COMP_PLIST" || true
    /usr/libexec/PlistBuddy -c "Set :$i:BundleHasStrictIdentifier false" "$COMP_PLIST" || true
  fi
  i=$((i + 1))
done
pkgbuild --root "$STAGE" --scripts "$SCRIPTS" --component-plist "$COMP_PLIST" \
  --identifier dev.mobihop.pkg --version "$VER" --install-location / "$PKG_OUT"

if [ "$IDENTITY" != "-" ]; then
  PRODUCTSIGNED="$PKG_STAGE/MobiHop-signed.pkg"
  productsign --sign "$IDENTITY" "$PKG_OUT" "$PRODUCTSIGNED"
  mv -f "$PRODUCTSIGNED" "$PKG_OUT"
  echo "== productsign: $PKG_NAME"
else
  echo "== ad-hoc: 未对 .pkg 做 Developer ID 签名（首次打开需右键 → 打开，或终端 installer -pkg）"
fi

# ---------------------------------------------------------------------------
# 7) 卸载脚本 + 使用说明 + DMG
# ---------------------------------------------------------------------------
cat > "$PKG_STAGE/卸载 MobiHop.command" <<'SH'
#!/bin/bash
# 卸载 MobiHop（默认保留 /Library/Application Support/MobiHop 配置与数据）。
# 用法：双击本文件；或在终端执行 `sudo bash "卸载 MobiHop.command" [--purge]`
set -euo pipefail

PURGE=0
for arg in "$@"; do
  case "$arg" in --purge) PURGE=1 ;; esac
done

if [ "$(id -u)" -ne 0 ]; then
  exec sudo /bin/bash "$0" "$@"
fi

echo "== 停止并移除 LaunchDaemon dev.mobihop.node =="
launchctl bootout system/dev.mobihop.node >/dev/null 2>&1 || true
rm -f /Library/LaunchDaemons/dev.mobihop.node.plist

echo "== 停止并移除桌面托盘与 LaunchAgent =="
pkill -x mhop-desktop >/dev/null 2>&1 || true
for home in /Users/*; do
  [ -d "$home" ] || continue
  user=$(basename "$home")
  plist="$home/Library/LaunchAgents/dev.mobihop.desktop.plist"
  uid=$(id -u "$user" 2>/dev/null || true)
  if [ -n "$uid" ]; then
    launchctl bootout "gui/$uid/dev.mobihop.desktop" >/dev/null 2>&1 || true
    launchctl asuser "$uid" launchctl bootout "gui/$uid/dev.mobihop.desktop" >/dev/null 2>&1 || true
  fi
  rm -f "$plist"
done

echo "== 删除应用与命令行 =="
rm -rf /Applications/MobiHop.app
rm -f /usr/local/bin/mobihop

if [ "$PURGE" -eq 1 ]; then
  echo "== --purge：删除配置、数据与日志 =="
  rm -rf "/Library/Application Support/MobiHop" "/Library/Logs/MobiHop"
  for home in /Users/*; do
    [ -d "$home" ] || continue
    rm -rf "$home/Library/Logs/MobiHop"
  done
else
  echo "已保留 /Library/Application Support/MobiHop 与日志（彻底清除请加 --purge）。"
fi
echo "MobiHop 已卸载。"
SH
chmod 755 "$PKG_STAGE/卸载 MobiHop.command"

cat > "$PKG_STAGE/使用说明.txt" <<EOF
MobiHop $VER · macOS ($ARCH)

1. 安装
   双击「安装 MobiHop.pkg」，按提示完成。安装器会：
   - 安装 /Applications/MobiHop.app（桌面托盘 + 命令行 mobihop）
   - 在 /usr/local/bin/mobihop 建立命令行链接
   - 写入默认配置 /Library/Application Support/MobiHop/node.toml（已存在则保留）
   - 注册并启动后台服务 LaunchDaemon：dev.mobihop.node（开机自启）
   - 为当前登录用户安装桌面托盘登录项：~/Library/LaunchAgents/dev.mobihop.desktop.plist

   未签名/无公证的分发包首次打开可能被 Gatekeeper 拦截：在「安装 MobiHop.pkg」上右键 → 打开；
   或执行：sudo installer -pkg "/Volumes/MobiHop $VER/安装 MobiHop.pkg" -target /

2. 使用
   - 菜单栏出现 MobiHop 图标；点击可打开「快速面板」与「完整控制台」。
   - 命令行：mobihop --help；服务状态：sudo launchctl print system/dev.mobihop.node
   - 配置文件：/Library/Application Support/MobiHop/node.toml
   - 数据目录：/Library/Application Support/MobiHop/data
   - 日志：/Library/Logs/MobiHop/{node.log,node.err.log}；桌面端日志 ~/Library/Logs/MobiHop/desktop.log
   - 内置插件：/Applications/MobiHop.app/Contents/Resources/plugins-bundled
     （file-transfer / remote-desktop / relay-deploy，首次启用请在插件页确认未签名包信任提示）

3. 远程桌面权限
   首次开启「远程桌面」插件并作为被控端时，macOS 会要求授权：
   「系统设置 → 隐私与安全性 → 屏幕录制 / 辅助功能」中允许 MobiHop（或 mobihop-rd-host）。
   授权后可能需要重启该插件进程。

4. 卸载
   双击 DMG 中的「卸载 MobiHop.command」；彻底删除配置与日志使用：
   sudo bash "/Volumes/MobiHop $VER/卸载 MobiHop.command" --purge
EOF

DMG_OUT="dist/installers/MobiHop-$VER-macos-$ARCH.dmg"
mkdir -p dist/installers
rm -f "$DMG_OUT"
hdiutil create -volname "MobiHop $VER" -srcfolder "$PKG_STAGE" -ov -format UDZO "$DMG_OUT" >/dev/null
echo "--- DMG ---"
ls -lh "$DMG_OUT"
hdiutil verify "$DMG_OUT"

if [ -n "$NOTARY_PROFILE" ]; then
  echo "== notarytool submit + staple =="
  xcrun notarytool submit "$DMG_OUT" --keychain-profile "$NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG_OUT"
fi

echo "--- artifact ---"
shasum -a 256 "$DMG_OUT"
echo "== done: $DMG_OUT"