#!/usr/bin/env bash
# Render a plugin package manifest from the shared source manifest plus a
# per-platform fragment (plugins/<plugin>/plugin/platform/<os>.toml).
#
# Usage: tools/render-plugin-manifest.sh <plugin-root> <windows|linux|macos> <out-file>
#
# Fragment format: top-level `key = value` lines (blank lines and `#` comments
# are ignored). Each fragment key must already exist at the top level of the
# source manifest; the source line is replaced in place. This keeps the source
# manifest readable as the canonical Windows manifest for host builds/tests.
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <plugin-root> <windows|linux|macos> <out-file>" >&2
  exit 2
fi

PLUGIN_ROOT="$1"
OS_NAME="$2"
OUT="$3"

case "$OS_NAME" in
  windows|linux|macos) ;;
  *)
    echo "render-plugin-manifest: unsupported os '$OS_NAME' (expected windows|linux|macos)" >&2
    exit 2
    ;;
esac

BASE="$PLUGIN_ROOT/plugin/mhop-plugin.toml"
FRAGMENT="$PLUGIN_ROOT/plugin/platform/$OS_NAME.toml"
[ -f "$BASE" ] || { echo "render-plugin-manifest: missing source manifest: $BASE" >&2; exit 1; }
[ -f "$FRAGMENT" ] || { echo "render-plugin-manifest: missing platform fragment: $FRAGMENT" >&2; exit 1; }

OUT_DIR="$(dirname "$OUT")"
mkdir -p "$OUT_DIR"
TMP="$OUT.tmp.$$"
trap 'rm -f "$TMP"' EXIT

awk -v frag="$FRAGMENT" -v base="$BASE" '
  BEGIN {
    n = 0
    err = 0
    top = 1
    while ((getline raw < frag) > 0) {
      line = raw
      sub(/^[ \t]+/, "", line)
      sub(/[ \t\r]+$/, "", line)
      if (line == "" || substr(line, 1, 1) == "#") continue
      if (line !~ /^[A-Za-z0-9_]+[ \t]*=/) {
        printf("render-plugin-manifest: invalid fragment line in %s: %s\n", frag, line) > "/dev/stderr"
        err = 2
        continue
      }
      key = line
      sub(/[ \t]*=.*/, "", key)
      if (key in frag_line) {
        printf("render-plugin-manifest: duplicate fragment key %s in %s\n", key, frag) > "/dev/stderr"
        err = 2
        continue
      }
      frag_line[key] = line
      keys[++n] = key
    }
    close(frag)
    if (err == 0 && n == 0) {
      printf("render-plugin-manifest: fragment %s has no keys\n", frag) > "/dev/stderr"
      err = 2
    }
  }
  err != 0 { next }
  {
    line = $0
    sub(/\r$/, "", line)
    if (top && line ~ /^\[/) top = 0
    if (top && line ~ /^[A-Za-z0-9_]+[ \t]*=/) {
      key = line
      sub(/[ \t]*=.*/, "", key)
      if (key in frag_line) {
        if (key in replaced) {
          printf("render-plugin-manifest: duplicate top-level key %s in %s\n", key, base) > "/dev/stderr"
          err = 2
          next
        }
        print frag_line[key]
        replaced[key] = 1
        next
      }
    }
    print line
  }
  END {
    if (err == 0) {
      for (i = 1; i <= n; i++) {
        if (!(keys[i] in replaced)) {
          printf("render-plugin-manifest: fragment key %s from %s not found at top level of %s\n", keys[i], frag, base) > "/dev/stderr"
          err = 2
        }
      }
    }
    exit err
  }
' "$BASE" > "$TMP"

mv -f "$TMP" "$OUT"
trap - EXIT