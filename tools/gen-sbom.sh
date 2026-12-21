#!/usr/bin/env bash
# 生成 MobiHop 的 SBOM（软件物料清单）与第三方许可证清单。
#
# 用法（仓库根目录）：
#   bash tools/gen-sbom.sh [输出目录]
#
# 产物：
#   <out>/sbom.spdx.json        SPDX 2.3 JSON 格式 SBOM
#   <out>/sbom.cdx.json         CycloneDX JSON 格式 SBOM
#   <out>/THIRD-PARTY-LICENSES.txt  依赖许可证清单
#   <out>/sbom.spdx.json.sha256 校验和
#
# 纪律：
# - SBOM 必须覆盖**全部**直接与间接依赖（含 build/dev 依赖）；
# - 工具不可用时**明确失败**，不产出残缺文件（避免"有文件但内容不全"的假象）。

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:-$ROOT/dist/sbom}"

# ---------------------------------------------------------------- python 探测
# Windows 上 `python3` 可能是 Microsoft Store 存根（执行即弹商店、无输出）。
# 因此优先探测真正可用的解释器：python3 → python → py -3。
PY=""
for cand in python3 python; do
  if command -v "$cand" >/dev/null 2>&1; then
    # 用「打印版本号」验证它真能执行（而非存根）。
    if "$cand" -c 'import sys; sys.exit(0)' >/dev/null 2>&1; then
      PY="$cand"
      break
    fi
  fi
done
if [ -z "$PY" ] && command -v py >/dev/null 2>&1; then
  if py -3 -c 'import sys; sys.exit(0)' >/dev/null 2>&1; then
    PY="py -3"
  fi
fi
if [ -z "$PY" ]; then
  echo "错误：未找到可用的 Python 解释器（需要 python3 或 python）" >&2
  echo "      Windows 上请安装 Python 并确保 python3 不是 Microsoft Store 存根。" >&2
  exit 1
fi
echo "==> 使用 Python: $PY"

mkdir -p "$OUT"

cd "$ROOT"

# ---------------------------------------------------------------- cargo metadata
echo "==> 采集 cargo metadata"
CARGO_META="$(mktemp)"
trap 'rm -f "$CARGO_META"' EXIT
cargo metadata --format-version 1 --all-features > "$CARGO_META"

PKG_COUNT="$($PY - "$CARGO_META" <<'PY'
import json, sys
meta = json.load(open(sys.argv[1], encoding="utf-8"))
print(len(meta.get("packages", [])))
PY
)"
echo "    依赖包总数: $PKG_COUNT"

# ---------------------------------------------------------------- SPDX 2.3
echo "==> 生成 SPDX 2.3 SBOM"
$PY - "$CARGO_META" "$OUT/sbom.spdx.json" <<'PY'
import json, sys, hashlib, datetime

meta = json.load(open(sys.argv[1], encoding="utf-8"))
out_path = sys.argv[2]
root = meta["workspace_root"]

packages = []
relationships = []
seen_spdx = set()

def spdx_id(pkg):
    # SPDXID 必须匹配 [a-zA-Z0-9.\-]+ ；用包名+版本并去非法字符。
    raw = f"{pkg['name']}-{pkg['version']}"
    cleaned = "".join(c if (c.isalnum() or c in ".-") else "-" for c in raw)
    return "SPDXRef-Package-" + cleaned

for pkg in meta.get("packages", []):
    pid = spdx_id(pkg)
    if pid in seen_spdx:
        continue
    seen_spdx.add(pid)
    checksums = []
    for c in pkg.get("checksums", []) or []:
        if c.get("algorithm") in ("SHA256", "SHA-256"):
            checksums.append({"algorithm": "SHA256", "checksumValue": c["value"]})
    packages.append({
        "name": pkg["name"],
        "SPDXID": pid,
        "versionInfo": pkg["version"],
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": pkg.get("license") or "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "checksums": checksums,
        "externalRefs": [
            {
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
            }
        ],
    })

# 关系：workspace root 依赖每个包
root_id = "SPDXRef-RootPackage"
relationships.append({
    "spdxElementId": root_id,
    "relatedSpdxElement": "SPDXRef-DOCUMENT",
    "relationshipType": "DESCRIBES",
})
for pkg in meta.get("packages", []):
    relationships.append({
        "spdxElementId": root_id,
        "relatedSpdxElement": spdx_id(pkg),
        "relationshipType": "DEPENDS_ON",
    })

doc = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "mobihop",
    "documentNamespace": f"https://example.invalid/mobihop/sbom/{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}",
    "creationInfo": {
        "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "creators": ["Tool: MobiHop-gen-sbom.sh"],
    },
    "packages": packages,
    "relationships": relationships,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, ensure_ascii=False)
print(f"    SPDX 包数: {len(packages)}")
PY

# ---------------------------------------------------------------- CycloneDX
echo "==> 生成 CycloneDX SBOM"
$PY - "$CARGO_META" "$OUT/sbom.cdx.json" <<'PY'
import json, sys, datetime

meta = json.load(open(sys.argv[1], encoding="utf-8"))
out_path = sys.argv[2]

components = []
for pkg in meta.get("packages", []):
    components.append({
        "type": "library",
        "bom-ref": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
        "licenses": ([{"license": {"id": pkg["license"]}}] if pkg.get("license") else []),
        "scope": "required",
    })

workspace_version = next(
    (pkg["version"] for pkg in meta.get("packages", []) if pkg["name"] == "mobihop-cli"),
    "0.0.1",
)

doc = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": f"urn:uuid:{meta['workspace_members'][0].replace('-', '')[:0] or '0'}",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tools": [{"vendor": "MobiHop", "name": "gen-sbom.sh"}],
        "component": {
            "type": "application",
            "bom-ref": f"pkg:cargo/mobihop@{workspace_version}",
            "name": "mobihop",
            "version": workspace_version,
        },
    },
    "components": components,
}
doc["serialNumber"] = "urn:uuid:" + __import__("uuid").uuid4().hex
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(doc, f, indent=2, ensure_ascii=False)
print(f"    CycloneDX 组件数: {len(components)}")
PY

# ---------------------------------------------------------------- 许可证清单
echo "==> 生成第三方许可证清单"
$PY - "$CARGO_META" "$OUT/THIRD-PARTY-LICENSES.txt" <<'PY'
import json, sys, collections

meta = json.load(open(sys.argv[1], encoding="utf-8"))
out_path = sys.argv[2]

by_license = collections.defaultdict(list)
for pkg in meta.get("packages", []):
    lic = pkg.get("license") or "NOASSERTION"
    by_license[lic].append(f"{pkg['name']} {pkg['version']}")

lines = [
    "MobiHop 第三方依赖许可证清单",
    "=" * 60,
    "本清单由 `cargo metadata` 自动生成，覆盖全部直接与间接依赖。",
    "SPDX SBOM: sbom.spdx.json / sbom.cdx.json",
    "",
]
for lic in sorted(by_license):
    names = sorted(by_license[lic])
    lines.append(f"## {lic}  ({len(names)} 个包)")
    lines.append("-" * 60)
    for n in names:
        lines.append(f"  - {n}")
    lines.append("")

with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))
print(f"    许可证种类: {len(by_license)}")
for lic in sorted(by_license):
    print(f"      {lic}: {len(by_license[lic])}")
PY

# ---------------------------------------------------------------- 校验和
echo "==> 生成校验和"
(cd "$OUT" && sha256sum sbom.spdx.json sbom.cdx.json THIRD-PARTY-LICENSES.txt > SHA256SUMS.txt)

echo ""
echo "SBOM 输出目录: $OUT"
ls -la "$OUT"
