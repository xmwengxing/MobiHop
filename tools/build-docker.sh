#!/bin/bash
# 构建 MobiHop 容器节点镜像并导出离线 docker-load 归档（每架构一个 tar + SHA256）。
#
# 用法（在仓库根目录）：
#   bash tools/build-docker.sh                         # 构建 amd64/arm64/armv7 离线 tar
#   bash tools/build-docker.sh --platforms linux/amd64 # 只构建指定架构（空格分隔可多个）
#   bash tools/build-docker.sh --load                  # 额外把各架构镜像加载到本地 docker
#   bash tools/build-docker.sh --version 0.2.0 --out dist/installers
#   bash tools/build-docker.sh --build-arg APT_MIRROR=http://mirrors.aliyun.com
#
# 输出：<out>/MobiHop-<version>-docker-<arch>.tar（可 `docker load -i`）
# 以及更新/追加 <out>/MobiHop-<version>-docker-SHA256SUMS.txt。
# 依赖：docker（buildx 插件）；多架构构建由 Dockerfile 内 zig 交叉编译 + 交叉解包
# 目标架构运行时 deb 完成，不需要 QEMU/binfmt。若需在 amd64 主机运行 ARM 容器，
# 再安装 binfmt：`docker run --privileged --rm tonistiigi/binfmt --install arm64,arm`。
# 可选构建参数（可重复传入 --build-arg）：
#   APT_MIRROR=http://mirrors.aliyun.com     deb.debian.org 不稳定时替换 Debian 源
#   RUNTIME_BASE=... / BUILDER_BASE=... / UI_BASE=...   使用镜像站或内部仓库的基础镜像
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(grep -m1 '^version = ' Cargo.toml | sed 's/.*"\(.*\)".*/\1/' | tr -d '\r')
OUT_DIR="$ROOT/dist/installers"
PLATFORMS="linux/amd64 linux/arm64 linux/arm/v7"
IMAGE_REPO="${MHOP_DOCKER_IMAGE:-mobihop/node}"
LOAD=0
BUILD_ARGS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION=$2; shift 2 ;;
        --out) OUT_DIR=$2; shift 2 ;;
        --platforms) PLATFORMS=$2; shift 2 ;;
        --image) IMAGE_REPO=$2; shift 2 ;;
        --build-arg) BUILD_ARGS+=("--build-arg" "$2"); shift 2 ;;
        --load) LOAD=1; shift ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "未知参数：$1" >&2; exit 2 ;;
    esac
done

mkdir -p "$OUT_DIR"
SUMS="$OUT_DIR/MobiHop-$VERSION-docker-SHA256SUMS.txt"
: > "$SUMS"
FAIL=0

for platform in $PLATFORMS; do
    case "$platform" in
        linux/amd64) arch=amd64 ;;
        linux/arm64) arch=arm64 ;;
        linux/arm/v7) arch=armv7 ;;
        *) echo "不支持的平台：$platform（支持 linux/amd64 linux/arm64 linux/arm/v7）" >&2; exit 2 ;;
    esac
    tag="$IMAGE_REPO:$VERSION-$arch"
    tar="$OUT_DIR/MobiHop-$VERSION-docker-$arch.tar"
    echo "==> 构建 $platform（$tag）"
    if docker buildx build \
        --platform "$platform" \
        -f deploy/Dockerfile.node \
        ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"} \
        -t "$tag" \
        --output "type=docker,dest=$tar" \
        "$ROOT"; then
        if [ "$LOAD" = 1 ]; then
            echo "==> 加载 $tag 到本地 docker"
            docker load -i "$tar"
        fi
        sum=$(sha256sum "$tar" | awk '{print $1}')
        size=$(stat -c %s "$tar" 2>/dev/null || stat -f %z "$tar")
        echo "$sum  $(basename "$tar")  ($size bytes)" | tee -a "$SUMS"
    else
        echo "!! $platform 构建失败" >&2
        FAIL=1
    fi
done

if [ "$FAIL" != 0 ]; then
    echo "部分架构构建失败，详见上方日志" >&2
    exit 1
fi
echo "完成：离线镜像归档在 $OUT_DIR，校验清单位于 $SUMS"