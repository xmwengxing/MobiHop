# 生成安装包携带的「内置插件目录」。
#
# 输出结构（catalog.json 的 path 相对本目录）：
#   <OutDir>/catalog.json
#   <OutDir>/file-transfer/windows/...
#   <OutDir>/relay-deploy/windows/...
#   <OutDir>/remote-desktop/windows/...
#
# 三个官方内置插件（file-transfer / relay-deploy / remote-desktop）随安装包分发
# （relay-deploy 已收口为内置插件；原 remote-agent 已并入核心并删除）。
# 官方构建必须用发布私钥就地签名（D7，安装后按信任库严格校验）。私钥解析顺序：
#   -SigningKey 参数 > 环境变量 MHOP_PLUGIN_SIGN_KEY（路径或私钥文本）>
#   仓库外 .local/official-plugin-sign.key。私钥不进仓库，也不得打印。
# 仅本地开发可设 MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1 显式允许未签名内置包。
#
# 用法：
#   pwsh -File tools/stage-bundled-plugins.ps1 -OutDir target/bundled-plugins `
#     -Mobihop target/release/mobihop.exe
#   pwsh -File tools/stage-bundled-plugins.ps1 -OutDir ... -SkipBuild
#
# 前置：$Mobihop 必须是包含 `plugin hash` 子命令的构建（先 cargo build --release --bin mobihop）。

param(
    [string]$OutDir = "target\bundled-plugins",
    [string]$Mobihop = "target\release\mobihop.exe",
    [switch]$SkipBuild,
    # 只打包当前平台；目前支持 windows（remote-desktop 只有 Windows 包）。
    [string]$Platform = "",
    # 可选发布私钥（keygen 生成）。给出时对每个内置包就地签名（D4-B）；
    # 私钥不进仓库，由发布者在发布机提供。签名不改变包哈希。
    [string]$SigningKey = ""
)

$ErrorActionPreference = "Stop"

$script:TempKeyFile = $null

function Fail([string]$Message) {
    if ($script:TempKeyFile -and (Test-Path -LiteralPath $script:TempKeyFile)) {
        Remove-Item -LiteralPath $script:TempKeyFile -Force -ErrorAction SilentlyContinue
    }
    Write-Host "FAILED: $Message" -ForegroundColor Red
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path -LiteralPath $Mobihop)) {
    Fail "找不到 $Mobihop；先 cargo build --release --bin mobihop（plugin hash 需要新构建）"
}
$Mobihop = (Resolve-Path -LiteralPath $Mobihop).Path
if ($SigningKey) {
    if (-not (Test-Path -LiteralPath $SigningKey)) { Fail "找不到签名私钥 $SigningKey" }
    $SigningKey = (Resolve-Path -LiteralPath $SigningKey).Path
}
if (-not $SigningKey -and $env:MHOP_PLUGIN_SIGN_KEY) {
    $candidate = $env:MHOP_PLUGIN_SIGN_KEY.Trim()
    if (Test-Path -LiteralPath $candidate) {
        $SigningKey = (Resolve-Path -LiteralPath $candidate).Path
    } elseif ($candidate) {
        # Secret 通常保存私钥文本：落到仅本次进程使用的临时文件，结束/失败即删除。
        $script:TempKeyFile = Join-Path ([IO.Path]::GetTempPath()) ("mhop-plugin-sign-" + [guid]::NewGuid().ToString("N") + ".key")
        [IO.File]::WriteAllText($script:TempKeyFile, $candidate + "`n", [Text.UTF8Encoding]::new($false))
        $SigningKey = $script:TempKeyFile
    }
}
if (-not $SigningKey) {
    $defaultKey = Join-Path $root ".local\official-plugin-sign.key"
    if (Test-Path -LiteralPath $defaultKey) {
        $SigningKey = (Resolve-Path -LiteralPath $defaultKey).Path
    }
}
if (-not $SigningKey) {
    if ($env:MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS -eq "1") {
        Write-Host "WARNING: 未找到官方插件签名私钥；MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1 允许生成未签名内置包（仅限本地开发）" -ForegroundColor Yellow
    } else {
        Fail "缺少官方插件签名私钥：传入 -SigningKey、设置 MHOP_PLUGIN_SIGN_KEY，或放置 .local/official-plugin-sign.key（仅本地开发可设 MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1）"
    }
}

if (-not $Platform) {
    if ($IsWindows -or $env:OS -eq "Windows_NT") { $Platform = "windows" }
    elseif ($IsLinux) { $Platform = "linux" }
    elseif ($IsMacOS) { $Platform = "macos" }
    else { Fail "无法识别当前平台，请显式传 -Platform" }
}
if ($Platform -eq "linux") {
    Fail "Linux 内置插件包由 tools/build-linux.sh 统一构建并组装 catalog.json（file-transfer / relay-deploy / remote-desktop），不再由本脚本复制"
}
if ($Platform -notin @("windows", "macos")) {
    Fail "当前脚本只实现 windows / macos 内置包 staging"
}
$isMac = ($Platform -eq "macos")

$out = if ([IO.Path]::IsPathRooted($OutDir)) { $OutDir } else { Join-Path $root $OutDir }
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Force -Path $out | Out-Null

$entries = @()

function Stage-Plugin {
    param(
        [string]$Id,
        [string]$Slug,
        [string]$PackageDir,
        [string]$SourceDir
    )
    if (-not (Test-Path -LiteralPath $PackageDir)) {
        Fail "找不到可安装包 $PackageDir（先构建并 stage，或去掉 -SkipBuild）"
    }
    $dest = Join-Path $out (Join-Path $Slug $Platform)
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
    Copy-Item -LiteralPath $PackageDir -Destination $dest -Recurse -Force

    # D4-B：可选就地签名。签名块不参与包哈希，catalog 加载时从 Manifest 读 key id。
    if ($SigningKey) {
        # 捕获 stdout，避免其进入函数返回值把 catalog 条目污染成多余项。
        $signOutput = & $Mobihop plugin sign $dest --key $SigningKey 2>&1
        if ($LASTEXITCODE -ne 0) { Fail "plugin sign 失败：$dest（$signOutput）" }
        Write-Host ("  sign {0}: {1}" -f $Slug, ($signOutput | Select-Object -Last 1))
    }

    $hashOutput = & $Mobihop plugin hash $dest 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $hashOutput) {
        Fail "plugin hash 失败：$dest"
    }
    $hash = ($hashOutput | Select-Object -Last 1).ToString().Trim()
    if ($hash.Length -ne 64) { Fail "plugin hash 返回异常：$hash" }

    # 读取 Manifest 的版本/名称用于 catalog（只用于展示，安装时仍会复核）。
    $manifestText = Get-Content -LiteralPath (Join-Path $dest "mhop-plugin.toml") -Raw
    $version = [regex]::Match($manifestText, '(?m)^version = "([^"]+)"').Groups[1].Value
    if (-not $version) { Fail "Manifest 缺少 version：$dest" }

    # D7：catalog 记录签名 key id；加载时会与 Manifest 签名核对。
    $signatureKeyId = $null
    if ($SigningKey) {
        $inspectRaw = & $Mobihop plugin inspect $dest --json 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $inspectRaw) { Fail "plugin inspect --json 失败：$dest" }
        try {
            $inspect = ($inspectRaw -join "`n") | ConvertFrom-Json
            $signatureKeyId = $inspect.trust.keyId
        } catch {
            Fail "无法解析 plugin inspect --json 输出：$dest"
        }
        if (-not $signatureKeyId -or $signatureKeyId -notmatch '^[0-9A-Fa-f]{16}$') {
            Fail "签名后未读到 16 位 signatureKeyId：$dest"
        }
    }

    # dist/package 是构建产物；源 Manifest 的版本必须与包一致，避免把旧包当新版发。
    $sourceManifest = Join-Path (Join-Path $root $SourceDir) "plugin\mhop-plugin.toml"
    if (Test-Path -LiteralPath $sourceManifest) {
        $sourceText = Get-Content -LiteralPath $sourceManifest -Raw
        $sourceVersion = [regex]::Match($sourceText, '(?m)^version = "([^"]+)"').Groups[1].Value
        if ($sourceVersion -and $sourceVersion -ne $version) {
            Fail "$Id 的包版本 $version 与源 Manifest $sourceVersion 不一致；先重新构建并 stage（不要用 -SkipBuild 发旧包）"
        }
    }

    Write-Host ("  {0} v{1}  {2:N0} bytes  sha256={3}" -f $Id, $version, `
        ((Get-ChildItem -LiteralPath $dest -Recurse -File | Measure-Object -Sum Length).Sum), $hash)
    return [ordered]@{
        id      = $Id
        version = $version
        source  = $SourceDir
        path            = "$Slug/$Platform"
        sha256          = $hash
        signatureKeyId  = $signatureKeyId
    }
}

Write-Host "== stage bundled plugins ($Platform) ==" -ForegroundColor Cyan

# 1) 文件传输（Windows 包；Linux 包在同一插件的 build-linux.sh/stage-package-linux.sh）
$ftRoot = Join-Path $root "plugins\file-transfer"
if ($isMac) {
    $ftPkg = Join-Path $ftRoot "dist\package-macos"
    if (-not (Test-Path -LiteralPath $ftPkg)) {
        Fail "找不到 $ftPkg；macOS 包需在 macOS 上运行 plugins/file-transfer/scripts/build-macos.sh 与 stage-package-macos.sh 生成（或直接使用 macOS 上的 tools/build-macos.sh）"
    }
} else {
    if (-not $SkipBuild) {
        & pwsh -NoProfile -File (Join-Path $ftRoot "scripts\build-companion.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "file-transfer build-companion 失败" }
        & pwsh -NoProfile -File (Join-Path $ftRoot "scripts\stage-package.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "file-transfer stage-package 失败" }
    }
    $ftPkg = Join-Path $ftRoot "dist\package"
}
$ft = Stage-Plugin -Id "com.mobihop.file-transfer" -Slug "file-transfer" `
    -PackageDir $ftPkg -SourceDir "plugins/file-transfer"
$entries += $ft

# 2) 远程桌面（Windows 包 / macOS 包需预先生成 dist\package-macos）
$rdRoot = Join-Path $root "plugins\remote-desktop"
if ($isMac) {
    $rdPkg = Join-Path $rdRoot "dist\package-macos"
    if (-not (Test-Path -LiteralPath $rdPkg)) {
        Fail "找不到 $rdPkg；macOS 包需在 macOS 上运行 plugins/remote-desktop/scripts/build-macos.sh 生成（或直接使用 macOS 上的 tools/build-macos.sh）"
    }
} else {
    if (-not $SkipBuild) {
        & pwsh -NoProfile -File (Join-Path $rdRoot "scripts\build-companion.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "remote-desktop build-companion 失败" }
        & pwsh -NoProfile -File (Join-Path $rdRoot "scripts\stage-package.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "remote-desktop stage-package 失败" }
    }
    $rdPkg = Join-Path $rdRoot "dist\package"
}
$rd = Stage-Plugin -Id "com.mobihop.remote-desktop" -Slug "remote-desktop" `
    -PackageDir $rdPkg -SourceDir "plugins/remote-desktop"
$entries += $rd

# 3) 中继部署（Phase 3：官方盲中继 / 自建中继部署与优选 IP 插件）
$relayRoot = Join-Path $root "plugins\relay-deploy"
if ($isMac) {
    $relayPkg = Join-Path $relayRoot "dist\package-macos"
    if (-not (Test-Path -LiteralPath $relayPkg)) {
        Fail "找不到 $relayPkg；macOS 包需在 macOS 上运行 plugins/relay-deploy/scripts/build-macos.sh 与 stage-package-macos.sh 生成（或直接使用 macOS 上的 tools/build-macos.sh）"
    }
} else {
    if (-not $SkipBuild) {
        & pwsh -NoProfile -File (Join-Path $relayRoot "scripts\build-companion.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "relay-deploy build-companion 失败" }
        & pwsh -NoProfile -File (Join-Path $relayRoot "scripts\stage-package.ps1")
        if ($LASTEXITCODE -ne 0) { Fail "relay-deploy stage-package 失败" }
    }
    $relayPkg = Join-Path $relayRoot "dist\package"
}
$relay = Stage-Plugin -Id "com.mobihop.relay-deploy" -Slug "relay-deploy" `
    -PackageDir $relayPkg -SourceDir "plugins/relay-deploy"
$entries += $relay

$catalog = [ordered]@{
    schemaVersion = 1
    name          = "MobiHop 官方内置插件"
    entries       = @(
        foreach ($entry in $entries) {
            $item = [ordered]@{
                id          = $entry.id
                version     = $entry.version
                description = "MobiHop 官方内置插件（$($entry.source)）"
                publisher   = "MobiHop"
                platforms   = [ordered]@{
                    $Platform = [ordered]@{
                        path   = $entry.path
                        sha256 = $entry.sha256
                    }
                }
            }
            if ($entry.signatureKeyId) { $item.signatureKeyId = $entry.signatureKeyId }
            $item
        }
    )
}
$catalogPath = Join-Path $out "catalog.json"
# 明确写无 BOM 的 UTF-8：`Set-Content -Encoding utf8` 在 Windows PowerShell 5.1 会带 BOM，
# 而控制面用 serde_json 直接按字节解析 catalog.json，BOM 会导致内置目录加载失败。
$catalogJson = ($catalog | ConvertTo-Json -Depth 6) + "`n"
[System.IO.File]::WriteAllText($catalogPath, $catalogJson, [System.Text.UTF8Encoding]::new($false))
Write-Host "`n== catalog ==" -ForegroundColor Cyan
Get-Content -LiteralPath $catalogPath
if ($script:TempKeyFile -and (Test-Path -LiteralPath $script:TempKeyFile)) {
    Remove-Item -LiteralPath $script:TempKeyFile -Force -ErrorAction SilentlyContinue
}
Write-Host "`n-> $catalogPath"
