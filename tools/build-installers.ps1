# MobiHop 本地一键构建安装包（Windows 宿主 + WSL Ubuntu）
#
# 用途：无需 ECS / 远程设备，本地直接产出 Windows NSIS 安装版 + Linux deb 安装版。
#
# 前置条件（已在本机就绪）：
#   - WSL Ubuntu：cargo 1.99.1 / rustc / dpkg-deb / gcc
#   - Windows：NSIS 3.13（winget install NSIS.NSIS）
#   - Windows：release 二进制 target/release/mobihop.exe
#
# 用法（仓库根目录，PowerShell）：
#   powershell -File tools/build-installers.ps1
#   powershell -File tools/build-installers.ps1 -Version 0.1.0 -SkipWindows  # 只建 Linux
#
# 产出：dist/installers/MobiHop-<ver>-windows-setup.exe 与 MobiHop-<ver>-linux-amd64.deb
param(
  [string]$Version = '',
  [string]$WslDistro = 'Ubuntu',
  [string]$WslUser = '',
  [switch]$SkipWindows,
  [switch]$SkipLinux,
  [string]$WintunArchive = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

# 官方默认盲中继端点与优选清单验签公钥（唯一真源：tools/official-edge.json）。
# 非秘密；未配置时开源构建仍可成功，只是官方模式在 UI 中降级为不可用。
$officialEdgeFile = Join-Path $root 'tools\official-edge.json'
if (Test-Path -LiteralPath $officialEdgeFile) {
  $officialEdge = Get-Content -LiteralPath $officialEdgeFile -Raw | ConvertFrom-Json
  $edgeHost = [string]$env:MHOP_OFFICIAL_EDGE_HOST
  if ($edgeHost) { $env:MHOP_OFFICIAL_EDGE_URL = "wss://$edgeHost" } else { $env:MHOP_OFFICIAL_EDGE_URL = [string]$officialEdge.url }
  $env:MHOP_OFFICIAL_EDGE_PUBKEY = [string]$officialEdge.pubkey
  Write-Host "== official edge: $($env:MHOP_OFFICIAL_EDGE_URL) (pubkey $($env:MHOP_OFFICIAL_EDGE_PUBKEY.Substring(0, 8))…)"
}
if (-not $Version) {
  $manifest = Get-Content -LiteralPath (Join-Path $root 'Cargo.toml') -Raw
  $workspacePackage = [regex]::Match($manifest, '(?ms)^\[workspace\.package\]\s*(.*?)(?=^\[|\z)')
  $versionField = [regex]::Match($workspacePackage.Groups[1].Value, '(?m)^version\s*=\s*"([^"]+)"')
  if (-not $versionField.Success) { throw 'Workspace package version not found; use -Version' }
  $Version = $versionField.Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$') { throw 'Invalid installer version' }
$outDir = Join-Path $root 'dist\installers'
New-Item -ItemType Directory -Force $outDir | Out-Null

# ------------------------------------------------------------------ 前端产物
# `ui/dist` 是构建产物**不入库**，但 `crates/mhop-rpc/build.rs` 会把它内嵌进二进制。
# 打包前必须重建：否则安装包里带的是旧界面，而编译期不会报错。
Write-Host "`n== [UI] build embedded console =="
$uiDir = Join-Path $root 'ui'
Push-Location $uiDir
try {
  if (-not (Test-Path 'node_modules')) {
    Write-Host '  ui/node_modules 缺失 -> npm ci'
    & npm ci
    if ($LASTEXITCODE -ne 0) { throw 'npm ci failed' }
  }
  & npm run build
  if ($LASTEXITCODE -ne 0) { throw 'npm run build failed' }
} finally { Pop-Location }

# 路径转换：Windows -> WSL (/mnt/e/...)
function To-Wsl([string]$p) {
  ($p -replace '\\', '/' -replace '^([A-Za-z]):', '/mnt/$1').ToLower()
}
$wslSrc = To-Wsl $root
$wslOut = To-Wsl $outDir
# WSL 原生 target 目录（避开 /mnt 的 9P 慢文件系统）；用户名可通过 -WslUser 覆盖
$wslUser = if ($WslUser) { $WslUser } elseif ($env:MH_WSL_USER) { $env:MH_WSL_USER } else { (wsl.exe -e id -un 2>$null | Select-Object -First 1).Trim() }
if (-not $wslUser) { throw '无法确定 WSL 用户名，请使用 -WslUser 或设置 MH_WSL_USER' }
$wslTarget = "/home/$wslUser/mh-local-target"
$toolchain = '1.99.1-x86_64-unknown-linux-gnu'

function Invoke-Wsl([string]$script) {
  # 脚本用单引号 here-string 构造，避免 PowerShell 展开 $ 变量；
  # 用 base64 传递避免多层引号转义。
  $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($script))
  & wsl -d $WslDistro -- bash -c "echo $b64 | base64 -d | bash"
  if ($LASTEXITCODE -ne 0) { throw "WSL command failed" }
}

# ------------------------------------------------------------------ Linux deb
if (-not $SkipLinux) {
  Write-Host "`n== [Linux] WSL tools/build-linux.sh (full deb: CLI + desktop + bundled plugins) =="
  # 统一入口 tools/build-linux.sh：编译主二进制/桌面端/三个插件、组装 plugins-bundled 与 catalog，
  # 调 mobihop-bundle 生成完整 deb 树、按实测回填 libc6 下限与桌面依赖并 dpkg-deb 打包。
  # `set -eo pipefail` 保证编译/打包失败不会被管道吞掉后拿旧 deb 充数。
  $officialExports = ''
  if ($env:MHOP_OFFICIAL_EDGE_URL -and $env:MHOP_OFFICIAL_EDGE_PUBKEY) {
    $officialExports = @"
export MHOP_OFFICIAL_EDGE_URL='$($env:MHOP_OFFICIAL_EDGE_URL)'
export MHOP_OFFICIAL_EDGE_PUBKEY='$($env:MHOP_OFFICIAL_EDGE_PUBKEY)'
"@
  }
  # 官方插件签名私钥只通过环境注入 WSL，不落仓库；用于 Linux 内置插件就地签名（D7）。
  $pluginSigningExport = ''
  $pluginKeyMaterial = $null
  if ($env:MHOP_PLUGIN_SIGN_KEY) {
    $candidate = $env:MHOP_PLUGIN_SIGN_KEY.Trim()
    if (Test-Path -LiteralPath $candidate) {
      $pluginKeyMaterial = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $candidate).Path)
    } elseif ($candidate) {
      $pluginKeyMaterial = $candidate
    }
  }
  if (-not $pluginKeyMaterial) {
    $defaultPluginKey = Join-Path $root '.local\official-plugin-sign.key'
    if (Test-Path -LiteralPath $defaultPluginKey) {
      $pluginKeyMaterial = [IO.File]::ReadAllText($defaultPluginKey)
    }
  }
  if ($pluginKeyMaterial) {
    $pluginKeyB64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($pluginKeyMaterial))
    $pluginSigningExport = "export MHOP_PLUGIN_SIGN_KEY_B64='$pluginKeyB64'"
  } elseif ($env:MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS -eq '1') {
    $pluginSigningExport = "export MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS='1'"
  } else {
    throw 'Official plugin signing key not found: set MHOP_PLUGIN_SIGN_KEY or place .local/official-plugin-sign.key (dev-only override: MHOP_ALLOW_UNSIGNED_BUNDLED_PLUGINS=1)'
  }

  $linuxBuild = @"
set -eo pipefail
export RUSTUP_TOOLCHAIN=$toolchain
export CARGO_TARGET_DIR=$wslTarget
export MHOP_DESKTOP_TARGET_DIR=/home/$wslUser/mh-desktop-target
$officialExports
$pluginSigningExport
cd $wslSrc
bash tools/build-linux.sh --version $Version --out $wslOut
"@
  Invoke-Wsl $linuxBuild
  Write-Host "  -> $outDir\MobiHop-$Version-linux-amd64.deb"
}

# ------------------------------------------------------------------ Windows NSIS
if (-not $SkipWindows) {
  if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'X64') {
    throw 'The current Windows installer and Wintun payload target AMD64 only.'
  }
  Write-Host "`n== [Windows] prepare verified Wintun payload =="
  $winDir = Join-Path $root "target\build-installers\win\$([guid]::NewGuid().ToString('N'))"
  & (Join-Path $PSScriptRoot 'stage-wintun.ps1') -Destination $winDir -Archive $WintunArchive -BundleVersion $Version

  # 重新构建 Windows release 二进制：上面刚重建了 ui/dist，
  # 直接复用旧 exe 会把旧界面打进安装包。
  Write-Host "`n== [Windows] cargo build --release (embed fresh UI) =="
  & cargo build --release --bin mobihop
  if ($LASTEXITCODE -ne 0) { throw 'cargo build (windows) failed' }

  Write-Host "`n== [Windows] prepare NSIS materials =="
  $desktopDir = Join-Path $root 'crates\mhop-desktop'
  $desktopExe = Join-Path $desktopDir 'target\release\mhop-desktop.exe'
  # **托盘 exe 必须和 Rust 源码同步**：窗口比例、工作区上限、托盘菜单都在 Rust 里。
  # 旧脚本只检查两个前端文件并在过期时「警告但不重编」，结果安装包里可能是旧窗口壳
  # （本次真机就是这样漏的）。这里改成检测到缺失/过期就**自动重编**。
  $desktopInputs = @()
  if (Test-Path (Join-Path $desktopDir 'src')) {
    $desktopInputs += Get-ChildItem (Join-Path $desktopDir 'src') -Recurse -File -Filter '*.rs'
  }
  # ACL / 权限清单也必须参与过期判断：只改 capabilities 或 build.rs 时
  # Tauri 会重新生成 ACL，但 exe 时间戳仍是旧的；漏掉就会把「按钮被 ACL 拒绝」
  # 的旧壳打进安装包。
  foreach ($name in @('Cargo.toml', 'tauri.conf.json', 'build.rs')) {
    $p = Join-Path $desktopDir $name
    if (Test-Path $p) { $desktopInputs += Get-Item $p }
  }
  foreach ($dirName in @('capabilities', 'permissions')) {
    $p = Join-Path $desktopDir $dirName
    if (Test-Path $p) { $desktopInputs += Get-ChildItem $p -Recurse -File }
  }
  $needDesktopBuild = -not (Test-Path $desktopExe)
  if (-not $needDesktopBuild) {
    $exeTime = (Get-Item $desktopExe).LastWriteTime
    $newest = $desktopInputs | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($newest -and $newest.LastWriteTime -gt $exeTime) {
      Write-Host "  desktop shell source newer than exe ($($newest.Name)) -> rebuild"
      $needDesktopBuild = $true
    }
  }
  if ($needDesktopBuild) {
    Push-Location $desktopDir
    try {
      & cargo build --release --bin mhop-desktop
      if ($LASTEXITCODE -ne 0) { throw 'cargo build (desktop) failed' }
    } finally { Pop-Location }
  }
  # 内置插件目录（Windows 包）：由 stage-bundled-plugins.ps1 用官方私钥就地签名（D7），
  # 安装后按本地信任库严格校验；这里把 catalog.json + 已签名包放进安装目录。
  Write-Host "`n== [Windows] stage bundled plugins =="
  $stageBundled = Join-Path $PSScriptRoot 'stage-bundled-plugins.ps1'
  & pwsh -NoProfile -File $stageBundled -OutDir (Join-Path $winDir 'plugins-bundled') `
      -Mobihop (Join-Path $root 'target\release\mobihop.exe')
  if ($LASTEXITCODE -ne 0) { throw 'bundled plugin staging failed' }
  if (Test-Path $desktopExe) {
    # 客户端套装：守护进程(mobihop.exe) + 托盘 GUI(mhop-desktop.exe)。
    & cargo run -q -p mobihop-bundle -- --target windows --version $Version --desktop-exe mhop-desktop.exe --out $winDir --docs $root --bundled-dir plugins-bundled | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows bundle generation failed' }
    Copy-Item $desktopExe (Join-Path $winDir 'mhop-desktop.exe') -Force
    Write-Host "  client bundle: daemon + desktop tray"
  } else {
    & cargo run -q -p mobihop-bundle -- --target windows --version $Version --out $winDir --docs $root --bundled-dir plugins-bundled | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Windows bundle generation failed' }
    Write-Host "  daemon-only bundle (desktop exe not built)"
  }
  $daemon = Join-Path $root 'target\release\mobihop.exe'
  $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($daemon))
  try {
    if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'mobihop.exe is not a PE executable' }
    $reader.BaseStream.Position = 0x3C
    $reader.BaseStream.Position = $reader.ReadUInt32()
    if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
      throw 'mobihop.exe is not AMD64; refuse to package it with the AMD64 Wintun DLL'
    }
  } finally { $reader.Dispose() }
  Copy-Item -LiteralPath $daemon -Destination (Join-Path $winDir 'mobihop.exe') -Force
  # node.toml.default 已由 mobihop-bundle 按 spec 直接写出（客户端套装含 local_api_listen），
  # 不再从 Linux 打包树拷贝，避免覆盖成守护进程版配置。

  Write-Host "== [Windows] makensis compile =="
  $makensis = 'C:\Program Files (x86)\NSIS\makensis.exe'
  if (-not (Test-Path $makensis)) { throw 'NSIS not found (winget install NSIS.NSIS)' }
  Push-Location $winDir
  try {
    & $makensis /V1 "MobiHop-$Version-windows-setup.nsi" 2>&1 | Select-Object -Last 3
    if ($LASTEXITCODE -ne 0) { throw 'makensis failed' }
  } finally { Pop-Location }
  Copy-Item (Join-Path $winDir "MobiHop-$Version-windows-setup.exe") (Join-Path $outDir "MobiHop-$Version-windows-setup.exe") -Force
  Write-Host "  -> $outDir\MobiHop-$Version-windows-setup.exe"
}

Write-Host "`n== Done =="
$packages = Get-ChildItem -LiteralPath $outDir -File | Where-Object { $_.Extension -in '.exe', '.deb', '.pkg' } | Sort-Object Name
$checksums = foreach ($package in $packages) {
  $hash = (Get-FileHash -LiteralPath $package.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  Write-Host ("  {0}  {1} bytes  sha256={2}" -f $package.Name, $package.Length, $hash)
  "${hash}  $($package.Name)"
}
if ($checksums) {
  $checksums | Set-Content -LiteralPath (Join-Path $outDir 'SHA256SUMS.txt') -Encoding ascii
}
