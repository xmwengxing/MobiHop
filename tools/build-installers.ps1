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
#   powershell -File tools/build-installers.ps1 -WindowsArch amd64,arm64 -SkipLinux  # Windows 双架构矩阵
#   powershell -File tools/build-installers.ps1 -WindowsArch all -SkipLinux
#   powershell -File tools/build-installers.ps1 -Version 0.1.0 -SkipWindows  # 只建 Linux
#
# 产出：
#   dist/installers/MobiHop-<ver>-windows-setup.exe        (amd64)
#   dist/installers/MobiHop-<ver>-windows-arm64-setup.exe  (arm64)
#   dist/installers/MobiHop-<ver>-linux-amd64.deb
param(
  [string]$Version = '',
  [string]$WslDistro = 'Ubuntu',
  [string]$WslUser = '',
  [switch]$SkipWindows,
  [switch]$SkipLinux,
  [string[]]$WindowsArch = @(),
  [string]$WintunArchive = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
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
$pluginSigningExport
cd $wslSrc
bash tools/build-linux.sh --version $Version --out $wslOut
"@
  Invoke-Wsl $linuxBuild
  Write-Host "  -> $outDir\MobiHop-$Version-linux-amd64.deb"
}

# ------------------------------------------------------------------ Windows NSIS
if (-not $SkipWindows) {
  function Get-HostWindowsArch {
    $osArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    if ($osArch -eq 'Arm64') { return 'arm64' }
    if ($osArch -eq 'X64') { return 'amd64' }
    throw "Unsupported Windows host architecture: $osArch (supported: amd64, arm64)"
  }

  function Normalize-WindowsArchList([string[]]$Requested, [string]$NativeArch) {
    $items = @()
    if (-not $Requested -or $Requested.Count -eq 0) {
      $items = @($NativeArch)
    } else {
      foreach ($raw in $Requested) {
        foreach ($part in ($raw -split ',')) {
          $value = $part.Trim().ToLowerInvariant()
          if (-not $value) { continue }
          if ($value -in @('all', 'both')) {
            $items += 'amd64'
            $items += 'arm64'
          } elseif ($value -in @('amd64', 'x64', 'x86_64')) {
            $items += 'amd64'
          } elseif ($value -in @('arm64', 'aarch64')) {
            $items += 'arm64'
          } else {
            throw "Unsupported Windows architecture: $part (supported: amd64, arm64, all)"
          }
        }
      }
      $items = @($items | Select-Object -Unique)
      if ($items.Count -eq 0) { $items = @($NativeArch) }
    }
    return $items
  }

  function Assert-PeMachine([string]$Path, [string]$ExpectedArch) {
    if (-not (Test-Path -LiteralPath $Path)) { throw "Missing PE file: $Path" }
    $expected = if ($ExpectedArch -eq 'arm64') { 0xAA64 } else { 0x8664 }
    $stream = [IO.File]::OpenRead($Path)
    try {
      $reader = [IO.BinaryReader]::new($stream)
      try {
        if ($stream.Length -lt 0x40 -or $reader.ReadUInt16() -ne 0x5A4D) {
          throw "$Path is not a PE executable"
        }
        $stream.Position = 0x3C
        $peOffset = $reader.ReadUInt32()
        if (($peOffset + 6) -gt $stream.Length) { throw "$Path has an invalid PE header offset" }
        $stream.Position = $peOffset
        if ($reader.ReadUInt32() -ne 0x4550) { throw "$Path is missing the PE signature" }
        $machine = $reader.ReadUInt16()
        if ($machine -ne $expected) {
          throw ("{0} is not {1} (expected PE machine 0x{2:X4}, got 0x{3:X4})" -f $Path, $ExpectedArch, $expected, $machine)
        }
      } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
  }

  function Resolve-ClangDir {
    $cmd = Get-Command clang.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd) { return Split-Path -Parent $cmd.Source }
    $candidates = @()
    if (${env:ProgramFiles}) { $candidates += (Join-Path ${env:ProgramFiles} 'LLVM\bin') }
    if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} 'LLVM\bin') }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (Test-Path -LiteralPath $vswhere) {
      $vsRoot = & $vswhere -latest -products * -property installationPath
      if ($vsRoot) {
        $candidates += (Join-Path $vsRoot 'VC\Tools\Llvm\x64\bin')
        $candidates += (Join-Path $vsRoot 'VC\Tools\Llvm\bin')
      }
    }
    $androidSdk = if ($env:ANDROID_HOME) {
      $env:ANDROID_HOME
    } elseif ($env:ANDROID_SDK_ROOT) {
      $env:ANDROID_SDK_ROOT
    } elseif ($env:LOCALAPPDATA) {
      Join-Path $env:LOCALAPPDATA 'Android\Sdk'
    } else {
      ''
    }
    if ($androidSdk -and (Test-Path -LiteralPath (Join-Path $androidSdk 'ndk'))) {
      Get-ChildItem (Join-Path $androidSdk 'ndk') -Directory | Sort-Object Name -Descending | ForEach-Object {
        $candidates += (Join-Path $_.FullName 'toolchains\llvm\prebuilt\windows-x86_64\bin')
      }
    }
    foreach ($dir in $candidates) {
      if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'clang.exe'))) { return $dir }
    }
    throw 'ARM64 cross build requires clang.exe (install the Visual Studio LLVM component or LLVM, or keep Android NDK available).'
  }

  function Resolve-VcVarsAll {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { throw 'vswhere.exe not found; Visual Studio Build Tools are required.' }
    $vsRoot = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath
    if (-not $vsRoot) { $vsRoot = & $vswhere -latest -products * -property installationPath }
    if (-not $vsRoot) { throw 'Visual Studio Build Tools installation not found.' }
    $vcvars = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvarsall.bat'
    if (-not (Test-Path -LiteralPath $vcvars)) { throw "vcvarsall.bat not found under $vsRoot" }
    return $vcvars
  }

  function Invoke-CrossCargo([string]$Arch, [string]$WorkingDir, [string[]]$CargoArgs, [string]$VcVarsAll, [string]$ClangDir) {
    $vcvarsArg = if ($Arch -eq 'arm64') { 'x64_arm64' } else { 'arm64_x64' }
    # 在子 shell 中加载 ARM64 MSVC 头文件/库，并把 clang 放到 PATH 最前（ring/blake3 需要）。
    # 必须写成临时批处理逐行执行：单行 `call vcvars && set PATH=...;%PATH%` 会在 call 执行前就
    # 展开 %PATH%，覆盖掉 vcvars 注入的 MSVC 路径，导致 rustc/link 误用 PATH 中更早的 Git link.exe。
    $bat = Join-Path ([IO.Path]::GetTempPath()) ("mobihop-cross-" + [guid]::NewGuid().ToString('N') + ".cmd")
    $lines = @(
      '@echo off',
      "call `"$VcVarsAll`" $vcvarsArg >nul",
      'if errorlevel 1 exit /b %errorlevel%',
      "set `"PATH=$ClangDir;%PATH%`"",
      "cd /d `"$WorkingDir`"",
      ('cargo ' + ($CargoArgs -join ' '))
    )
    try {
      Set-Content -LiteralPath $bat -Value $lines -Encoding ascii
      & cmd.exe /d /c $bat
      if ($LASTEXITCODE -ne 0) { throw "cross cargo failed ($Arch, exit $LASTEXITCODE)" }
    } finally {
      if (Test-Path -LiteralPath $bat) { Remove-Item -LiteralPath $bat -Force }
    }
  }

  $nativeArch = Get-HostWindowsArch
  $archList = Normalize-WindowsArchList $WindowsArch $nativeArch
  Write-Host "`n== [Windows] target matrix: $($archList -join ', ') (host: $nativeArch) =="
  $needsCross = @($archList | Where-Object { $_ -ne $nativeArch }).Count -gt 0
  $vcvarsAll = $null
  $clangDir = $null
  if ($needsCross) {
    $vcvarsAll = Resolve-VcVarsAll
    $clangDir = Resolve-ClangDir
    Write-Host "  cross toolchain: vcvars=$vcvarsAll"
    Write-Host "  cross toolchain: clang=$clangDir"
  }

  # 交叉构建 ARM64 时，内置插件签名/哈希仍必须由本机可运行的 host 版 mobihop 执行；
  # 这里统一先构建 host 版 CLI 并把插件目录暂存一次，供各架构安装包复用。
  Write-Host "`n== [Windows] build host helper and stage bundled plugins =="
  & cargo build --release --bin mobihop
  if ($LASTEXITCODE -ne 0) { throw 'cargo build (windows host helper) failed' }
  $hostCliExe = Join-Path $root 'target\release\mobihop.exe'
  $bundledStage = Join-Path $root "target\build-installers\plugins-bundled-$Version"
  if (Test-Path -LiteralPath $bundledStage) { Remove-Item -LiteralPath $bundledStage -Recurse -Force }
  $stageBundled = Join-Path $PSScriptRoot 'stage-bundled-plugins.ps1'
  & pwsh -NoProfile -File $stageBundled -OutDir $bundledStage -Mobihop $hostCliExe
  if ($LASTEXITCODE -ne 0) { throw 'bundled plugin staging failed' }

  $makensis = 'C:\Program Files (x86)\NSIS\makensis.exe'
  if (-not (Test-Path $makensis)) { throw 'NSIS not found (winget install NSIS.NSIS)' }
  $desktopDir = Join-Path $root 'crates\mhop-desktop'

  foreach ($arch in $archList) {
    $targetTriple = if ($arch -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
    $isCross = $arch -ne $nativeArch
    if ($isCross) {
      $installedTargets = @(& rustup target list --installed)
      if ($LASTEXITCODE -ne 0) { throw 'rustup target list failed' }
      if ($installedTargets -notcontains $targetTriple) {
        throw "Rust target $targetTriple is not installed. Run: rustup target add $targetTriple"
      }
    }
    $stem = if ($arch -eq 'arm64') { "MobiHop-$Version-windows-arm64" } else { "MobiHop-$Version-windows" }
    Write-Host "`n== [Windows $arch] cargo build --release (embed fresh UI) =="
    $cliArgs = @('build', '--release', '--bin', 'mobihop')
    if ($isCross) {
      $cliArgs += @('--target', $targetTriple)
      Invoke-CrossCargo $arch $root $cliArgs $vcvarsAll $clangDir
      $code = 0
    } else {
      & cargo @cliArgs
      $code = $LASTEXITCODE
    }
    if ($code -ne 0) { throw "cargo build (windows $arch) failed" }
    $daemon = if ($isCross) {
      Join-Path $root "target\$targetTriple\release\mobihop.exe"
    } else {
      Join-Path $root 'target\release\mobihop.exe'
    }

    $desktopExe = if ($isCross) {
      Join-Path $desktopDir "target\$targetTriple\release\mhop-desktop.exe"
    } else {
      Join-Path $desktopDir 'target\release\mhop-desktop.exe'
    }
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
        Write-Host "  desktop shell source newer than $arch exe ($($newest.Name)) -> rebuild"
        $needDesktopBuild = $true
      }
    }
    if ($needDesktopBuild) {
      Write-Host "`n== [Windows $arch] cargo build --release --bin mhop-desktop =="
      $desktopArgs = @('build', '--release', '--bin', 'mhop-desktop')
      if ($isCross) {
        $desktopArgs += @('--target', $targetTriple)
        Invoke-CrossCargo $arch $desktopDir $desktopArgs $vcvarsAll $clangDir
        $code = 0
      } else {
        Push-Location $desktopDir
        try {
          & cargo @desktopArgs
          $code = $LASTEXITCODE
        } finally { Pop-Location }
      }
      if ($code -ne 0) { throw "cargo build (desktop $arch) failed" }
    }
    if (-not (Test-Path -LiteralPath $desktopExe)) {
      throw "Desktop shell exe missing for $arch build: $desktopExe"
    }

    Write-Host "`n== [Windows $arch] prepare verified Wintun payload =="
    $winDir = Join-Path $root "target\build-installers\win-$arch\$([guid]::NewGuid().ToString('N'))"
    & (Join-Path $PSScriptRoot 'stage-wintun.ps1') -Destination $winDir -Architecture $arch -Archive $WintunArchive -BundleVersion $Version
    if ($LASTEXITCODE -ne 0) { throw "stage-wintun ($arch) failed" }
    Copy-Item -LiteralPath $bundledStage -Destination (Join-Path $winDir 'plugins-bundled') -Recurse -Force

    Write-Host "`n== [Windows $arch] prepare NSIS materials =="
    if (Test-Path -LiteralPath $desktopExe) {
      # 客户端套装：守护进程(mobihop.exe) + 托盘 GUI(mhop-desktop.exe)。
      & cargo run -q -p mobihop-bundle -- --target windows --windows-arch $arch --version $Version --desktop-exe mhop-desktop.exe --out $winDir --docs $root --bundled-dir plugins-bundled | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Windows $arch bundle generation failed" }
      Copy-Item -LiteralPath $desktopExe -Destination (Join-Path $winDir 'mhop-desktop.exe') -Force
      Write-Host "  client bundle: daemon + desktop tray ($arch)"
    } else {
      & cargo run -q -p mobihop-bundle -- --target windows --windows-arch $arch --version $Version --out $winDir --docs $root --bundled-dir plugins-bundled | Out-Null
      if ($LASTEXITCODE -ne 0) { throw "Windows $arch bundle generation failed" }
      Write-Host "  daemon-only bundle (desktop exe not built for $arch)"
    }
    Copy-Item -LiteralPath $daemon -Destination (Join-Path $winDir 'mobihop.exe') -Force
    # node.toml.default 已由 mobihop-bundle 按 spec 直接写出（客户端套装含 local_api_listen），
    # 不再从 Linux 打包树拷贝，避免覆盖成守护进程版配置。

    # 打包前逐个校验 PE 架构：核心守护进程、桌面托盘和 Wintun 必须与目标架构一致。
    Assert-PeMachine (Join-Path $winDir 'mobihop.exe') $arch
    Assert-PeMachine (Join-Path $winDir 'wintun.dll') $arch
    if (Test-Path -LiteralPath (Join-Path $winDir 'mhop-desktop.exe')) {
      Assert-PeMachine (Join-Path $winDir 'mhop-desktop.exe') $arch
    }

    Write-Host "== [Windows $arch] makensis compile =="
    Push-Location $winDir
    try {
      & $makensis /V1 "$stem-setup.nsi" 2>&1 | Select-Object -Last 3
      if ($LASTEXITCODE -ne 0) { throw "makensis ($arch) failed" }
    } finally { Pop-Location }
    Copy-Item (Join-Path $winDir "$stem-setup.exe") (Join-Path $outDir "$stem-setup.exe") -Force
    Write-Host "  -> $outDir\$stem-setup.exe"
  }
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
