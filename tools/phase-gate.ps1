# MobiHop Phase gate（每个 Phase 收尾默认执行）。
#
# 与 tools/gate.ps1 的分工：
#   - 本脚本只覆盖“本次变更影响到的 crate / UI / Edge / 桌面端”；
#   - cargo check --workspace 仍全量执行，用于发现跨 crate 编译破坏；
#   - 全量 clippy / workspace 测试 / plugin-wasm / 浏览器审计 / deny 属于
#     Milestone gate，由 tools/gate.ps1 执行，不能由本脚本替代。
#
# 用法（仓库根目录）：
#   pwsh -File tools/phase-gate.ps1 -Base HEAD
#   pwsh -File tools/phase-gate.ps1 -Base HEAD~1
#   pwsh -File tools/phase-gate.ps1 -Base HEAD -DryRun
#   pwsh -File tools/phase-gate.ps1 -Base HEAD -ExtraTestPackages mobihop-dataplane
#   pwsh -File tools/phase-gate.ps1 -Base HEAD -VerifyPlatforms off   # 只跑宿主机检查
#   pwsh -File tools/phase-gate.ps1 -Base HEAD -StrictPlatforms        # 交叉检查缺工具链即失败
#   pwsh -File tools/phase-gate.ps1 -Base HEAD -PlatformOnly -StrictPlatforms  # CI：只跑平台影响与交叉检查
#
# -Base 是“比较基线”：git diff <Base> 会同时纳入已提交、已暂存和未暂存改动；
# 未跟踪文件默认也纳入。Base=HEAD 表示只看当前工作区改动。
#
# 平台影响：读取 tools/platform-impact.json（真源 docs/PLATFORM_MATRIX.md）输出受影响
# 平台与未在本机验证的平台；对已安装工具链的目标自动追加交叉 check，缺工具链只记
# 「未验证」不阻塞（-StrictPlatforms 收紧）。本机无法覆盖的平台（如 Windows 上看
# macOS）保持列明，不冒充已验证。
#
# 边界：本脚本不宣称替代全量门禁；跨 crate 行为、UI 构建产物、插件 Wasmtime
# 特性、桌面端完整测试仍需在 Milestone gate 覆盖。

[CmdletBinding()]
param(
    [string]$Base = 'HEAD',
    [switch]$DryRun,
    [switch]$NoUntracked,
    [string[]]$ExtraTestPackages = @(),
    [ValidateSet('auto', 'off')]
    [string]$VerifyPlatforms = 'auto',
    [switch]$StrictPlatforms,
    [switch]$PlatformOnly
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$failures = @()
$timings = @()
$script:hardFail = $false
$gateClock = [System.Diagnostics.Stopwatch]::StartNew()

function Step([string]$name, [scriptblock]$body) {
    Write-Host ""
    Write-Host "=== $name ===" -ForegroundColor Cyan
    if ($DryRun) {
        Write-Host "DRY-RUN: 跳过实际执行（-DryRun）"
        $script:timings += [pscustomobject]@{ Step = $name; Seconds = 0.0; Result = 'dry-run' }
        $global:LASTEXITCODE = 0
        return
    }

    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    $code = 1
    $global:LASTEXITCODE = 0
    try {
        & $body
        $code = $LASTEXITCODE
    } finally {
        $clock.Stop()
        $result = if ($code -eq 0) { 'ok' } else { "fail($code)" }
        $script:timings += [pscustomobject]@{ Step = $name; Seconds = [math]::Round($clock.Elapsed.TotalSeconds, 1); Result = $result }
        Write-Host ("[time] {0}: {1:N1}s ({2})" -f $name, $clock.Elapsed.TotalSeconds, $result) -ForegroundColor DarkGray
    }
    if ($code -ne 0) {
        $script:failures += "$name (exit=$code)"
        $script:hardFail = $true
        Write-Host "FAILED: $name" -ForegroundColor Red
    }
}

# ---------- 平台影响映射辅助函数（tools/platform-impact.json） ----------
function ConvertTo-PathRegex([string]$glob) {
    $sb = [System.Text.StringBuilder]::new('^')
    $i = 0
    while ($i -lt $glob.Length) {
        $c = $glob[$i]
        if ($c -eq '*') {
            if ($i + 1 -lt $glob.Length -and $glob[$i + 1] -eq '*') {
                if ($i + 2 -lt $glob.Length -and $glob[$i + 2] -eq '/') {
                    [void]$sb.Append('(?:.*/)?'); $i += 3; continue
                }
                [void]$sb.Append('.*'); $i += 2; continue
            }
            [void]$sb.Append('[^/]*'); $i++; continue
        }
        if ($c -eq '?') { [void]$sb.Append('[^/]'); $i++; continue }
        [void]$sb.Append([regex]::Escape([string]$c)); $i++
    }
    [void]$sb.Append('$')
    return $sb.ToString()
}

function Get-ImpactProperty($obj, [string]$name) {
    if ($null -eq $obj) { return $null }
    $prop = $obj.PSObject.Properties[$name]
    if ($prop) { return $prop.Value }
    return $null
}

$script:InstalledRustTargetsCache = $null
function Get-InstalledRustTargets {
    if ($null -ne $script:InstalledRustTargetsCache) { return $script:InstalledRustTargetsCache }
    $list = @()
    try {
        $out = & rustup target list --installed 2>$null
        if ($LASTEXITCODE -eq 0) {
            $list = @($out | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
    } catch { }
    $script:InstalledRustTargetsCache = $list
    return $list
}

function Test-RustTargetInstalled([string]$target) {
    $installed = Get-InstalledRustTargets
    if ($installed -contains $target) { return $true }
    try {
        $sysroot = (& rustc --print sysroot 2>$null | Select-Object -First 1)
        if ($LASTEXITCODE -eq 0 -and $sysroot) {
            return (Test-Path -LiteralPath (Join-Path $sysroot.Trim() "lib\rustlib\$target"))
        }
    } catch { }
    return $false
}

function Resolve-AndroidSdk {
    if ($env:ANDROID_HOME) { return $env:ANDROID_HOME }
    if ($env:ANDROID_SDK_ROOT) { return $env:ANDROID_SDK_ROOT }
    if ($env:LOCALAPPDATA) { return (Join-Path $env:LOCALAPPDATA 'Android\Sdk') }
    return $null
}

function Get-AndroidCrossPrereq([string]$target) {
    $sdk = Resolve-AndroidSdk
    if (-not $sdk -or -not (Test-Path -LiteralPath $sdk)) { return @{ Available = $false; Reason = '未找到 Android SDK' } }
    $ndk = $env:ANDROID_NDK_HOME
    if (-not $ndk) {
        $ndkDir = Get-ChildItem -Path (Join-Path $sdk 'ndk') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
        if ($ndkDir) { $ndk = $ndkDir.FullName }
    }
    if (-not $ndk -or -not (Test-Path -LiteralPath $ndk)) { return @{ Available = $false; Reason = '未找到 Android NDK' } }
    if (-not (Test-RustTargetInstalled $target)) { return @{ Available = $false; Reason = "Rust target 未安装：$target" } }
    $prebuilt = if ($IsWindows) { 'windows-x86_64' } elseif ($IsMacOS) { 'darwin-x86_64' } else { 'linux-x86_64' }
    $ndkBin = Join-Path $ndk "toolchains\llvm\prebuilt\$prebuilt\bin"
    $arch = if ($target -like 'aarch64-*') { 'aarch64' } else { 'x86_64' }
    $suffix = if ($IsWindows) { '.cmd' } else { '' }
    $clang = Join-Path $ndkBin ("$arch-linux-android26-clang" + $suffix)
    if (-not (Test-Path -LiteralPath $clang)) { return @{ Available = $false; Reason = "未找到 NDK clang：$arch-linux-android26-clang" } }
    $arName = if ($IsWindows) { 'llvm-ar.exe' } else { 'llvm-ar' }
    $ranlibName = if ($IsWindows) { 'llvm-ranlib.exe' } else { 'llvm-ranlib' }
    $lower = $target.Replace('-', '_')
    $upper = $target.ToUpperInvariant().Replace('-', '_')
    $envMap = @{}
    $envMap["CC_$lower"] = $clang
    $envMap["AR_$lower"] = (Join-Path $ndkBin $arName)
    $envMap["RANLIB_$lower"] = (Join-Path $ndkBin $ranlibName)
    $envMap["CARGO_TARGET_${upper}_LINKER"] = $clang
    return @{ Available = $true; Reason = ''; Mode = 'direct'; Env = $envMap }
}

function Find-ClangDir([string]$vsRoot) {
    $candidates = @()
    $cmd = Get-Command clang.exe -ErrorAction SilentlyContinue
    if ($cmd) { $candidates += (Split-Path -Parent $cmd.Source) }
    if ($vsRoot) {
        $candidates += (Join-Path $vsRoot 'VC\Tools\Llvm\x64\bin')
        $candidates += (Join-Path $vsRoot 'VC\Tools\Llvm\bin')
    }
    $sdk = Resolve-AndroidSdk
    if ($sdk -and (Test-Path -LiteralPath (Join-Path $sdk 'ndk'))) {
        Get-ChildItem (Join-Path $sdk 'ndk') -Directory | Sort-Object Name -Descending | ForEach-Object {
            $candidates += (Join-Path $_.FullName 'toolchains\llvm\prebuilt\windows-x86_64\bin')
        }
    }
    foreach ($dir in $candidates) {
        if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'clang.exe'))) { return $dir }
    }
    return $null
}

function Get-MsvcArm64Prereq([string]$target) {
    if (-not $IsWindows) { return @{ Available = $false; Reason = '仅 Windows 宿主机可执行 MSVC ARM64 交叉检查' } }
    if (-not (Test-RustTargetInstalled $target)) { return @{ Available = $false; Reason = "Rust target 未安装：$target" } }
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) { return @{ Available = $false; Reason = '未找到 vswhere.exe（需要 Visual Studio Build Tools）' } }
    $vsRoot = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.ARM64 -property installationPath 2>$null | Select-Object -First 1)
    if (-not $vsRoot) { return @{ Available = $false; Reason = 'Visual Studio 未安装 VC.Tools.ARM64 组件' } }
    $vcvars = Join-Path $vsRoot 'VC\Auxiliary\Build\vcvarsall.bat'
    if (-not (Test-Path -LiteralPath $vcvars)) { return @{ Available = $false; Reason = '未找到 vcvarsall.bat' } }
    $clangDir = Find-ClangDir $vsRoot
    if (-not $clangDir) { return @{ Available = $false; Reason = '未找到 clang.exe（安装 VS LLVM 组件或保留 Android NDK）' } }
    return @{ Available = $true; Reason = ''; Mode = 'msvc-cmd'; VcVarsAll = $vcvars; ClangDir = $clangDir }
}

function Get-ZigCrossPrereq($def) {
    $target = [string]$def.target
    if ($IsWindows) { return @{ Available = $false; Reason = '需在 Linux/macOS/WSL 环境执行（发布流水线 linux-cli-cross 覆盖）' } }
    if (-not (Test-RustTargetInstalled $target)) { return @{ Available = $false; Reason = "Rust target 未安装：$target" } }
    $zigCmd = $env:MHOP_ZIG_CMD
    if (-not $zigCmd) {
        if (Get-Command zig -ErrorAction SilentlyContinue) { $zigCmd = 'zig' }
        else {
            try { & python3 -c 'import ziglang' 2>$null; if ($LASTEXITCODE -eq 0) { $zigCmd = 'python3 -m ziglang' } } catch { }
        }
    }
    if (-not $zigCmd) { return @{ Available = $false; Reason = '未找到 zig（需要 python3 -m ziglang 或 PATH 中的 zig）' } }
    $ar = Get-Command aarch64-linux-gnu-ar -ErrorAction SilentlyContinue
    if (-not $ar) { $ar = Get-Command ar -ErrorAction SilentlyContinue }
    if (-not $ar) { return @{ Available = $false; Reason = '未找到 ar 归档器' } }
    $wrap = Join-Path $root 'tools/zigcc.sh'
    if (-not $IsWindows -and (Test-Path -LiteralPath $wrap)) {
        # 仓库内脚本模式位可能不是 100755（与 tools/build-linux-cli.sh 一致，先补可执行位）。
        try { & chmod +x $wrap 2>$null } catch { }
    }
    $lower = $target.Replace('-', '_')
    $upper = $target.ToUpperInvariant().Replace('-', '_')
    $envMap = @{}
    $envMap['MHOP_ZIG_TARGET'] = [string]$def.zig_target
    $envMap['MHOP_ZIG_CPU'] = ''
    $envMap['MHOP_ZIG_CMD'] = $zigCmd
    $envMap["CC_$lower"] = $wrap
    $envMap["AR_$lower"] = $ar.Source
    $envMap["CARGO_TARGET_${upper}_LINKER"] = $wrap
    return @{ Available = $true; Reason = ''; Mode = 'direct'; Env = $envMap }
}

function Get-CurrentHostKind {
    if ($IsWindows) { return 'windows' }
    if ($IsMacOS) { return 'macos' }
    return 'linux'
}

function Get-CrossCheckPrereq($def) {
    $hostKind = Get-CurrentHostKind
    if ($def.hosts) {
        $hosts = @($def.hosts | ForEach-Object { [string]$_ })
        if ($hosts.Count -gt 0 -and ($hosts -notcontains $hostKind)) {
            return @{ Available = $false; CrossHost = $true; Reason = ("需 {0} 宿主执行（本机宿主：{1}）" -f ([string]::Join('/', $hosts)), $hostKind) }
        }
    }
    switch ([string]$def.requires) {
        'android-ndk' { return Get-AndroidCrossPrereq ([string]$def.target) }
        'msvc-arm64' { return Get-MsvcArm64Prereq ([string]$def.target) }
        'zig-linux-cross' { return Get-ZigCrossPrereq $def }
        default { return @{ Available = $false; Reason = "未知 requires：$($def.requires)" } }
    }
}

function Invoke-CrossCheck($def, $prereq) {
    $cwd = Join-Path $root ([string]$def.cwd)
    $cargoArgs = @($def.args | ForEach-Object { [string]$_ })
    if ($prereq.Mode -eq 'msvc-cmd') {
        $cmdLine = "call `"$($prereq.VcVarsAll)`" x64_arm64 >nul && set `"PATH=$($prereq.ClangDir);%PATH%`" && cd /d `"$cwd`" && cargo " + ($cargoArgs -join ' ')
        & cmd.exe /d /s /c $cmdLine
        $global:LASTEXITCODE = $LASTEXITCODE
        return
    }
    $saved = @{}
    try {
        if ($prereq.Env) {
            foreach ($key in $prereq.Env.Keys) {
                $saved[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
                [Environment]::SetEnvironmentVariable($key, [string]$prereq.Env[$key], 'Process')
            }
        }
        Push-Location $cwd
        try { & cargo @cargoArgs } finally { Pop-Location }
        $global:LASTEXITCODE = $LASTEXITCODE
    } finally {
        if ($prereq.Env) {
            foreach ($key in $prereq.Env.Keys) {
                [Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process')
            }
        }
    }
}

function Get-HostPlatformId {
    if ($IsWindows) {
        if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { return 'windows-arm64' }
        return 'windows-x64'
    }
    if ($IsMacOS) { return 'macos-universal' }
    if ($IsLinux) {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($arch -eq 'Arm64') { return 'linux-arm64' }
        if ($arch -eq 'Arm') { return 'linux-armv7' }
        return 'linux-x64'
    }
    return 'unknown'
}

Set-Location $root
$env:PATH = (Join-Path $env:USERPROFILE '.cargo\bin') + ';' + $env:PATH
# 与 gate.ps1 一致：沙箱下子进程不能写系统 TEMP。
$env:TEMP = Join-Path $root 'target\mh-tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
# 保留调用环境的网络配置；本地回环集成测试必须直连。
$env:NO_PROXY = (@($env:NO_PROXY, '127.0.0.1', 'localhost', '::1') | Where-Object { $_ }) -join ','
$env:no_proxy = $env:NO_PROXY

# ---------- 变更集 ----------
$diffOutput = & git -c core.quotepath=false diff --name-only --diff-filter=ACMRTUXB $Base
if ($LASTEXITCODE -ne 0) {
    Write-Host "FAILED: git diff --name-only $Base（基线无效或不是 git 仓库）" -ForegroundColor Red
    exit 2
}
$changed = @($diffOutput)
if (-not $NoUntracked) {
    $untracked = & git ls-files --others --exclude-standard
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: git ls-files --others" -ForegroundColor Red
        exit 2
    }
    $changed += @($untracked)
}
$paths = @(
    $changed |
        Where-Object { $_ -and $_.Trim() } |
        ForEach-Object { $_.Trim().Replace('\', '/') } |
        Where-Object { $_ -notmatch '^(target|ui/dist|node_modules|\.local)(/|$)' } |
        Sort-Object -Unique
)

if ($paths.Count -eq 0) {
    Write-Host "NO CHANGES: 相对 $Base 没有可检查的改动。" -ForegroundColor Yellow
    exit 0
}

Write-Host "变更文件（$($paths.Count)）：" -ForegroundColor Cyan
$paths | ForEach-Object { Write-Host "  $_" }

$rootManifestChanged = @($paths | Where-Object { $_ -in @('Cargo.toml', 'Cargo.lock') }).Count -gt 0
if ($rootManifestChanged) {
    Write-Host "FAILED: 根 Cargo.toml/Cargo.lock 变更会影响整个 workspace；本阶段请用 tools/gate.ps1 全量门禁。" -ForegroundColor Red
    exit 2
}

$rustChanged = @($paths | Where-Object { $_ -match '\.rs$' -or $_ -match '(^|/)Cargo\.toml$' }).Count -gt 0
$uiChanged = @($paths | Where-Object { $_ -match '^ui/' -or $_ -match '^plugins/[^/]+/plugin/ui/' }).Count -gt 0
$edgeChanged = @($paths | Where-Object { $_ -match '^edge/' }).Count -gt 0
$desktopChanged = @($paths | Where-Object { $_ -match '^crates/mhop-desktop/' }).Count -gt 0
$psChanged = @($paths | Where-Object { $_ -match '\.ps1$' })
# 只有 Wasm 宿主本身变化才跑 plugin-wasm 特性测试；native 插件或插件 UI 变化不触发 Wasm 测试。
# Manifest / Host API / RPC 契约变化由上面的包映射驱动对应 crate 测试覆盖。
$pluginWasmFeature = @($paths | Where-Object { $_ -match '^crates/mhop-plugin-host/' }).Count -gt 0
# relay-deploy Companion 是独立 workspace：其源码、共享 contract 或内嵌 Worker 源变化都要跑其全套检查。
$relayCompanionChanged = @($paths | Where-Object {
    $_ -match '^plugins/relay-deploy/companion/' -or
    $_ -match '^crates/mhop-relay-contract/' -or
    $_ -match '^edge/cf-worker-relay/'
}).Count -gt 0

# ---------- 平台影响（tools/platform-impact.json -> docs/PLATFORM_MATRIX.md） ----------
$impact = $null
$affectedPlatforms = [ordered]@{}
$matchedRuleIds = [ordered]@{}
$crossCheckPlan = @()
$hostPlatform = Get-HostPlatformId
$impactPath = Join-Path $root 'tools\platform-impact.json'
if (Test-Path -LiteralPath $impactPath) {
    try {
        $impact = Get-Content -LiteralPath $impactPath -Raw | ConvertFrom-Json
    } catch {
        Write-Host "FAILED: tools/platform-impact.json 解析失败：$($_.Exception.Message)" -ForegroundColor Red
        exit 2
    }
}
if ($impact) {
    $compiledRules = @()
    foreach ($rule in @($impact.rules)) {
        $regexes = @($rule.paths | ForEach-Object { ConvertTo-PathRegex ([string]$_) })
        $compiledRules += [pscustomobject]@{ Rule = $rule; Regexes = $regexes }
    }
    $crossCheckIds = [ordered]@{}
    foreach ($p in $paths) {
        $hit = $false
        foreach ($entry in $compiledRules) {
            $matched = $false
            foreach ($rx in $entry.Regexes) {
                if ([regex]::IsMatch($p, $rx, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) { $matched = $true; break }
            }
            if ($matched) {
                $hit = $true
                foreach ($plat in @($entry.Rule.platforms)) { if ($plat) { $affectedPlatforms[[string]$plat] = $true } }
                foreach ($cc in @($entry.Rule.cross_checks)) { if ($cc) { $crossCheckIds[[string]$cc] = $true } }
                $matchedRuleIds[[string]$entry.Rule.id] = $true
            }
        }
        if (-not $hit) {
            foreach ($plat in @($impact.fallback_platforms)) { if ($plat) { $affectedPlatforms[[string]$plat] = $true } }
            $matchedRuleIds['fallback'] = $true
        }
    }
    foreach ($ccId in $crossCheckIds.Keys) {
        $def = Get-ImpactProperty $impact.cross_checks $ccId
        if (-not $def) { continue }
        $prereq = Get-CrossCheckPrereq $def
        $crossCheckPlan += [pscustomobject]@{ Id = $ccId; Def = $def; Prereq = $prereq }
    }
    Write-Host ""
    Write-Host "=== 平台影响（tools/platform-impact.json -> docs/PLATFORM_MATRIX.md） ===" -ForegroundColor Cyan
    if ($PlatformOnly) {
        Write-Host "模式：-PlatformOnly（仅平台影响分析与交叉检查，跳过宿主机检查）" -ForegroundColor Cyan
    }
    if ($matchedRuleIds.Count -gt 0) {
        Write-Host "命中规则：$([string]::Join(', ', @($matchedRuleIds.Keys)))"
    }
    Write-Host "本机平台：$hostPlatform"
    foreach ($platId in $affectedPlatforms.Keys) {
        $meta = Get-ImpactProperty $impact.platforms $platId
        $label = if ($meta) { [string]$meta.label } else { $platId }
        $tier = if ($meta) { [string]$meta.tier } else { '?' }
        $coverage = if ($platId -eq 'neutral') { '与平台无关（CI: ui/edge/docs）' }
            elseif ($platId -eq $hostPlatform) { '本机 host 覆盖' }
            elseif ($meta -and $meta.ci -and ([string]$meta.ci) -notmatch '^none') { "CI 覆盖：$($meta.ci)" }
            else { '无 PR CI 覆盖（仅发布构建）' }
        Write-Host ("  - [{0}] {1}（{2}）：{3}" -f $tier, $label, $platId, $coverage)
    }
    if ($crossCheckPlan.Count -eq 0) {
        Write-Host "交叉检查：无（本次改动未映射到交叉检查）"
    } elseif ($VerifyPlatforms -eq 'off') {
        Write-Host "交叉检查：已关闭（-VerifyPlatforms off）" -ForegroundColor Yellow
    } else {
        Write-Host "交叉检查（本机工具链可用时自动执行；缺工具链记「未验证」不阻塞）："
        foreach ($item in $crossCheckPlan) {
            if ($item.Prereq.CrossHost) {
                Write-Host ("  [跨宿主] {0}：{1}" -f $item.Def.label, $item.Prereq.Reason) -ForegroundColor DarkYellow
            } elseif ($item.Prereq.Available) {
                Write-Host ("  [将执行] {0}" -f $item.Def.label) -ForegroundColor Green
            } else {
                Write-Host ("  [未验证] {0}：{1}" -f $item.Def.label, $item.Prereq.Reason) -ForegroundColor Yellow
            }
        }
    }
    if ($StrictPlatforms -and -not $DryRun) {
        if ($VerifyPlatforms -eq 'off' -and $crossCheckPlan.Count -gt 0) {
            $msg = 'platform strict: 交叉检查被关闭（-VerifyPlatforms off）'
            $failures += $msg
            $script:hardFail = $true
            Write-Host "FAILED: $msg" -ForegroundColor Red
        } else {
            foreach ($item in $crossCheckPlan) {
                if ($item.Prereq.CrossHost) { continue }
                if (-not $item.Prereq.Available) {
                    $msg = "platform strict: $($item.Def.label) 未验证（$($item.Prereq.Reason)）"
                    $failures += $msg
                    $script:hardFail = $true
                    Write-Host "FAILED: $msg" -ForegroundColor Red
                }
            }
        }
    }
} else {
    Write-Host "WARN: tools/platform-impact.json 不存在，跳过平台影响分析。" -ForegroundColor Yellow
}

# ---------- 包名映射 ----------
$packageArgs = @()
$testPackages = @()
if ($rustChanged -and -not $PlatformOnly) {
    $metadataText = & cargo metadata --no-deps --format-version 1
    if ($LASTEXITCODE -ne 0) {
        Write-Host "FAILED: cargo metadata --no-deps" -ForegroundColor Red
        exit 2
    }
    $metadata = $metadataText | ConvertFrom-Json
    $packageByDir = @{}
    $knownPackages = @{}
    foreach ($p in @($metadata.packages)) {
        $knownPackages[$p.name] = $true
        $dir = Split-Path -Parent $p.manifest_path
        $relDir = [System.IO.Path]::GetRelativePath($root, $dir).Replace('\', '/')
        $packageByDir[$relDir.ToLowerInvariant()] = $p.name
    }

    $changedPackages = [ordered]@{}
    foreach ($rel in $paths) {
        $relKey = $rel.ToLowerInvariant()
        $best = $null
        foreach ($dir in $packageByDir.Keys) {
            if ($relKey -eq $dir -or $relKey.StartsWith($dir + '/')) {
                if ($null -eq $best -or $dir.Length -gt $best.Length) { $best = $dir }
            }
        }
        if ($null -ne $best) {
            $changedPackages[$packageByDir[$best]] = $true
        }
    }

    $testPackages = @($changedPackages.Keys) + @($ExtraTestPackages)
    $testPackages = @($testPackages | Where-Object { $_ } | Sort-Object -Unique)
    foreach ($p in $testPackages) {
        if (-not $knownPackages.ContainsKey($p)) {
            Write-Host "FAILED: -ExtraTestPackages 中的包不存在：$p" -ForegroundColor Red
            exit 2
        }
        $packageArgs += @('-p', $p)
    }

    Write-Host "受影响 crate：$([string]::Join(', ', @($changedPackages.Keys)))" -ForegroundColor Cyan
    Write-Host "测试 crate：$([string]::Join(', ', $testPackages))" -ForegroundColor Cyan
}

# ---------- 语法与空白 ----------
if ($psChanged.Count -gt 0) {
    Step 'PowerShell syntax' {
        foreach ($rel in $psChanged) {
            $full = Join-Path $root $rel
            $tokens = $null
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($full, [ref]$tokens, [ref]$errors) | Out-Null
            if ($errors.Count -gt 0) {
                foreach ($e in $errors) {
                    Write-Host ("{0}:{1}: {2}" -f $rel, $e.Extent.StartLineNumber, $e.Message) -ForegroundColor Red
                }
                $global:LASTEXITCODE = 1
                return
            }
        }
        $global:LASTEXITCODE = 0
    }
}

Step 'git diff --check' { git diff --check $Base }

# ---------- Rust ----------
if ($rustChanged -and -not $PlatformOnly) {
    Step 'fmt' { cargo fmt --all -- --check }

    Step 'check (workspace)' { cargo check -j 2 --workspace }
    if ($script:hardFail) {
        Write-Host "STOP: workspace check 失败，后续 clippy/test 不再执行。" -ForegroundColor Red
    } else {
        if ($packageArgs.Count -gt 0) {
            Step 'clippy (changed)' { cargo clippy -j 2 @packageArgs --all-targets -- -D warnings }
        } else {
            Write-Host "SKIP: 未识别到受影响 crate，只做了 workspace check。" -ForegroundColor Yellow
        }

        if ($packageArgs.Count -gt 0 -and -not $script:hardFail) {
            Step 'test (changed)' { cargo test -j 2 @packageArgs }
        }
    }
}

# ---------- 平台交叉检查（仅在工具链可用时执行；缺工具链已在平台影响段落记「未验证」） ----------
if ($impact -and $VerifyPlatforms -ne 'off' -and $crossCheckPlan.Count -gt 0) {
    if ($DryRun) {
        Write-Host ""
        Write-Host "DRY-RUN: 跳过平台交叉检查（计划 $($crossCheckPlan.Count) 项）" -ForegroundColor DarkGray
    } elseif ($script:hardFail) {
        Write-Host "SKIP: 前置检查失败，跳过平台交叉检查。" -ForegroundColor Yellow
    } else {
        foreach ($item in $crossCheckPlan) {
            if (-not $item.Prereq.Available) { continue }
            $def = $item.Def
            $prereq = $item.Prereq
            Step ("platform check: " + [string]$def.label) {
                Invoke-CrossCheck $def $prereq
            }
            if ($script:hardFail) {
                Write-Host "STOP: 平台交叉检查失败，后续交叉检查不再执行。" -ForegroundColor Red
                break
            }
        }
    }
}

# ---------- 插件特性 ----------
if ($pluginWasmFeature -and -not $script:hardFail -and -not $PlatformOnly) {
    Step 'test (plugin-wasm)' {
        cargo test -j 2 -p mhop-plugin-host --features plugin-wasm,host-bridge
    }
}

# 官方内置插件 relay-deploy（独立 workspace）的 fmt / clippy / test；不能只看 cargo test 的退出码掩盖前序失败。
if ($relayCompanionChanged -and -not $script:hardFail -and -not $PlatformOnly) {
    $relayDir = Join-Path $root 'plugins/relay-deploy/companion'
    if (Test-Path (Join-Path $relayDir 'Cargo.toml')) {
        Step 'fmt (relay companion)' {
            Push-Location $relayDir
            try { cargo fmt --all -- --check } finally { Pop-Location }
        }
        if (-not $script:hardFail) {
            Step 'clippy (relay companion)' {
                Push-Location $relayDir
                try { cargo clippy -j 2 --all-targets -- -D warnings } finally { Pop-Location }
            }
        }
        if (-not $script:hardFail) {
            Step 'test (relay companion)' {
                Push-Location $relayDir
                try { cargo test -j 2 } finally { Pop-Location }
            }
        }
    }
}

# ---------- UI ----------
if ($uiChanged -and -not $script:hardFail -and -not $PlatformOnly) {
    if (-not (Test-Path (Join-Path $root 'ui\node_modules'))) {
        Write-Host "FAILED: ui/node_modules 缺失；先运行 cd ui && npm ci。" -ForegroundColor Red
        $script:failures += 'ui node_modules missing'
        $script:hardFail = $true
    } else {
        Step 'ui typecheck' {
            Push-Location (Join-Path $root 'ui')
            try { npm run typecheck } finally { Pop-Location }
        }
        if (-not $script:hardFail) {
            Step 'ui views' {
                Push-Location (Join-Path $root 'ui')
                try { npm run test:views } finally { Pop-Location }
            }
        }
        if (-not $script:hardFail) {
            Step 'ui plugin-center' {
                Push-Location (Join-Path $root 'ui')
                try { npm run test:plugin-center } finally { Pop-Location }
            }
        }
        if (-not $script:hardFail) {
            Step 'relay-deploy ui logic' {
                Push-Location $root
                try { node --test (Join-Path $root 'plugins\relay-deploy\plugin\tests\logic.test.cjs') } finally { Pop-Location }
            }
        }
    }
}

# ---------- Edge ----------
if ($edgeChanged -and -not $script:hardFail -and -not $PlatformOnly) {
    $edgeDir = Join-Path $root 'edge\cf-worker-relay'
    if (-not (Test-Path (Join-Path $edgeDir 'node_modules'))) {
        Write-Host "FAILED: edge/cf-worker-relay/node_modules 缺失。" -ForegroundColor Red
        $script:failures += 'edge node_modules missing'
        $script:hardFail = $true
    } else {
        Step 'edge typecheck' {
            Push-Location $edgeDir
            try { npm run typecheck } finally { Pop-Location }
        }
        if (-not $script:hardFail) {
            Step 'edge test' {
                Push-Location $edgeDir
                try { npm test } finally { Pop-Location }
            }
        }
    }
}

# ---------- 桌面端（独立 workspace） ----------
if ($desktopChanged -and -not $script:hardFail -and -not $PlatformOnly) {
    Step 'desktop fmt/clippy/test' {
        Push-Location (Join-Path $root 'crates\mhop-desktop')
        try {
            cargo fmt -p mhop-desktop -- --check
            if ($LASTEXITCODE -ne 0) { return }
            cargo clippy -j 2 --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { return }
            cargo test -j 2
        } finally { Pop-Location }
    }
}

$gateClock.Stop()
Write-Host ""
Write-Host "=== timings ===" -ForegroundColor Cyan
$timings | Format-Table -AutoSize | Out-String | Write-Host
Write-Host ("total: {0:N1}s" -f $gateClock.Elapsed.TotalSeconds) -ForegroundColor Cyan

if ($failures.Count -eq 0) {
    if ($DryRun) {
        Write-Host "DRY-RUN OK（未执行任何阶段门禁步骤）" -ForegroundColor Yellow
        exit 0
    }
    Write-Host "PHASE GATE PASSED（定向验证；不等同全量门禁）" -ForegroundColor Green
    exit 0
}
Write-Host "FAILED PHASE GATE: $($failures -join ', ')" -ForegroundColor Red
exit 1
