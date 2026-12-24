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
#
# -Base 是“比较基线”：git diff <Base> 会同时纳入已提交、已暂存和未暂存改动；
# 未跟踪文件默认也纳入。Base=HEAD 表示只看当前工作区改动。
#
# 边界：本脚本不宣称替代全量门禁；跨 crate 行为、UI 构建产物、插件 Wasmtime
# 特性、桌面端完整测试仍需在 Milestone gate 覆盖。

[CmdletBinding()]
param(
    [string]$Base = 'HEAD',
    [switch]$DryRun,
    [switch]$NoUntracked,
    [string[]]$ExtraTestPackages = @()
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

# ---------- 包名映射 ----------
$packageArgs = @()
$testPackages = @()
if ($rustChanged) {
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
if ($rustChanged) {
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

# ---------- 插件特性 ----------
if ($pluginWasmFeature -and -not $script:hardFail) {
    Step 'test (plugin-wasm)' {
        cargo test -j 2 -p mhop-plugin-host --features plugin-wasm,host-bridge
    }
}

# 官方内置插件 relay-deploy（独立 workspace）的 fmt / clippy / test；不能只看 cargo test 的退出码掩盖前序失败。
if ($relayCompanionChanged -and -not $script:hardFail) {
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
if ($uiChanged -and -not $script:hardFail) {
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
if ($edgeChanged -and -not $script:hardFail) {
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
if ($desktopChanged -and -not $script:hardFail) {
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
