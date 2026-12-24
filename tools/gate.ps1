# MobiHop 全量门禁（主 workspace + 桌面端独立 workspace）。
#
# 用法（仓库根目录）：
#   pwsh -File tools/gate.ps1
#   pwsh -File tools/gate.ps1 -SkipDesktop   # 跳过 Tauri 桌面端（首次拉取依赖较慢）
#
# 纪律：主 workspace 执行严格许可证门禁；桌面端因 Tauri 的 Linux 依赖链
# （MPL-2.0 / BSL-1.0）单独执行门禁，不放宽主项目白名单。

param(
    [switch]$SkipDesktop,
    [switch]$SkipDeny,
    # 仅后端快跑：跳过前端构建与新鲜度校验。`ui/dist` 不入库，所以只有本机已构建过
    # 时才能跳过；CI 与发布检查**不得**使用。正常情况不需要它：指纹一致时脚本会
    # 自动跳过 `npm run build`。
    [switch]$SkipUi,
    # 只列出将要执行的步骤与命令，不真正跑（脚本自检 / 文档对账用）。
    [switch]$DryRun,
    # 跳过 Android 门禁（非全量，发布前不得使用）。
    [switch]$SkipAndroid
)

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$failures = @()
$timings = @()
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
        Write-Host "FAILED: $name" -ForegroundColor Red
    }
}

Set-Location $root
$env:PATH = (Join-Path $env:USERPROFILE '.cargo\bin') + ';' + $env:PATH
# 沙箱环境下子进程不能写系统 %TEMP%。
$env:TEMP = Join-Path $root 'target\mh-tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
# 保留调用环境的网络配置；本地回环集成测试必须直连。
$env:NO_PROXY = (@($env:NO_PROXY, '127.0.0.1', 'localhost', '::1') | Where-Object { $_ }) -join ','
$env:no_proxy = $env:NO_PROXY

# 前端构建：`crates/mhop-rpc/build.rs` 把 `ui/dist` 内嵌进二进制，但 `ui/dist` 是
# 构建产物且**不入库**。因此门禁必须保证 dist 存在且与源码一致。
#
# 指纹一致时跳过 `npm run build`：Vite 即使内容不变也会重写 dist 的 mtime，而
# build.rs 对 dist 全量 rerun-if-changed，会触发整个 Rust workspace 的级联重编。
# 不一致或无指纹时必须构建，构建后再校验一次——「改了 ui/src 忘了重建」仍然不可能发生。
Step 'ui build' {
    if ($SkipUi) {
        if (-not (Test-Path (Join-Path $root 'ui\dist\index.html'))) {
            Write-Host 'SKIP: -SkipUi 但 ui/dist 不存在 → 后续 cargo 步骤会失败' -ForegroundColor Yellow
        } else {
            Write-Host 'SKIP: -SkipUi（使用本机已有 ui/dist，未校验新鲜度）' -ForegroundColor Yellow
        }
        $global:LASTEXITCODE = 0
        return
    }
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— ui/dist 不入库，cargo 构建需要前端产物' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    Push-Location (Join-Path $root 'ui')
    try {
        if (-not (Test-Path 'node_modules')) {
            Write-Host 'ui/node_modules 缺失 → npm ci'
            & npm ci
            if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1; return }
        }
        # 预检只用于判断是否需要构建；不一致的详细指纹留给手动 --check 查看，
        # 避免门禁在正常重建前先打印一段红色「失败」信息。
        $hashOutput = & node scripts/write-src-hash.mjs --check 2>&1
        $hashExit = $LASTEXITCODE
        if ($hashExit -eq 0) {
            Write-Host 'SKIP: ui/dist 与源码指纹一致，跳过 npm run build' -ForegroundColor Green
            $global:LASTEXITCODE = 0
            return
        }
        if ($hashExit -eq 2) {
            Write-Host 'ui/dist 尚无指纹或未构建 → npm run build'
        } else {
            Write-Host 'ui/dist 已过期（源码或构建输入变化）→ npm run build'
        }
        & npm run build
        if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1; return }
        & node scripts/write-src-hash.mjs --check
    } finally { Pop-Location }
}

Step 'fmt' { cargo fmt --all -- --check }
Step 'clippy' { cargo clippy -j 2 --workspace --all-targets -- -D warnings }
Step 'test' { cargo test -j 2 --workspace }

# plugin-wasm 特性不在默认 workspace 测试覆盖里（默认构建不含 Wasmtime），
# 之前只在真机上手动跑过（ISS-P2-11）：这里固定入门禁，漏测 = 未测。
Step 'clippy (plugin-wasm)' {
    cargo clippy -j 2 -p mobihop-cli --features plugin-wasm --all-targets -- -D warnings
}
Step 'test (plugin-wasm)' {
    cargo test -j 2 -p mhop-plugin-host --features plugin-wasm,host-bridge
    if ($LASTEXITCODE -ne 0) { return }
    cargo test -j 2 -p mobihop-node --features plugin-wasm --lib plugin_events
}

# MCP 互操作：用官方 TypeScript SDK 同时走 Streamable HTTP 与 stdio，
# 覆盖 initialize / tools/list / tools/call / 错误内容 / ping / 会话关闭。
Step 'mcp client conformance' {
    cargo build -j 2 -p mobihop-cli
    if ($LASTEXITCODE -ne 0) { return }
    Push-Location (Join-Path $root 'ui')
    try {
        & npm run test:mcp
        if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1; return }
    } finally { Pop-Location }
}

# UI 单测（纯 node 脚本，不依赖浏览器）：api 客户端 / SHA-256 / 远程智能体 契约。
Step 'ui unit tests' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— UI 单测无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    Push-Location (Join-Path $root 'ui')
    try {
        foreach ($t in @('test:api-client', 'test:sha256', 'test:remote-agent', 'test:sha256:cross', 'test:seeds', 'test:views', 'test:plugin-center', 'test:plugin-sdk', 'test:theme', 'test:i18n')) {
            & npm run $t
            if ($LASTEXITCODE -ne 0) {
                Write-Host "FAILED: ui npm run $t" -ForegroundColor Red
                $global:LASTEXITCODE = 1
                return
            }
        }
    } finally { Pop-Location }
}

# relay-deploy 插件 iframe UI 纯逻辑行为测试（logic.js 状态机 / 脱敏 / 轮询退避 / GUI 边界）。
Step 'relay-deploy ui logic' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— relay-deploy UI logic 测试无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    & node --test (Join-Path $root 'plugins\relay-deploy\plugin\tests\logic.test.cjs')
    if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1 }
}

# 主题与触控基线的**真实浏览器**审计（P1-6）：40px 是命中区要求、浅色对比度也只有
# 渲染后才知道，`min-height` 会被 `display: inline` 忽略 —— 纯静态检查挡不住。
# 需要本机 Chrome；缺失时如实失败，不静默跳过。
Step 'ui theme & a11y audit' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— 主题/触控审计无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    Push-Location (Join-Path $root 'ui')
    try {
        & npm run audit:theme-a11y
    } finally { Pop-Location }
}

# 边缘 Worker（Cloudflare Relay）：类型检查 + 单测；独立 package，不在 ui/ 里。
Step 'edge worker' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— Edge 单测无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    Push-Location (Join-Path $root 'edge\cf-worker-relay')
    try {
        if (-not (Test-Path 'node_modules')) {
            Write-Host 'edge/cf-worker-relay/node_modules 缺失 → npm ci'
            & npm ci
            if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1; return }
        }
        & npm run typecheck
        if ($LASTEXITCODE -ne 0) { $global:LASTEXITCODE = 1; return }
        & npm test
    } finally { Pop-Location }
}

# Phase 2：官方盲中继每日优选 IP 生成器（纯 Node 单测；无第三方依赖）。
Step 'official edge ips generator' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— 官方优选 IP 生成器单测无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    & node --test scripts/build-official-edge-ips.test.mjs
}

# Phase 2（发布准备）：@mobihop/cli npm 包模板、版本一致性与零生命周期脚本检查。
Step 'npm packaging check' {
    if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
        Write-Host 'FAILED: 未安装 node —— npm 包检查无法执行' -ForegroundColor Red
        $global:LASTEXITCODE = 1
        return
    }
    & node packaging/npm/scripts/prepare-npm-packages.mjs --check
}

# 官方内置插件「中继部署」Companion（独立 workspace，根 cargo --workspace 覆盖不到）：
# fmt / clippy / test 分开成独立 Step，避免后一条命令掩盖前一条失败。
Step 'fmt (relay-deploy plugin companion)' {
    Push-Location (Join-Path $root 'plugins\relay-deploy\companion')
    try { cargo fmt --all -- --check } finally { Pop-Location }
}
Step 'clippy (relay-deploy plugin companion)' {
    Push-Location (Join-Path $root 'plugins\relay-deploy\companion')
    try { cargo clippy -j 2 --all-targets -- -D warnings } finally { Pop-Location }
}
Step 'test (relay-deploy plugin companion)' {
    Push-Location (Join-Path $root 'plugins\relay-deploy\companion')
    try { cargo test -j 2 } finally { Pop-Location }
}

if (-not $SkipDeny) {
    Step 'deny (主 workspace)' { cargo deny --locked check licenses bans advisories sources }
    Step 'deny (relay-deploy plugin companion)' {
        Push-Location (Join-Path $root 'plugins\relay-deploy\companion')
        try { cargo deny --locked --config (Join-Path $root 'deny.toml') check licenses bans advisories sources } finally { Pop-Location }
    }
}

if (-not $SkipDesktop) {
    Set-Location (Join-Path $root 'crates\mhop-desktop')
    Step 'fmt (desktop)' { cargo fmt -p mhop-desktop -- --check }
    Step 'clippy (desktop)' { cargo clippy -j 2 --all-targets -- -D warnings }
    Step 'test (desktop)' { cargo test -j 2 }
    if (-not $SkipDeny) {
        Step 'deny (desktop)' { cargo deny --locked check licenses bans advisories sources }
    }
    Set-Location $root
}

if (-not $SkipAndroid) {
    $sdk = $env:ANDROID_HOME
    if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
    if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
    if (Test-Path $sdk) {
        $env:ANDROID_HOME = $sdk
        $ndk = $env:ANDROID_NDK_HOME
        if (-not $ndk) {
            $ndkDir = Get-ChildItem -Path (Join-Path $sdk 'ndk') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($ndkDir) { $ndk = $ndkDir.FullName }
        }
        if ($ndk) {
            $ndkBin = Join-Path $ndk 'toolchains\llvm\prebuilt\windows-x86_64\bin'
            $clang = Join-Path $ndkBin 'aarch64-linux-android26-clang.cmd'
            if (Test-Path $clang) {
                $env:CC_aarch64_linux_android = $clang
                $env:AR_aarch64_linux_android = (Join-Path $ndkBin 'llvm-ar.exe')
                $env:RANLIB_aarch64_linux_android = (Join-Path $ndkBin 'llvm-ranlib.exe')
                $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $clang
            }
        }
    }

    Step 'clippy (mhop-android host)' {
        cargo clippy -j 2 -p mhop-android --all-targets -- -D warnings
    }
    Step 'check (mobihop-node aarch64-linux-android)' {
        if (-not $env:CC_aarch64_linux_android) {
            Write-Host 'FAILED: 未找到 Android NDK clang（aarch64-linux-android26-clang.cmd）' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        cargo check -j 2 -p mobihop-node --target aarch64-linux-android --no-default-features --features android
    }
    Step 'clippy (mhop-android aarch64-linux-android)' {
        if (-not $env:CC_aarch64_linux_android) {
            Write-Host 'FAILED: 未找到 Android NDK clang（aarch64-linux-android26-clang.cmd）' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        cargo clippy -j 2 -p mhop-android --target aarch64-linux-android -- -D warnings
    }
    Step 'android gradle tests & lint' {
        if (-not $sdk -or -not (Test-Path $sdk)) {
            Write-Host "FAILED: 未找到 Android SDK：$sdk" -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }

        $jdkCandidates = @()
        if ($env:JAVA_HOME) { $jdkCandidates += $env:JAVA_HOME }
        $jdkCandidates += (Join-Path $env:USERPROFILE 'Tools\android\jdk17\jdk-17.0.21+9')
        $jdkCandidates += (Get-ChildItem -Path (Join-Path $env:USERPROFILE 'Tools\android\jdk*') -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            @($_.FullName) + (Get-ChildItem -Path $_.FullName -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName)
        })
        $jdk = $jdkCandidates | Where-Object { $_ -and (Test-Path (Join-Path $_ 'bin\java.exe')) } | Select-Object -First 1
        if (-not $jdk) {
            Write-Host 'FAILED: 未找到 JDK 17（Android 门禁必需）' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        $env:JAVA_HOME = $jdk

        $gradle = (Get-Command gradle -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source)
        if (-not $gradle) {
            $gDir = Get-ChildItem -Path (Join-Path $env:USERPROFILE 'Tools\android\gradle-*') -Directory -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
            if ($gDir -and (Test-Path (Join-Path $gDir.FullName 'bin\gradle.bat'))) {
                $gradle = Join-Path $gDir.FullName 'bin\gradle.bat'
            }
        }
        if (-not $gradle) {
            $wrapper = Join-Path $root 'android\gradlew.bat'
            if (Test-Path $wrapper) { $gradle = $wrapper }
        }
        if (-not $gradle) {
            Write-Host 'FAILED: 未找到 gradle' -ForegroundColor Red
            $global:LASTEXITCODE = 1
            return
        }
        & $gradle --project-dir (Join-Path $root 'android') :core-native:testDebugUnitTest :core-api:test :app:testDebugUnitTest :app:lintDebug
    }
}

$gateClock.Stop()
Write-Host ""
Write-Host "=== timings ===" -ForegroundColor Cyan
$timings | Format-Table -AutoSize | Out-String | Write-Host
Write-Host ("total: {0:N1}s" -f $gateClock.Elapsed.TotalSeconds) -ForegroundColor Cyan

# 机器可读的最近一次运行记录（target/ 不入库）；外部账本仍由人登记。
try {
    $commit = (& git rev-parse HEAD).Trim()
    $dirty = (@(& git status --porcelain).Count -gt 0)
    $result = if ($DryRun) { 'DRY-RUN' } elseif ($failures.Count -eq 0) { 'ALL GATES PASSED' } else { 'FAILED' }
    [pscustomobject]@{
        generatedAt = (Get-Date).ToString('o')
        commit = $commit
        worktreeDirty = $dirty
        result = $result
        totalSeconds = [math]::Round($gateClock.Elapsed.TotalSeconds, 1)
        steps = $timings
        failures = $failures
    } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $root 'target\gate-timing.json') -Encoding utf8
    Write-Host 'NOTE: 已写 target/gate-timing.json；请把结果登记到外部 内部验证记录。' -ForegroundColor DarkGray
} catch {
    Write-Host "WARN: 写 target/gate-timing.json 失败：$($_.Exception.Message)" -ForegroundColor Yellow
}

if ($failures.Count -eq 0) {
    if ($DryRun) {
        Write-Host "DRY-RUN OK（未执行任何门禁步骤）" -ForegroundColor Yellow
        exit 0
    }
    Write-Host "ALL GATES PASSED" -ForegroundColor Green
    exit 0
}
Write-Host "FAILED GATES: $($failures -join ', ')" -ForegroundColor Red
exit 1
