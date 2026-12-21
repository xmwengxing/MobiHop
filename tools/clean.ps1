<#
.SYNOPSIS
    MobiHop 磁盘卫生清理器：按档位清理 `target/` 构建产物，并给出体积报告。

.DESCRIPTION
    本项目单测目标极多（约 145 个测试二进制），每个测试二进制都静态链接一份
    `libmobihop_node`（~390 MB rlib + ~400 MB pdb），而 cargo **从不回收**旧
    fingerprint 的产物。于是每改一轮热 crate 就会在 `target/debug/deps` 留下
    一份死产物，`target/debug/incremental` 还会按会话累积（单会话 ~1 GB）。

    档位（默认只报告，不动文件）：

        report    只打印体积分布，不删除任何东西。
        light     删「纯垃圾」：incremental 会话、deps 下的 .o 中间件、
                  临时目录、tar 包、旧构建日志、桌面端 debug 产物。
                  编译缓存（rlib / pdb / 测试二进制 / release）全部保留。
        standard  light + 删最近 N 天之前构建的产物（默认 N=1）。
                  只保留「最近一次完整构建」的缓存；今天跑过
                  `cargo test --workspace` 时不会触发任何重编译。
        deep      standard + 整个删掉 `target/debug` 与桌面端 `target/debug`，
                  只留 `target/release`（安装包用的二进制）。
                  下一次 debug 构建是全量重编译，慎用。

.EXAMPLE
    pwsh -File tools/clean.ps1                     # 先看报告
    pwsh -File tools/clean.ps1 -Tier light         # 日常：删垃圾，不掉缓存
    pwsh -File tools/clean.ps1 -Tier standard      # 大测试批次收尾
    pwsh -File tools/clean.ps1 -Tier standard -KeepDays 0 -DryRun
    pwsh -File tools/clean.ps1 -Tier deep          # 彻底重置 debug 缓存

.NOTES
    清理期间不要跑 cargo；脚本检测到
    cargo / rustc 进程会拒绝执行（-Force 可跳过检测）。
#>
[CmdletBinding()]
param(
    [ValidateSet('report', 'light', 'standard', 'deep')]
    [string]$Tier = 'report',

    # standard 档：保留最近 N 天的构建产物。0 表示只保留「今天」的。
    [int]$KeepDays = 1,

    # 只打印将要删除的内容，不动文件。
    [switch]$DryRun,

    # 跳过「有 cargo/rustc 在跑」的检查（仅在你确知没有并发构建时使用）。
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# 体积阈值：超过则提示清理（实测：一次完整 workspace 测试后 debug 缓存约 60–90 GB）。
$warnBytes = 80GB

function Get-TreeBytes([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return 0 }
    if (Test-Path -LiteralPath $path -PathType Leaf) { return (New-Object System.IO.FileInfo $path).Length }
    $sum = 0L
    try {
        foreach ($f in [System.IO.Directory]::EnumerateFiles($path, '*', [System.IO.SearchOption]::AllDirectories)) {
            try { $sum += (New-Object System.IO.FileInfo $f).Length } catch { }
        }
    } catch { }
    return $sum
}

function Format-Size([long]$bytes) {
    if ($bytes -ge 1GB) { return ('{0:N2} GB' -f ($bytes / 1GB)) }
    if ($bytes -ge 1MB) { return ('{0:N1} MB' -f ($bytes / 1MB)) }
    return ('{0:N0} KB' -f ($bytes / 1KB))
}

$script:freed = 0L
$script:actions = New-Object System.Collections.ArrayList

function Remove-Tree([string]$path, [string]$label) {
    $bytes = Get-TreeBytes $path
    if ($bytes -eq 0 -and -not (Test-Path -LiteralPath $path)) { return }
    [void]$script:actions.Add([pscustomobject]@{ Action = $label; Path = $path; Size = (Format-Size $bytes) })
    if ($DryRun) { $script:freed += $bytes; return }
    try {
        # Remove-Item 逐文件删除在十万级文件上要几分钟；`rd /s /q` 快一个数量级。
        if (Test-Path -LiteralPath $path -PathType Container) {
            & cmd /c rd /s /q "$path" 2>$null | Out-Null
        } else {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        }
        $script:freed += $bytes
        Write-Host ("  removed  {0,-14} {1}" -f (Format-Size $bytes), $path) -ForegroundColor DarkGray
    } catch {
        Write-Host ("  FAILED   {0}  ({1})" -f $path, $_.Exception.Message) -ForegroundColor Red
    }
}

# 删除某个目录树下 mtime 早于 cutoff 的文件，再清掉空目录。
function Remove-Stale([string]$path, [datetime]$cutoff, [string]$label) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    $bytes = 0L
    $count = 0
    foreach ($f in [System.IO.Directory]::EnumerateFiles($path, '*', [System.IO.SearchOption]::AllDirectories)) {
        try {
            $fi = New-Object System.IO.FileInfo $f
            if ($fi.LastWriteTimeUtc -lt $cutoff) {
                $bytes += $fi.Length
                $count++
                if (-not $DryRun) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
            }
        } catch { }
    }
    if ($count -eq 0) { return }
    if (-not $DryRun) {
        # 自底向上删空目录（fingerprint 目录被清空后留着会让 cargo 误判）。
        Get-ChildItem -LiteralPath $path -Recurse -Directory -Force -ErrorAction SilentlyContinue |
            Sort-Object { $_.FullName.Length } -Descending |
            ForEach-Object {
                if (-not (Get-ChildItem -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue)) {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
    }
    [void]$script:actions.Add([pscustomobject]@{ Action = $label; Path = "$path (< $($cutoff.ToLocalTime().ToString('yyyy-MM-dd HH:mm')))"; Size = (Format-Size $bytes) })
    $script:freed += $bytes
    Write-Host ("  removed  {0,-14} {1}  ({2} files)" -f (Format-Size $bytes), $label, $count) -ForegroundColor DarkGray
}

function Show-Report {
    Write-Host ""
    Write-Host "=== MobiHop 磁盘占用（$root） ===" -ForegroundColor Cyan
    $rows = @(
        @{ Name = 'target/debug/deps';        Path = 'target/debug/deps' },
        @{ Name = 'target/debug/incremental'; Path = 'target/debug/incremental' },
        @{ Name = 'target/debug/examples';    Path = 'target/debug/examples' },
        @{ Name = 'target/debug/build';       Path = 'target/debug/build' },
        @{ Name = 'target/debug 其余(含交叉编译)'; Path = 'target/debug' },
        @{ Name = 'target/release';           Path = 'target/release' },
        @{ Name = 'target/mh-tmp (gate TEMP)'; Path = 'target/mh-tmp' },
        @{ Name = 'target/build-installers';  Path = 'target/build-installers' },
        @{ Name = '桌面端 target/debug';      Path = 'crates/mhop-desktop/target/debug' },
        @{ Name = '桌面端 target/release';    Path = 'crates/mhop-desktop/target/release' },
        @{ Name = 'ui/node_modules';          Path = 'ui/node_modules' },
        @{ Name = 'edge/cf-worker-relay/node_modules'; Path = 'edge/cf-worker-relay/node_modules' },
        @{ Name = '.codegraph (工具索引)';    Path = '.codegraph' },
        @{ Name = 'dist (安装包/SBOM)';       Path = 'dist' }
    )
    $targetTotal = Get-TreeBytes 'target'
    foreach ($r in $rows) {
        $b = Get-TreeBytes $r.Path
        if ($b -eq 0) { continue }
        # target/debug 其余 = 总和减去已单独列出的子目录，避免重复计数。
        if ($r.Name -like 'target/debug 其余*') {
            $b = $targetTotal - (Get-TreeBytes 'target/debug/deps') - (Get-TreeBytes 'target/debug/incremental') -
                 (Get-TreeBytes 'target/debug/examples') - (Get-TreeBytes 'target/debug/build') -
                 (Get-TreeBytes 'target/release') - (Get-TreeBytes 'target/mh-tmp') - (Get-TreeBytes 'target/build-installers')
            if ($b -le 0) { continue }
        }
        Write-Host ("  {0,-38} {1,10}" -f $r.Name, (Format-Size $b))
    }
    Write-Host ("  {0,-38} {1,10}" -f 'target 合计', (Format-Size $targetTotal)) -ForegroundColor Yellow
    if ($targetTotal -gt $warnBytes) {
        Write-Host ("  ⚠ target 超过 {0}，建议执行：pwsh -File tools/clean.ps1 -Tier standard" -f (Format-Size $warnBytes)) -ForegroundColor Yellow
    }
}

# --- 前置检查 ---------------------------------------------------------------
$busy = Get-Process -Name cargo, rustc, rustdoc -ErrorAction SilentlyContinue
if ($busy -and -not $Force) {
    Write-Host "检测到 cargo/rustc 正在运行，清理会打断构建。确认无并发构建后加 -Force 重试。" -ForegroundColor Red
    exit 1
}

Write-Host ""
Write-Host "=== MobiHop 磁盘卫生 (tier=$Tier, keepDays=$KeepDays$(if ($DryRun) { ', dry-run' })) ===" -ForegroundColor Cyan
$before = Get-TreeBytes '.'

if ($Tier -eq 'report') {
    Show-Report
    Write-Host ""
    Write-Host "（report 档不改动文件；加 -Tier light|standard|deep 才清理）" -ForegroundColor DarkGray
    return
}

$cutoff = (Get-Date).ToUniversalTime().AddDays(-$KeepDays)

# --- light：纯垃圾 -----------------------------------------------------------
Remove-Tree 'target/debug/incremental' 'incremental'

# deps 下的 .o 是 rustc 的中间件，cargo 的 freshness 判定只看 rlib/rmeta/可执行文件，
# 这些 .o 永不复用（实测单仓库可堆到 5 GB 以上）。
$oFiles = @(Get-ChildItem 'target/debug/deps' -Filter '*.o' -File -Force -ErrorAction SilentlyContinue)
if ($oFiles.Count -gt 0) {
    $oBytes = ($oFiles | Measure-Object -Property Length -Sum).Sum
    [void]$script:actions.Add([pscustomobject]@{ Action = 'deps/*.o'; Path = "$($oFiles.Count) 个编译中间件"; Size = (Format-Size $oBytes) })
    if (-not $DryRun) { $oFiles | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue } }
    $script:freed += $oBytes
    Write-Host ("  removed  {0,-14} target/debug/deps/*.o ({1} files)" -f (Format-Size $oBytes), $oFiles.Count) -ForegroundColor DarkGray
}
Remove-Tree 'target/mh-tmp' 'gate TEMP'
Remove-Tree 'target/tmp' 'tmp'
Remove-Tree 'target/target' 'nested target'
Get-ChildItem 'target' -Filter '*.tar.gz' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Tree $_.FullName 'tar 快照'
}
Get-ChildItem 'target' -Filter '*.log' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Tree $_.FullName '旧构建日志'
}
Remove-Tree 'crates/mhop-desktop/target/debug' '桌面端 debug'

# --- standard：只留最近一次构建 ----------------------------------------------
if ($Tier -in @('standard', 'deep')) {
    # target/debug/build 不能按文件删：cargo 只看 fingerprint 判断构建脚本是否需要重跑，
    # 单独删掉 out/ 里的生成文件（如 libsqlite3-sys 的 bindgen.rs）会留下"有效但缺文件"
    # 的构建结果，下一次编译才报 include! 失败。整个 build 目录只在 deep 档重置。
    foreach ($p in @('target/debug/deps', 'target/debug/examples', 'target/debug/.fingerprint', 'target/debug/incremental')) {
        Remove-Stale $p $cutoff (Split-Path -Leaf $p)
    }
    # 跨平台构建的交叉编译产物目录（如 target/x86_64-unknown-linux-gnu）同样漂移清理。
    Get-ChildItem 'target' -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'unknown-linux|apple-darwin|pc-windows' } |
        ForEach-Object { Remove-Stale $_.FullName $cutoff $_.Name }
}

# --- deep：整个 debug 缓存重置 ----------------------------------------------
if ($Tier -eq 'deep') {
    Remove-Tree 'target/debug' 'debug 缓存'
    Remove-Tree 'target/build-installers' '安装包暂存'
}

$after = Get-TreeBytes '.'

Write-Host ""
Write-Host "=== 结果 ===" -ForegroundColor Cyan
if ($script:actions.Count -gt 0) {
    $script:actions | Format-Table -AutoSize
} else {
    Write-Host "  没有可清理的内容。" -ForegroundColor DarkGray
}
Write-Host ("  释放：{0}   项目体积：{1} → {2}{3}" -f (Format-Size $script:freed), (Format-Size $before), (Format-Size $after), $(if ($DryRun) { '（dry-run，未实际删除）' } else { '' })) -ForegroundColor Green
Show-Report
