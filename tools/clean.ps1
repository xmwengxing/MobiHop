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
    清理期间不要跑 cargo；脚本检测到 cargo / rustc 进程会拒绝执行（-Force 可跳过检测）。
    释放量只统计已确认删除的内容；只要有项目未删干净（占用/权限等），退出码为 1，
    report / dry-run 和全部清理成功时退出码为 0。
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

function Format-Size([long]$bytes) {
    if ($bytes -ge 1GB) { return ('{0:N2} GB' -f ($bytes / 1GB)) }
    if ($bytes -ge 1MB) { return ('{0:N1} MB' -f ($bytes / 1MB)) }
    return ('{0:N0} KB' -f ($bytes / 1KB))
}

# 统一转成相对于仓库根的完整反斜杠路径（避免 cmd /c rd 把正斜杠当成命令开关）。
function Resolve-CleanPath([string]$path) {
    $candidate = if ([System.IO.Path]::IsPathRooted($path)) { $path } else { Join-Path $root $path }
    return [System.IO.Path]::GetFullPath($candidate)
}

# 手工按单目录粒度枚举文件：单个坏文件、超长路径、权限异常子目录只跳过当前项，
# 不会像 lazy EnumerateFiles(AllDirectories) 那样一次 MoveNext 异常中止整棵树。
# 目录 junction / symlink 一律不跟随（既不重复计入体积，也不跨链接处理外部内容）。
function Get-SafeFileInfos([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        try { Write-Output (New-Object System.IO.FileInfo $path) } catch { }
        return
    }
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($path)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $files = @()
        try { $files = @([System.IO.Directory]::EnumerateFiles($dir)) } catch { $files = @() }
        foreach ($f in $files) {
            try {
                $fi = New-Object System.IO.FileInfo $f
                $null = $fi.Length
                $null = $fi.LastWriteTimeUtc
                Write-Output $fi
            } catch { }
        }
        $subdirs = @()
        try { $subdirs = @([System.IO.Directory]::EnumerateDirectories($dir)) } catch { $subdirs = @() }
        foreach ($d in $subdirs) {
            try {
                $attr = [System.IO.File]::GetAttributes($d)
                if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $stack.Push($d)
            } catch { }
        }
    }
}

function Get-ChildDirsSafe([string]$path) {
    $result = New-Object System.Collections.ArrayList
    $stack = New-Object 'System.Collections.Generic.Stack[string]'
    $stack.Push($path)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $subdirs = @()
        try { $subdirs = @([System.IO.Directory]::EnumerateDirectories($dir)) } catch { $subdirs = @() }
        foreach ($d in $subdirs) {
            try {
                $attr = [System.IO.File]::GetAttributes($d)
                if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                [void]$result.Add($d)
                $stack.Push($d)
            } catch { }
        }
    }
    return $result
}

function Get-TreeBytes([string]$path) {
    $full = Resolve-CleanPath $path
    if (-not (Test-Path -LiteralPath $full)) { return [long]0 }
    try {
        $attr = [System.IO.File]::GetAttributes($full)
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return [long]0 }
    } catch { }
    $sum = 0L
    foreach ($fi in Get-SafeFileInfos $full) {
        try { $sum += $fi.Length } catch { }
    }
    return $sum
}

function Remove-FileVerified([string]$filePath) {
    try { [System.IO.File]::Delete(("\\?\" + $filePath)) } catch { }
    if (Test-Path -LiteralPath $filePath) {
        Remove-Item -LiteralPath $filePath -Force -ErrorAction SilentlyContinue
    }
    return (-not (Test-Path -LiteralPath $filePath))
}

function Remove-ContainerVerified([string]$dirPath) {
    # 若传入的本身就是目录链接，只删除链接本体，绝不递归删除链接目标。
    try {
        $attr = [System.IO.File]::GetAttributes($dirPath)
        if (($attr -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            [System.IO.Directory]::Delete($dirPath, $false)
            return (-not (Test-Path -LiteralPath $dirPath))
        }
    } catch { }

    # 优先 .NET 长路径删除；失败再回落到标准反斜杠全路径的 rd 与 Remove-Item。
    try { [System.IO.Directory]::Delete(("\\?\" + $dirPath), $true) } catch { }
    if (Test-Path -LiteralPath $dirPath) {
        & cmd /c rd /s /q "$dirPath" 2>$null | Out-Null
    }
    if (Test-Path -LiteralPath $dirPath) {
        Remove-Item -LiteralPath $dirPath -Recurse -Force -ErrorAction SilentlyContinue
    }
    return (-not (Test-Path -LiteralPath $dirPath))
}

$script:freed = 0L
$script:failed = 0
$script:actions = New-Object System.Collections.ArrayList

function Remove-Tree([string]$path, [string]$label) {
    $full = Resolve-CleanPath $path
    if (-not (Test-Path -LiteralPath $full)) { return }
    $isDir = Test-Path -LiteralPath $full -PathType Container
    $bytes = if ($isDir) { Get-TreeBytes $full } else { (New-Object System.IO.FileInfo $full).Length }
    if ($DryRun) {
        $script:freed += $bytes
        [void]$script:actions.Add([pscustomobject]@{ Action = $label; Path = $full; Size = (Format-Size $bytes) })
        Write-Host ("  would remove  {0,-14} {1}" -f (Format-Size $bytes), $full) -ForegroundColor DarkGray
        return
    }
    $ok = if ($isDir) { Remove-ContainerVerified $full } else { Remove-FileVerified $full }
    if ($ok) {
        $script:freed += $bytes
        [void]$script:actions.Add([pscustomobject]@{ Action = $label; Path = $full; Size = (Format-Size $bytes) })
        Write-Host ("  removed  {0,-14} {1}" -f (Format-Size $bytes), $full) -ForegroundColor DarkGray
    } else {
        $remainBytes = 0L
        if (Test-Path -LiteralPath $full -PathType Container) { $remainBytes = Get-TreeBytes $full }
        elseif (Test-Path -LiteralPath $full) { try { $remainBytes = (New-Object System.IO.FileInfo $full).Length } catch { } }
        $actualFreed = [math]::Max(0L, ($bytes - $remainBytes))
        $script:freed += $actualFreed
        $script:failed++
        [void]$script:actions.Add([pscustomobject]@{ Action = "$label（未完成）"; Path = $full; Size = ("剩余 " + (Format-Size $remainBytes)) })
        Write-Host ("  FAILED   {0}  (残留 {1}；只计入实际删除的 {2})" -f $full, (Format-Size $remainBytes), (Format-Size $actualFreed)) -ForegroundColor Red
    }
}

# 删除某个目录树下 mtime 早于 cutoff 的文件，再清掉空目录。
function Remove-Stale([string]$path, [datetime]$cutoff, [string]$label) {
    $full = Resolve-CleanPath $path
    if (-not (Test-Path -LiteralPath $full)) { return }
    $bytes = 0L
    $deletedCount = 0
    $failCount = 0
    foreach ($fi in Get-SafeFileInfos $full) {
        try {
            if ($fi.LastWriteTimeUtc -lt $cutoff) {
                if ($DryRun) {
                    $bytes += $fi.Length
                    $deletedCount++
                } elseif (Remove-FileVerified $fi.FullName) {
                    $bytes += $fi.Length
                    $deletedCount++
                } else {
                    $failCount++
                }
            }
        } catch { }
    }
    if (-not $DryRun) {
        # 自底向上删空目录（fingerprint 目录被清空后留着会让 cargo 误判）。
        $dirs = @(Get-ChildDirsSafe $full) | Sort-Object { $_.Length } -Descending
        foreach ($d in $dirs) {
            try {
                $hasAny = @([System.IO.Directory]::EnumerateFileSystemEntries($d))
                if ($hasAny.Count -eq 0) {
                    [System.IO.Directory]::Delete(("\\?\" + $d), $false)
                }
            } catch { }
        }
    }
    if ($bytes -eq 0 -and $failCount -eq 0) { return }
    $cutoffText = $cutoff.ToLocalTime().ToString('yyyy-MM-dd HH:mm')
    [void]$script:actions.Add([pscustomobject]@{ Action = $label; Path = "$full (< $cutoffText)"; Size = (Format-Size $bytes) })
    $script:freed += $bytes
    if ($DryRun) {
        Write-Host ("  would remove  {0,-14} {1}  ({2} files)" -f (Format-Size $bytes), $label, $deletedCount) -ForegroundColor DarkGray
    } else {
        Write-Host ("  removed  {0,-14} {1}  ({2} files)" -f (Format-Size $bytes), $label, $deletedCount) -ForegroundColor DarkGray
    }
    if ($failCount -gt 0) {
        $script:failed += $failCount
        Write-Host ("  FAILED   {0} 有 {1} 个过期文件未能删除（可能被占用）" -f $label, $failCount) -ForegroundColor Red
    }
}

function Show-Report {
    Write-Host ""
    Write-Host "=== MobiHop 磁盘占用（$root） ===" -ForegroundColor Cyan
    $rows = @(
        @{ Name = 'target/debug/deps';        Path = 'target/debug/deps' },
        @{ Name = 'target/debug/incremental'; Path = 'target/debug/incremental' },
        @{ Name = 'target/debug/examples';    Path = 'target/debug/examples' },
        @{ Name = 'target/debug/build';       Path = 'target/debug/build' },
        @{ Name = 'target/debug 其余(含交叉编译)'; Path = '' },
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
    # 每个目录只扫描一次，减去子目录时直接复用已算出的值，避免重复遍历数十 GB 缓存目录。
    $sizeMap = @{}
    foreach ($r in $rows) {
        if ($r.Path) { $sizeMap[$r.Path] = Get-TreeBytes $r.Path }
    }
    foreach ($r in $rows) {
        if ($r.Name -like 'target/debug 其余*') {
            $b = $targetTotal - ($sizeMap['target/debug/deps'] + $sizeMap['target/debug/incremental'] +
                 $sizeMap['target/debug/examples'] + $sizeMap['target/debug/build'] +
                 $sizeMap['target/release'] + $sizeMap['target/mh-tmp'] + $sizeMap['target/build-installers'])
            if ($b -le 0) { continue }
        } else {
            $b = $sizeMap[$r.Path]
            if ($b -eq 0) { continue }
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
$depsDir = Resolve-CleanPath 'target/debug/deps'
$oFiles = @(Get-ChildItem -LiteralPath $depsDir -Filter '*.o' -File -Force -ErrorAction SilentlyContinue)
if ($oFiles.Count -gt 0) {
    $oBytes = 0L
    $oDeleted = 0
    $oFailed = 0
    foreach ($of in $oFiles) {
        if ($DryRun) {
            $oBytes += $of.Length
            $oDeleted++
        } elseif (Remove-FileVerified $of.FullName) {
            $oBytes += $of.Length
            $oDeleted++
        } else {
            $oFailed++
        }
    }
    if ($oDeleted -gt 0 -or $oFailed -gt 0) {
        [void]$script:actions.Add([pscustomobject]@{ Action = 'deps/*.o'; Path = "$oDeleted 个已清理编译中间件"; Size = (Format-Size $oBytes) })
        $script:freed += $oBytes
        Write-Host ("  removed  {0,-14} target/debug/deps/*.o ({1} files)" -f (Format-Size $oBytes), $oDeleted) -ForegroundColor DarkGray
    }
    if ($oFailed -gt 0) {
        $script:failed += $oFailed
        Write-Host ("  FAILED   deps/*.o 有 {0} 个文件未能删除" -f $oFailed) -ForegroundColor Red
    }
}
Remove-Tree 'target/mh-tmp' 'gate TEMP'
Remove-Tree 'target/tmp' 'tmp'
Remove-Tree 'target/target' 'nested target'
Get-ChildItem -LiteralPath (Resolve-CleanPath 'target') -Filter '*.tar.gz' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
    Remove-Tree $_.FullName 'tar 快照'
}
Get-ChildItem -LiteralPath (Resolve-CleanPath 'target') -Filter '*.log' -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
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
    Get-ChildItem -LiteralPath (Resolve-CleanPath 'target') -Directory -Force -ErrorAction SilentlyContinue |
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

if (-not $DryRun -and $script:failed -gt 0) {
    Write-Host ("  清理未全部完成：{0} 个项目未能删除（文件被占用或权限限制），上方释放量仅为实际删除部分。" -f $script:failed) -ForegroundColor Red
    exit 1
}
