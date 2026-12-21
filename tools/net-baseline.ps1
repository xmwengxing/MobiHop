<#
.SYNOPSIS
  Collect a reproducible local Release baseline report for MobiHop networking.

.DESCRIPTION
  Runs the real in-process data-plane segmented latency harness (`perf_segments`)
  and optional criterion benches in Release mode, emitting structured JSON and
  Markdown summaries without touching production services or host overlays.

.PARAMETER Samples
  Number of packet samples passed to `perf_segments` (default: 300).

.PARAMETER OutDir
  Optional output directory for `baseline.json` and `baseline.md`.

.PARAMETER IncludeRoutingBench
  Also run `mobihop-routing` criterion benchmark (`--no-default-features` not used).
#>
param(
    [int]$Samples = 300,
    [string]$OutDir = "",
    [switch]$IncludeRoutingBench
)

$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    $GitSha = (git rev-parse --short HEAD).Trim()
    $Dirty = [bool](git status --porcelain --untracked-files=no)
    $OsDesc = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription
    $Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $CpuCount = [Environment]::ProcessorCount
    $UtcNow = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")

    Write-Host "=== Running perf_segments (release, samples=$Samples) ==="
    $PerfOut = & cargo run --release -j 2 -p mobihop-node --example perf_segments -- $Samples 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "perf_segments failed with exit code $LASTEXITCODE`n$PerfOut"
    }

    $RoutingBenchOut = ""
    if ($IncludeRoutingBench) {
        Write-Host "=== Running mobihop-routing bench (release) ==="
        $RoutingBenchOut = & cargo bench -j 2 -p mobihop-routing --bench routing -- --warm-up-time 1 --measurement-time 2 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            throw "mobihop-routing bench failed with exit code $LASTEXITCODE`n$RoutingBenchOut"
        }
    }

    $Report = [ordered]@{
        generatedAtUtc = $UtcNow
        gitSha         = $GitSha
        dirtyWorktree  = $Dirty
        os             = $OsDesc
        arch           = $Arch
        cpuCount       = $CpuCount
        samples        = $Samples
        perfSegments   = $PerfOut.Trim()
    }
    if ($IncludeRoutingBench) {
        $Report["routingBench"] = $RoutingBenchOut.Trim()
    }

    $Md = @"
# MobiHop Networking Release Baseline

- Generated (UTC): ``$UtcNow``
- Commit: ``$GitSha`` (dirty: ``$Dirty``)
- OS / Arch / CPUs: ``$OsDesc`` / ``$Arch`` / ``$CpuCount``
- Samples: ``$Samples``

## perf_segments (in-memory TUN + loopback UDP)

``````text
$($PerfOut.Trim())
``````
"@
    if ($IncludeRoutingBench) {
        $Md += @"

## mobihop-routing bench

``````text
$($RoutingBenchOut.Trim())
``````
"@
    }

    if ($OutDir) {
        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $JsonPath = Join-Path $OutDir "baseline.json"
        $MdPath = Join-Path $OutDir "baseline.md"
        $Report | ConvertTo-Json -Depth 5 | Set-Content -Path $JsonPath -Encoding UTF8
        $Md | Set-Content -Path $MdPath -Encoding UTF8
        Write-Host "Saved baseline report to: $JsonPath and $MdPath"
    } else {
        Write-Output $Md
    }
} finally {
    Pop-Location
}
