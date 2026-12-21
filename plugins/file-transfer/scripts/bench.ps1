# Phase 3 performance benchmark (loopback, release companion).
# Usage: pwsh -File scripts/bench.ps1 -Label phase2-baseline [-BigMb 1024] [-SmallCount 1000] [-DirCount 2000]
param(
    [string]$Label = "current",
    [int]$BigMb = 1024,
    [int]$SmallCount = 1000,
    [int]$DirCount = 2000,
    [switch]$SkipBig,
    [switch]$SkipSync
)
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root ("target\bench\" + $Label)
$outDir = Join-Path $root "target\bench"
$script:daemons = @()

function New-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start(); $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port; $listener.Stop(); return $port
}
function Start-Daemon([int]$listener, [int]$panel, [string]$dir, [string]$log) {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $arguments = @("daemon", "--bind", "127.0.0.1:$listener", "--dir", $dir, "--panel-port", "$panel")
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -RedirectStandardOutput $log -RedirectStandardError ($log + ".err") -WindowStyle Hidden
    $script:daemons += $process
    $marker = Join-Path $dir "daemon.json"
    for ($i = 0; $i -lt 80; $i++) {
        if ($process.HasExited) { throw "daemon exited: $((Get-Content ($log + '.err') -Raw))" }
        if (Test-Path $marker) {
            try {
                $data = Get-Content $marker -Raw | ConvertFrom-Json
                $null = Invoke-RestMethod -Uri $data.url -ErrorAction Stop
                return $data
            } catch { }
        }
        Start-Sleep -Milliseconds 200
    }
    throw "daemon not ready: $dir"
}
function ApiHeader([string]$base, [string]$token, [string]$method, [string]$path, $body = $null, [hashtable]$extra = @{}) {
    $headers = @{ "X-MobiHop-Token" = $token }
    foreach ($key in $extra.Keys) { $headers[$key] = $extra[$key] }
    if ($null -eq $body) {
        return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 180 -Method $method -Uri ($base + $path) -Headers $headers
    }
    $json = $body | ConvertTo-Json -Compress -Depth 8
    return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 180 -Method $method -ContentType "application/json" -Body $json -Uri ($base + $path) -Headers $headers
}
function New-RandomFile([string]$path, [int64]$size) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $chunk = [byte[]]::new(4MB)
        ([Random]::new(9001)).NextBytes($chunk)
        $written = [int64]0
        while ($written -lt $size) {
            $n = [int][Math]::Min([int64]$chunk.Length, $size - $written)
            $fs.Write($chunk, 0, $n)
            $written += $n
            if ($n -eq $chunk.Length) {
                $chunk[0] = [byte](($chunk[0] + 1) % 256)
            }
        }
    } finally { $fs.Dispose() }
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work, $outDir | Out-Null
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "a"; $dir2 = Join-Path $work "b"
$commit = ""
try { $commit = (git -C (Split-Path -Parent (Split-Path -Parent $root)) rev-parse --short HEAD 2>$null) } catch { }
$result = [ordered]@{
    label = $Label
    timestamp = (Get-Date).ToString("o")
    os = [Environment]::OSVersion.VersionString
    cpuCount = [Environment]::ProcessorCount
    commit = $commit
    exeLastWrite = (Get-Item -LiteralPath $exe).LastWriteTime.ToString("o")
    exeBytes = (Get-Item -LiteralPath $exe).Length
}

try {
    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "b.log")
    $token1 = [Uri]::UnescapeDataString(([Uri]$daemon1.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString(([Uri]$daemon2.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$panel1"; $base2 = "http://127.0.0.1:$panel2"
    $pair = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $pair
    $null = ApiHeader $base2 $token2 "Post" "/api/settings" $pair
    $settings2 = ((ApiHeader $base2 $token2 "Get" "/api/settings").Content | ConvertFrom-Json).settings

    if (-not $SkipBig) {
        $bigBytes = [int64]$BigMb * 1024 * 1024
        $big = Join-Path $work "big.bin"
        New-RandomFile $big $bigBytes
        $wantHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $big).Hash.ToLowerInvariant()
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $sendOutput = & $exe send --to "127.0.0.1:$listener2" --file $big --dir $dir2 2>&1 | Out-String
        $sendCode = $LASTEXITCODE
        $sw.Stop()
        $dest = Join-Path $dir2 "big.bin"
        $gotHash = if (Test-Path -LiteralPath $dest) { (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant() } else { "" }
        $result.big = [ordered]@{
            requestedMb = $BigMb
            exitCode = $sendCode
            elapsedMs = $sw.ElapsedMilliseconds
            throughputMiBPerSec = if ($sw.ElapsedMilliseconds -gt 0) { [Math]::Round($BigMb * 1000.0 / $sw.ElapsedMilliseconds, 2) } else { 0 }
            hashMatch = ($gotHash -eq $wantHash)
            output = $sendOutput.Trim()
        }
        Remove-Item -LiteralPath $big -Force -ErrorAction SilentlyContinue
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    }

    if (-not $SkipSync) {
        $syncDir = Join-Path $work "sync"
        New-Item -ItemType Directory -Force -Path $syncDir | Out-Null
        $smallPayload = [byte[]]::new(1024)
        ([Random]::new(42)).NextBytes($smallPayload)
        for ($i = 0; $i -lt $SmallCount; $i++) {
            [IO.File]::WriteAllBytes((Join-Path $syncDir ("s{0:D4}.bin" -f $i)), $smallPayload)
        }
        $syncBody = @{ autoAccept = "all"; sync = @{ enabled = $true; folder = $syncDir; peerIp = "127.0.0.1"; peerPort = $listener2; intervalSecs = 3600 } }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncBody
        $deadline = (Get-Date).AddSeconds(420)
        $count = 0
        while ((Get-Date) -lt $deadline) {
            $count = @([IO.Directory]::GetFiles($dir2, "s*.bin")).Count
            if ($count -ge $SmallCount) { break }
            Start-Sleep -Milliseconds 100
        }
        $sw.Stop()
        $result.syncSmall = [ordered]@{
            count = $SmallCount
            received = $count
            elapsedMs = $sw.ElapsedMilliseconds
            filesPerSec = if ($sw.ElapsedMilliseconds -gt 0) { [Math]::Round($SmallCount * 1000.0 / $sw.ElapsedMilliseconds, 2) } else { 0 }
        }
        $syncOff = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
        $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncOff
    }

    $listDir = Join-Path $dir2 "bigdir"
    New-Item -ItemType Directory -Force -Path $listDir | Out-Null
    for ($i = 0; $i -lt $DirCount; $i++) {
        [IO.File]::WriteAllBytes((Join-Path $listDir ("f{0:D5}.txt" -f $i)), [byte[]]@())
    }
    $localTimes = @()
    $remoteTimes = @()
    for ($round = 0; $round -lt 8; $round++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $local = ApiHeader $base2 $token2 "Get" "/api/browse/local?path=bigdir&limit=500"
        $sw.Stop(); $localTimes += $sw.Elapsed.TotalMilliseconds
    }
    $localJson = ((ApiHeader $base2 $token2 "Get" "/api/browse/local?path=bigdir&limit=500").Content | ConvertFrom-Json)
    for ($round = 0; $round -lt 8; $round++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $null = ApiHeader $base1 $token1 "Post" "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "bigdir"; limit = 500; offset = 0 }
        $sw.Stop(); $remoteTimes += $sw.Elapsed.TotalMilliseconds
    }
    $localAvg = ($localTimes | Measure-Object -Average).Average
    $remoteAvg = ($remoteTimes | Measure-Object -Average).Average
    $result.listBigDir = [ordered]@{
        entries = $DirCount
        pageSize = 500
        localFirstPageAvgMs = [Math]::Round($localAvg, 2)
        remoteFirstPageAvgMs = [Math]::Round($remoteAvg, 2)
        returned = @($localJson.entries).Count
        total = $localJson.total
        nextOffset = $localJson.nextOffset
    }

    $health = (ApiHeader $base2 $token2 "Get" "/api/health").Content | ConvertFrom-Json
    $result.metrics = $health.metrics
    $result.ok = $true
} catch {
    $result.ok = $false
    $result.error = $_.Exception.Message
    Write-Host ("BENCH ERROR: " + $_.Exception.Message) -ForegroundColor Red
} finally {
    foreach ($process in $script:daemons) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
    $jsonPath = Join-Path $outDir ($Label + ".json")
    $json = $result | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($jsonPath, $json)
    Write-Host $json
    Write-Host ("RESULT_JSON=" + $jsonPath)
}
if (-not $result.ok) { exit 1 }