# Phase 3 soak test: continuous sync + periodic transfers over a long window (default 30 minutes).
# Usage: pwsh -File scripts/soak.ps1 [-Minutes 30] [-Label soak-30m]
param(
    [int]$Minutes = 30,
    [string]$Label = "soak"
)
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$sourceExe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$outDir = Join-Path $root "target\bench"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$work = Join-Path $outDir ("soak-run-" + $Label)
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$exe = Join-Path $work "mobihop-transfer.exe"
Copy-Item -LiteralPath $sourceExe -Destination $exe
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
                $data | Add-Member -NotePropertyName pid -NotePropertyValue $process.Id -Force
                return $data
            } catch { }
        }
        Start-Sleep -Milliseconds 200
    }
    throw "daemon not ready: $dir"
}
function ApiHeader([string]$base, [string]$token, [string]$method, [string]$path, $body = $null) {
    $headers = @{ "X-MobiHop-Token" = $token }
    if ($null -eq $body) {
        return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 60 -Method $method -Uri ($base + $path) -Headers $headers
    }
    $json = $body | ConvertTo-Json -Compress -Depth 8
    return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 60 -Method $method -ContentType "application/json" -Body $json -Uri ($base + $path) -Headers $headers
}
function New-RandomFile([string]$path, [int64]$size, [int]$seed) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $chunk = [byte[]]::new([int][Math]::Min($size, 1MB))
        ([Random]::new($seed)).NextBytes($chunk)
        $written = [int64]0
        while ($written -lt $size) {
            $n = [int][Math]::Min([int64]$chunk.Length, $size - $written)
            $fs.Write($chunk, 0, $n); $written += $n
            if ($n -eq $chunk.Length) { $chunk[0] = [byte](($chunk[0] + 1) % 256) }
        }
    } finally { $fs.Dispose() }
}
function Get-RssMb([int]$processId) {
    try { return [Math]::Round((Get-Process -Id $processId -ErrorAction Stop).WorkingSet64 / 1MB, 1) } catch { return 0 }
}

if (-not (Test-Path -LiteralPath $sourceExe)) { throw "missing release companion: $sourceExe" }
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "a"; $dir2 = Join-Path $work "b"
$syncDir = Join-Path $work "sync-src"
$sendDir = Join-Path $work "send-src"
New-Item -ItemType Directory -Force -Path $syncDir, $sendDir | Out-Null
$commit = ""
try { $commit = (git -C (Split-Path -Parent (Split-Path -Parent $root)) rev-parse --short HEAD 2>$null) } catch { }
$result = [ordered]@{
    label = $Label
    timestamp = (Get-Date).ToString("o")
    minutes = $Minutes
    os = [Environment]::OSVersion.VersionString
    cpuCount = [Environment]::ProcessorCount
    commit = $commit
    exeBytes = (Get-Item -LiteralPath $exe).Length
    cycles = 0
    syncFilesExpected = 0
    syncFilesPresent = 0
    sendsOk = 0
    sendsFailed = 0
    hashMismatches = 0
    restarts = 0
    peakRssMb = 0
    maxHandles = 0
    errors = @()
    ok = $false
}

try {
    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "b.log")
    $token1 = [Uri]::UnescapeDataString(([Uri]$daemon1.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString(([Uri]$daemon2.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$panel1"; $base2 = "http://127.0.0.1:$panel2"
    $pairOff = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $pairOff
    $null = ApiHeader $base2 $token2 "Post" "/api/settings" $pairOff
    $settings2 = ((ApiHeader $base2 $token2 "Get" "/api/settings").Content | ConvertFrom-Json).settings
    $syncBody = @{ autoAccept = "all"; sync = @{ enabled = $true; folder = $syncDir; peerIp = "127.0.0.1"; peerPort = $listener2; intervalSecs = 5 } }
    $syncResp = ApiHeader $base1 $token1 "Post" "/api/settings" $syncBody
    if ($syncResp.StatusCode -ne 200) { throw "enable sync failed: $($syncResp.StatusCode)" }
    $deadline = (Get-Date).AddMinutes($Minutes)
    $lastSend = Get-Date
    $sendIndex = 0
    $cycle = 0
    while ((Get-Date) -lt $deadline) {
        $cycle++
        $result.cycles = $cycle
        # 1) add a new sync file each cycle; verify a file from two cycles ago has synced
        if ($cycle -ge 3) {
            $oldName = "soak-{0:D4}.bin" -f ($cycle - 2)
            if (-not (Test-Path -LiteralPath (Join-Path $dir2 $oldName))) {
                $result.errors += "missing sync file $oldName"
            }
        }
        $name = "soak-{0:D4}.bin" -f $cycle
        $srcFile = Join-Path $syncDir $name
        [IO.File]::WriteAllBytes($srcFile, [byte[]]::new(4096))
        $result.syncFilesExpected++
        Start-Sleep -Milliseconds 1500
        # 2) modify an existing sync file to exercise change-copy path
        if ($cycle -ge 2) {
            $prev = Join-Path $syncDir ("soak-{0:D4}.bin" -f ($cycle - 1))
            [IO.File]::WriteAllBytes($prev, [byte[]](1..64))
        }
        # 3) periodic 16 MiB transfer with hash verification
        if (((Get-Date) - $lastSend).TotalSeconds -ge 60) {
            $sendIndex++
            $big = Join-Path $sendDir ("xfer-{0:D3}.bin" -f $sendIndex)
            New-RandomFile $big (16MB) (1000 + $sendIndex)
            $want = (Get-FileHash -Algorithm SHA256 -LiteralPath $big).Hash.ToLowerInvariant()
            $out = & $exe send --to "127.0.0.1:$listener2" --file $big --dir $dir2 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath (Join-Path $dir2 ("xfer-{0:D3}.bin" -f $sendIndex)))) {
                $got = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir2 ("xfer-{0:D3}.bin" -f $sendIndex))).Hash.ToLowerInvariant()
                if ($got -eq $want) { $result.sendsOk++ } else { $result.hashMismatches++; $result.errors += "hash mismatch xfer-$sendIndex" }
            } else {
                $result.sendsFailed++; $result.errors += "send failed xfer-$sendIndex exit=$LASTEXITCODE $($out.Trim())"
            }
            Remove-Item -LiteralPath $big -Force -ErrorAction SilentlyContinue
            $lastSend = Get-Date
        }
        # 4) health check and resource sampling
        foreach ($d in @($daemon1, $daemon2)) {
            $proc = Get-Process -Id $d.pid -ErrorAction SilentlyContinue
            if (-not $proc -or $proc.HasExited) { $result.restarts++; $result.errors += "daemon exited pid=$($d.pid)" }
            else {
                $rss = Get-RssMb $d.pid
                if ($rss -gt $result.peakRssMb) { $result.peakRssMb = $rss }
                try { if ($proc.HandleCount -gt $result.maxHandles) { $result.maxHandles = $proc.HandleCount } } catch { }
            }
        }
        $h = ApiHeader $base1 $token1 "Get" "/api/health"
        if ($h.StatusCode -ne 200) { $result.errors += "health status $($h.StatusCode) cycle $cycle" }
        Start-Sleep -Seconds 3
    }
    $result.syncFilesPresent = @([IO.Directory]::GetFiles($dir2, "soak-*.bin")).Count
    $h1 = (ApiHeader $base1 $token1 "Get" "/api/health").Content | ConvertFrom-Json
    $h2 = (ApiHeader $base2 $token2 "Get" "/api/health").Content | ConvertFrom-Json
    $result.metricsSender = $h1.metrics
    $result.metricsReceiver = $h2.metrics
    $s1 = ((ApiHeader $base1 $token1 "Get" "/api/settings").Content | ConvertFrom-Json).settings
    $result.syncStatus = $s1.syncStatus
    $result.ok = ($result.restarts -eq 0) -and ($result.hashMismatches -eq 0) -and ($result.sendsFailed -eq 0) -and (@($result.errors).Count -eq 0) -and ($result.syncFilesPresent -ge $result.syncFilesExpected)
} catch {
    $result.ok = $false
    $result.errors += $_.Exception.Message
    Write-Host ("SOAK ERROR: " + $_.Exception.Message) -ForegroundColor Red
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