# Phase 1 resilience acceptance: fast open_ui / structured failures / concurrent native RPC /
# read_file line budget / multi-instance daemons / corrupt daemon.json recovery / graceful shutdown.
# Loopback only. Never touches the running MobiHop node or real network.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance-resilience"
$script:pass = 0
$script:fail = 0
$companions = @()
$extraDaemonDirs = @()

function Check([string]$name, [bool]$condition, [string]$detail = "") {
    if ($condition) {
        $script:pass++
        Write-Host ("PASS  {0}" -f $name)
    } else {
        $script:fail++
        Write-Host ("FAIL  {0}  {1}" -f $name, $detail) -ForegroundColor Red
    }
}
function New-FreePort {
    $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}
function Start-Native([string]$tag) {
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $exe
    $psi.WorkingDirectory = $root
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.Environment.Clear()
    $psi.Environment["MHOP_PLUGIN_ID"] = "com.mobihop.file-transfer"
    $psi.Environment["MHOP_COMPANION"] = "1"
    $psi.Environment["MHOP_RPC_VERSION"] = "1"
    $psi.Environment["MHOP_DATA_DIR"] = (Join-Path $work ("data-" + $tag))
    foreach ($key in @("SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA", "USERPROFILE")) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { $psi.Environment[$key] = $value }
    }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $psi
    $null = $process.Start()
    $script:companions += $process
    return $process
}
function Read-RpcLine($process, [int]$timeoutMs = 15000) {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait($timeoutMs)) { throw "companion stdout timeout" }
    if ($null -eq $task.Result) { throw "companion stdout closed" }
    return $task.Result
}
function Invoke-RpcRaw($process, $payload, [int]$timeoutMs = 15000, [switch]$AllowError) {
    $process.StandardInput.WriteLine(($payload | ConvertTo-Json -Compress -Depth 12))
    $process.StandardInput.Flush()
    $line = Read-RpcLine $process $timeoutMs
    $response = $line | ConvertFrom-Json
    if ($response.error -and -not $AllowError) { throw ("RPC error: " + $response.error.message) }
    return @{ line = $line; response = $response; length = [System.Text.Encoding]::UTF8.GetByteCount($line) }
}
function Call-ToolRaw($process, [int]$id, [string]$name, $arguments = @{}) {
    return Invoke-RpcRaw $process @{
        jsonrpc = "2.0"; id = $id; method = "tools/call";
        params = @{ name = $name; arguments = $arguments }
    }
}
function Open-Ui($process, [int]$id, [string]$dir, [string]$selfIp = "127.0.0.1") {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $raw = Call-ToolRaw $process $id "open_ui" @{
        selfIp = $selfIp; peers = @(); downloadDir = $dir; background = $true; openBrowser = $false
    }
    $sw.Stop()
    return @{ result = $raw.response.result; elapsedMs = $sw.ElapsedMilliseconds; length = $raw.length }
}
function Wait-DaemonReady($process, [int]$startId, [int]$timeoutSec = 10) {
    $deadline = (Get-Date).AddSeconds($timeoutSec)
    $id = $startId
    while ((Get-Date) -lt $deadline) {
        $id++
        $status = (Call-ToolRaw $process $id "status" @{}).response.result
        if ($status.daemonRunning -and $status.url) { return @{ status = $status; url = [string]$status.url } }
        if ($status.logTail -and $status.statusCode -eq "stopped") { return $null }
        Start-Sleep -Milliseconds 120
    }
    return $null
}
function Get-PanelToken([string]$url) {
    $uri = [Uri]$url
    return [Uri]::UnescapeDataString($uri.Query.TrimStart("?").Split("&")[0].Split("=")[1])
}
function Get-PanelBase([string]$url) {
    $uri = [Uri]$url
    return "http://127.0.0.1:$($uri.Port)"
}
function Test-PanelHealth([string]$url) {
    try {
        $token = Get-PanelToken $url
        $health = Invoke-RestMethod -Uri ((Get-PanelBase $url) + "/api/health?token=" + $token)
        return [bool]$health.ok
    } catch {
        return $false
    }
}

try {
    if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $work | Out-Null

    $dirA = Join-Path $work "dir-a"
    $dirB = Join-Path $work "dir-b"
    $dirC = Join-Path $work "dir-c"
    $dirD = Join-Path $work "dir-d"
    $dirE = Join-Path $work "dir-e"
    $dirG = Join-Path $work "dir-g"
    foreach ($dir in @($dirA, $dirB, $dirC, $dirD, $dirE, $dirG)) {
        New-Item -ItemType Directory -Force -Path $dir | Out-Null
        $script:extraDaemonDirs += $dir
    }
    # 每个数据目录使用独立的监听端口；面板端口由系统动态分配。
    foreach ($dir in @($dirA, $dirB, $dirC, $dirD, $dirG)) {
        $port = New-FreePort
        $settings = @{ port = $port; listenIp = "127.0.0.1"; selfIp = "127.0.0.1"; autoAccept = "off"; panelPort = 0 } | ConvertTo-Json -Compress
        [System.IO.File]::WriteAllText((Join-Path $dir "settings.json"), $settings)
    }

    $native = Start-Native "a"
    $init = Invoke-RpcRaw $native @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.6.0" } }
    Check "native initialize protocol v1" ($init.response.result.protocolVersion -eq 1)
    $tools = (Invoke-RpcRaw $native @{ jsonrpc = "2.0"; id = 2; method = "tools/list"; params = @{} }).response.result.tools
    $toolNames = @($tools | ForEach-Object { $_.name })
    Check "tools/list exposes open_ui/open_panel/status/read_file/shutdown" (
        ($toolNames -contains "open_ui") -and ($toolNames -contains "open_panel") -and
        ($toolNames -contains "status") -and ($toolNames -contains "read_file") -and
        ($toolNames -contains "shutdown")) ($toolNames -join ",")

    # 1) open_panel before any daemon -> structured error.
    $noDaemon = (Call-ToolRaw $native 3 "open_panel" @{ view = "panel" }).response.result
    Check "open_panel without daemon returns structured error" (($noDaemon.ok -eq $false) -and ($noDaemon.code -eq "daemon_not_running")) ($noDaemon | ConvertTo-Json -Compress)

    # 2) open_ui success path < 2s (or fast starting -> status ready).
    $openA = Open-Ui $native 4 $dirA
    $urlA = $null
    if ($openA.result.ok -eq $true) {
        $urlA = [string]$openA.result.url
    } elseif ($openA.result.starting -eq $true) {
        $ready = Wait-DaemonReady $native 5 10
        if ($ready) { $urlA = $ready.url }
    }
    Check "open_ui returns/ready under 2 seconds" (($null -ne $urlA) -and ($openA.elapsedMs -lt 2000)) ("elapsed=$($openA.elapsedMs)ms result=" + ($openA.result | ConvertTo-Json -Compress))
    Check "daemon health endpoint responds for open_ui URL" (($null -ne $urlA) -and (Test-PanelHealth $urlA)) $urlA

    # 3) read_file budget + subsequent calls still work.
    $big = Join-Path $work "big.bin"
    $bigBytes = [byte[]]::new(600 * 1024)
    ([System.Random]::new(1717)).NextBytes($bigBytes)
    [System.IO.File]::WriteAllBytes($big, $bigBytes)
    $read1 = Call-ToolRaw $native 11 "read_file" @{ path = $big; length = 999999999 }
    $r1 = $read1.response.result
    Check "read_file response line stays under 1 MiB" (($read1.length -lt 1024 * 1024) -and ($r1.delivered -eq 384 * 1024) -and ($r1.truncated -eq $true)) ("line=$($read1.length) delivered=$($r1.delivered)")
    $pingAfter = Invoke-RpcRaw $native @{ jsonrpc = "2.0"; id = 12; method = "ping" }
    Check "ping works after read_file" ($pingAfter.response.result.ok -eq $true)
    $read2 = Call-ToolRaw $native 13 "read_file" @{ path = $big; offset = [int64]$r1.nextOffset; length = 384 * 1024 }
    $r2 = $read2.response.result
    $allBytes = [byte[]]::new($r1.delivered + $r2.delivered)
    [Array]::Copy([Convert]::FromBase64String([string]$r1.dataBase64), 0, $allBytes, 0, $r1.delivered)
    [Array]::Copy([Convert]::FromBase64String([string]$r2.dataBase64), 0, $allBytes, $r1.delivered, $r2.delivered)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $allHash = [Convert]::ToHexString($sha.ComputeHash($allBytes)).ToLowerInvariant()
    $wantHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $big).Hash.ToLowerInvariant()
    Check "read_file pagination reconstructs full file" (($r2.truncated -eq $false) -and ($r2.nextOffset -eq $allBytes.Length) -and ($allHash -eq $wantHash)) ("next=$($r2.nextOffset) len=$($allBytes.Length)")
    $missing = Invoke-RpcRaw $native @{ jsonrpc = "2.0"; id = 14; method = "tools/call"; params = @{ name = "read_file"; arguments = @{ path = (Join-Path $work "nope.bin") } } } 15000 -AllowError
    Check "read_file missing file returns JSON-RPC error" (@($missing.response.PSObject.Properties.Name) -contains "error")
    Check "ping works after read_file error" ((Invoke-RpcRaw $native @{ jsonrpc = "2.0"; id = 15; method = "ping" }).response.result.ok -eq $true)

    # 4) concurrent native RPC: status + read_file + ping while open_ui is starting daemon in dirB.
    $native2 = Start-Native "bc"
    $null = Invoke-RpcRaw $native2 @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.6.0" } }
    $swOpen = [System.Diagnostics.Stopwatch]::StartNew()
    $native2.StandardInput.WriteLine((@{ jsonrpc = "2.0"; id = 21; method = "tools/call"; params = @{ name = "open_ui"; arguments = @{ selfIp = "127.0.0.1"; peers = @(); downloadDir = $dirB; background = $true; openBrowser = $false } } } | ConvertTo-Json -Compress -Depth 8))
    $native2.StandardInput.WriteLine((@{ jsonrpc = "2.0"; id = 22; method = "tools/call"; params = @{ name = "status"; arguments = @{} } } | ConvertTo-Json -Compress -Depth 8))
    $native2.StandardInput.WriteLine((@{ jsonrpc = "2.0"; id = 23; method = "tools/call"; params = @{ name = "read_file"; arguments = @{ path = $big; length = 1024 } } } | ConvertTo-Json -Compress -Depth 8))
    $native2.StandardInput.WriteLine((@{ jsonrpc = "2.0"; id = 24; method = "ping"; arguments = @{} } | ConvertTo-Json -Compress -Depth 8))
    $native2.StandardInput.Flush()
    $order = @()
    $responses = @{}
    for ($i = 0; $i -lt 4; $i++) {
        $line = Read-RpcLine $native2 15000
        $parsed = $line | ConvertFrom-Json
        $order += [int]$parsed.id
        $responses[[int]$parsed.id] = $parsed
    }
    $swOpen.Stop()
    Check "concurrent native RPC returns all 4 responses" (($order.Count -eq 4) -and $responses.ContainsKey(21) -and $responses.ContainsKey(22) -and $responses.ContainsKey(23) -and $responses.ContainsKey(24)) ($order -join ",")
    Check "status completes while open_ui is waiting for daemon" (([array]::IndexOf($order, 22) -lt [array]::IndexOf($order, 21))) ("order=" + ($order -join ",") + " openElapsed=$($swOpen.ElapsedMilliseconds)ms")
    $urlB = $null
    if ($responses[21].result.ok -eq $true) { $urlB = [string]$responses[21].result.url }
    if (-not $urlB) {
        $readyB = Wait-DaemonReady $native2 30 10
        if ($readyB) { $urlB = $readyB.url }
    }
    Check "daemon in second data directory starts" (($null -ne $urlB) -and (Test-PanelHealth $urlB)) $urlB

    # 5) two different data dirs can run daemons simultaneously with distinct panel ports.
    $openC = Open-Ui $native2 41 $dirC
    $urlC = $null
    if ($openC.result.ok -eq $true) { $urlC = [string]$openC.result.url }
    if (-not $urlC) {
        $readyC = Wait-DaemonReady $native2 42 10
        if ($readyC) { $urlC = $readyC.url }
    }
    $portB = ([Uri]$urlB).Port
    $portC = ([Uri]$urlC).Port
    Check "two daemons in different dirs run simultaneously" (($null -ne $urlB) -and ($null -ne $urlC) -and ($portB -ne $portC) -and (Test-PanelHealth $urlB) -and (Test-PanelHealth $urlC)) ("B=$portB C=$portC")

    # 6) corrupt/residual daemon.json self-recovers.
    $corruptMarker = Join-Path $dirD "daemon.json"
    [System.IO.File]::WriteAllText($corruptMarker, "{not-json")
    [System.IO.File]::WriteAllText((Join-Path $dirD "daemon.lock"), "stale-garbage")
    $native3 = Start-Native "d"
    $null = Invoke-RpcRaw $native3 @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.6.0" } }
    $openD = Open-Ui $native3 51 $dirD
    $urlD = $null
    if ($openD.result.ok -eq $true) { $urlD = [string]$openD.result.url }
    if (-not $urlD) {
        $readyD = Wait-DaemonReady $native3 52 10
        if ($readyD) { $urlD = $readyD.url }
    }
    $markerOk = $false
    if (Test-Path -LiteralPath $corruptMarker) {
        try {
            $parsedMarker = Get-Content -LiteralPath $corruptMarker -Raw | ConvertFrom-Json
            $markerOk = ($parsedMarker.pid -gt 0) -and -not [string]::IsNullOrWhiteSpace([string]$parsedMarker.url) -and ($parsedMarker.url -match "^http://127\.0\.0\.1:\d+/\?token=")
        } catch { $markerOk = $false }
    }
    Check "corrupt daemon.json recovers with fresh valid marker" (($null -ne $urlD) -and (Test-PanelHealth $urlD) -and $markerOk) ("url=$urlD markerOk=$markerOk")

    # 7) port occupied -> structured error < 2s, repeated 10 times, companion still alive, recovery after freeing port.
    $blockedListener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $blockedListener.Start()
    $busyPort = ([System.Net.IPEndPoint]$blockedListener.LocalEndpoint).Port
    $settingsE = @{ port = $busyPort; listenIp = "127.0.0.1"; selfIp = "127.0.0.1"; autoAccept = "off"; panelPort = 0 } | ConvertTo-Json -Compress
    [System.IO.File]::WriteAllText((Join-Path $dirE "settings.json"), $settingsE)
    $native4 = Start-Native "e"
    $null = Invoke-RpcRaw $native4 @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.6.0" } }
    $conflicts = 0
    $allFast = $true
    $sample = $null
    for ($round = 0; $round -lt 10; $round++) {
        $openE = Open-Ui $native4 (100 + $round) $dirE
        $r = $openE.result
        $sample = $r
        if ($openE.elapsedMs -ge 2000) { $allFast = $false }
        if (($r.ok -eq $false) -and ($r.code -eq "port_in_use") -and (-not [string]::IsNullOrWhiteSpace([string]$r.message))) { $conflicts++ }
        Start-Sleep -Milliseconds 60
    }
    Check "port conflict returns structured port_in_use within 2s" (($conflicts -eq 10) -and $allFast) ("conflicts=$conflicts allFast=$allFast sample=" + ($sample | ConvertTo-Json -Compress))
    Check "companion survives 10 consecutive start failures" ((Invoke-RpcRaw $native4 @{ jsonrpc = "2.0"; id = 200; method = "ping" }).response.result.ok -eq $true)
    $statusE = (Call-ToolRaw $native4 201 "status" @{}).response.result
    Check "status reports stopped + log tail after failures" (($statusE.daemonRunning -eq $false) -and ($statusE.statusCode -eq "stopped") -and ($statusE.logTail -match "监听")) ("status=" + ($statusE | ConvertTo-Json -Compress -Depth 4))
    $blockedListener.Stop()
    $openE2 = Open-Ui $native4 210 $dirE
    $urlE = $null
    if ($openE2.result.ok -eq $true) { $urlE = [string]$openE2.result.url }
    if (-not $urlE) {
        $readyE = Wait-DaemonReady $native4 211 10
        if ($readyE) { $urlE = $readyE.url }
    }
    Check "daemon starts once port is freed" (($null -ne $urlE) -and (Test-PanelHealth $urlE)) $urlE

    # 8) unreadable/unwritable data directory -> structured error < 2s.
    $notDir = Join-Path $work "not-a-directory"
    [System.IO.File]::WriteAllText($notDir, "file")
    $openBadDir = Open-Ui $native4 220 $notDir
    $badDirOk = ($openBadDir.result.ok -eq $false) -and (-not [string]::IsNullOrWhiteSpace([string]$openBadDir.result.code)) -and ($openBadDir.elapsedMs -lt 2000)
    Check "invalid data directory returns structured error within 2s" $badDirOk ("elapsed=$($openBadDir.elapsedMs)ms result=" + ($openBadDir.result | ConvertTo-Json -Compress))

    # 9) shutdown cleans daemon.json + exits native companion.
    $native5 = Start-Native "g"
    $null = Invoke-RpcRaw $native5 @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.6.0" } }
    $openG = Open-Ui $native5 301 $dirG
    $urlG = $null
    if ($openG.result.ok -eq $true) { $urlG = [string]$openG.result.url }
    if (-not $urlG) {
        $readyG = Wait-DaemonReady $native5 302 10
        if ($readyG) { $urlG = $readyG.url }
    }
    Check "shutdown test daemon started" (($null -ne $urlG) -and (Test-PanelHealth $urlG)) $urlG
    $shutdown = (Call-ToolRaw $native5 310 "shutdown" @{}).response.result
    $exited = $native5.WaitForExit(5000)
    $markerGone = $false
    for ($i = 0; $i -lt 40; $i++) {
        if (-not (Test-Path -LiteralPath (Join-Path $dirG "daemon.json"))) { $markerGone = $true; break }
        Start-Sleep -Milliseconds 100
    }
    Check "shutdown tool stops daemon and removes marker" (($shutdown.ok -eq $true) -and $shutdown.daemonStopped -and $exited -and $markerGone) ("shutdown=" + ($shutdown | ConvertTo-Json -Compress) + " exited=$exited markerGone=$markerGone")
} catch {
    $script:fail++
    Write-Host ("FAIL  acceptance aborted: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
} finally {
    foreach ($process in $script:companions) {
        if ($process -and -not $process.HasExited) {
            try { $process.StandardInput.Close() } catch {}
            if (-not $process.WaitForExit(1500)) { try { $process.Kill(); $process.WaitForExit(2000) | Out-Null } catch {} }
        }
    }
    foreach ($dir in $script:extraDaemonDirs) {
        $marker = Join-Path $dir "daemon.json"
        if (Test-Path -LiteralPath $marker) {
            try {
                $data = Get-Content -LiteralPath $marker -Raw | ConvertFrom-Json
                $token = Get-PanelToken $data.url
                $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body "{}" -Uri ((Get-PanelBase $data.url) + "/api/daemon/stop?token=" + $token) -TimeoutSec 3
            } catch {}
        }
    }
    Start-Sleep -Milliseconds 300
}

Write-Host ("RESULT: {0} PASS / {1} FAIL" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }