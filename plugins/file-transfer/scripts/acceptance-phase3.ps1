# Phase 3 acceptance: streaming SHA-256 on /api/send, task progress/cancel, sync immediate notify,
# bad name skipping, history pagination, health metrics.
# Loopback only. Never touches the running MobiHop node or real network.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance-phase3"
$script:pass = 0
$script:fail = 0
$script:daemons = @()

function Check([string]$name, [bool]$condition, [string]$detail = "") {
    if ($condition) { $script:pass++; Write-Host ("PASS  {0}" -f $name) }
    else { $script:fail++; Write-Host ("FAIL  {0}  {1}" -f $name, $detail) -ForegroundColor Red }
}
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
function ApiHeader([string]$base, [string]$token, [string]$method, [string]$path, $body = $null) {
    $headers = @{ "X-MobiHop-Token" = $token }
    if ($null -eq $body) {
        $resp = Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 120 -Method $method -Uri ($base + $path) -Headers $headers
    } else {
        $json = $body | ConvertTo-Json -Compress -Depth 8
        $resp = Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 120 -Method $method -ContentType "application/json" -Body $json -Uri ($base + $path) -Headers $headers
    }
    return $resp
}
function ApiJson([string]$base, [string]$token, [string]$method, [string]$path, $body = $null) {
    return (ApiHeader $base $token $method $path $body).Content | ConvertFrom-Json
}
function New-RandomFile([string]$path, [int64]$size) {
    $fs = [IO.File]::Open($path, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $chunk = [byte[]]::new(1MB)
        ([Random]::new(1717)).NextBytes($chunk)
        $written = [int64]0
        while ($written -lt $size) {
            $n = [int][Math]::Min([int64]$chunk.Length, $size - $written)
            $fs.Write($chunk, 0, $n)
            $written += $n
            $chunk[0] = [byte](($chunk[0] + 1) % 256)
        }
    } finally { $fs.Dispose() }
}
function Get-Tasks([string]$base, [string]$token) {
    return @((ApiJson $base $token "Get" "/api/tasks").tasks)
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "a"; $dir2 = Join-Path $work "b"

try {
    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "b.log")
    $token1 = [Uri]::UnescapeDataString(([Uri]$daemon1.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString(([Uri]$daemon2.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$panel1"; $base2 = "http://127.0.0.1:$panel2"
    $pair = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $pair
    $null = ApiHeader $base2 $token2 "Post" "/api/settings" $pair

    # 1) /api/send: streaming hash during upload + task progress/completion + metrics.
    $apiFile = Join-Path $work "api-send.bin"
    New-RandomFile $apiFile (32 * 1024 * 1024)
    $wantHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $apiFile).Hash.ToLowerInvariant()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $r = Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 120 -Method Post -Uri "$base1/api/send?peerIp=127.0.0.1&peerPort=$listener2&name=api-send.bin" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -InFile $apiFile
    $sw.Stop()
    $dest = Join-Path $dir2 "api-send.bin"
    $gotHash = if (Test-Path -LiteralPath $dest) { (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant() } else { "" }
    $sendJson = $null
    try { $sendJson = $r.Content | ConvertFrom-Json } catch { }
    Check "/api/send 32 MiB delivers with matching SHA-256" (($r.StatusCode -eq 200) -and ($sendJson.ok -eq $true) -and ($gotHash -eq $wantHash)) ("status=$($r.StatusCode) hashMatch=$($gotHash -eq $wantHash) body=$($r.Content)")
    $tasks = Get-Tasks $base1 $token1
    $sendTask = @($tasks | Where-Object { $_.kind -eq "send" -and $_.name -eq "api-send.bin" } | Select-Object -First 1)
    Check "/api/send records completed task with full progress" (($sendTask.Count -eq 1) -and ($sendTask[0].status -eq "completed") -and ($sendTask[0].size -eq (32 * 1024 * 1024)) -and ($sendTask[0].transferred -eq $sendTask[0].size)) ("task=" + ($sendTask | ConvertTo-Json -Compress))
    $health = ApiJson $base2 $token2 "Get" "/api/health"
    Check "/api/health exposes transfer metrics" (($health.metrics.transfersOk -ge 1) -and ($health.metrics.bytesReceived -ge (32 * 1024 * 1024))) ("metrics=" + ($health.metrics | ConvertTo-Json -Compress))
    Remove-Item -LiteralPath $apiFile -Force -ErrorAction SilentlyContinue

    # 2) Cancel /api/send while client is still uploading its body (deterministic slow body).
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect("127.0.0.1", $panel1)
    $stream = $client.GetStream()
    $stream.ReadTimeout = 3000
    $stream.WriteTimeout = 3000
    $head = "POST /api/send?peerIp=127.0.0.1&peerPort=$listener2&name=cancel-upload.bin HTTP/1.1`r`nHost: 127.0.0.1:$panel1`r`nX-MobiHop-Token: $token1`r`nContent-Type: application/octet-stream`r`nContent-Length: 10485760`r`nConnection: close`r`n`r`n"
    $headBytes = [Text.Encoding]::ASCII.GetBytes($head)
    $stream.Write($headBytes, 0, $headBytes.Length)
    $chunk = [byte[]]::new(4096)
    $stream.Write($chunk, 0, $chunk.Length); $stream.Flush()
    $runningSend = $null
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline -and -not $runningSend) {
        $runningSend = @((Get-Tasks $base1 $token1) | Where-Object { $_.kind -eq "send" -and $_.name -eq "cancel-upload.bin" -and $_.status -eq "running" } | Select-Object -First 1)
        if (-not $runningSend) { Start-Sleep -Milliseconds 20 }
    }
    $cancelTaskId = if ($runningSend) { $runningSend[0].id } else { "" }
    $cancelResp = ApiJson $base1 $token1 "Post" "/api/tasks/cancel" @{ id = $cancelTaskId }
    # Send one more chunk so the upload loop observes cancellation.
    try { $stream.Write($chunk, 0, $chunk.Length); $stream.Flush() } catch { }
    try {
        $buf = [byte[]]::new(2048)
        $null = $stream.Read($buf, 0, $buf.Length)
    } catch { }
    $client.Close()
    $cancelStatus = ""
    $deadline = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $deadline) {
        $t = @((Get-Tasks $base1 $token1) | Where-Object { $_.id -eq $cancelTaskId } | Select-Object -First 1)
        if ($t) { $cancelStatus = $t[0].status; if ($cancelStatus -ne "running") { break } }
        Start-Sleep -Milliseconds 30
    }
    Check "cancel /api/send stops upload and marks task cancelled" (($cancelResp.cancelled -eq $true) -and ($cancelStatus -eq "cancelled") -and -not (Test-Path (Join-Path $dir2 "cancel-upload.bin")) -and (@(Get-ChildItem -LiteralPath $dir1 -Filter ".upload-*" -Force -ErrorAction SilentlyContinue).Count -eq 0)) ("cancelResp=$($cancelResp | ConvertTo-Json -Compress) status=$cancelStatus")

    # 3) Cancel browse-pull of a large remote file.
    $remoteBig = Join-Path $dir2 "remote-cancel.bin"
    New-RandomFile $remoteBig (128MB)
    $http = [System.Net.Http.HttpClient]::new()
    $http.Timeout = [TimeSpan]::FromMinutes(2)
    $req = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, "$base1/api/browse/pull")
    $null = $req.Headers.TryAddWithoutValidation("X-MobiHop-Token", $token1)
    $req.Content = [System.Net.Http.StringContent]::new((@{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "remote-cancel.bin" } | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, "application/json")
    $pullTask = $http.SendAsync($req)
    $pullId = ""
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline -and -not $pullTask.IsCompleted -and -not $pullId) {
        $found = @((Get-Tasks $base1 $token1) | Where-Object { $_.kind -eq "browse-pull" -and $_.status -eq "running" } | Select-Object -First 1)
        if ($found) {
            $pullId = $found[0].id
            $null = ApiJson $base1 $token1 "Post" "/api/tasks/cancel" @{ id = $pullId }
            break
        }
        Start-Sleep -Milliseconds 5
    }
    $pullRespStatus = 0
    $pullRespBody = ""
    try {
        $resp = $pullTask.GetAwaiter().GetResult()
        $pullRespStatus = [int]$resp.StatusCode
        $pullRespBody = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch { $pullRespStatus = 0; $pullRespBody = $_.Exception.Message }
    $pullStatus = ""
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline -and $pullId) {
        $t = @((Get-Tasks $base1 $token1) | Where-Object { $_.id -eq $pullId } | Select-Object -First 1)
        if ($t) { $pullStatus = $t[0].status; if ($pullStatus -ne "running") { break } }
        Start-Sleep -Milliseconds 30
    }
    $pullCancelOk = ($pullId -ne "") -and ($pullStatus -eq "cancelled") -and (-not (Test-Path (Join-Path $dir1 "remote-cancel.bin")))
    Check "cancel browse-pull stops download and removes partial" $pullCancelOk ("id=$pullId status=$pullStatus http=$pullRespStatus body=$pullRespBody")

    # 4) Cancel browse-push of a large local file.
    $localBig = Join-Path $dir1 "local-cancel.bin"
    New-RandomFile $localBig (128MB)
    $req2 = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, "$base1/api/browse/push")
    $null = $req2.Headers.TryAddWithoutValidation("X-MobiHop-Token", $token1)
    $req2.Content = [System.Net.Http.StringContent]::new((@{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "local-cancel.bin"; dir = "" } | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, "application/json")
    $pushTask = $http.SendAsync($req2)
    $pushId = ""
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline -and -not $pushTask.IsCompleted -and -not $pushId) {
        $found = @((Get-Tasks $base1 $token1) | Where-Object { $_.kind -eq "browse-push" -and $_.status -eq "running" } | Select-Object -First 1)
        if ($found) {
            $pushId = $found[0].id
            $null = ApiJson $base1 $token1 "Post" "/api/tasks/cancel" @{ id = $pushId }
            break
        }
        Start-Sleep -Milliseconds 5
    }
    $pushRespStatus = 0
    $pushRespBody = ""
    try {
        $resp2 = $pushTask.GetAwaiter().GetResult()
        $pushRespStatus = [int]$resp2.StatusCode
        $pushRespBody = $resp2.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    } catch { $pushRespStatus = 0; $pushRespBody = $_.Exception.Message }
    $pushStatus = ""
    $deadline = (Get-Date).AddSeconds(3)
    while ((Get-Date) -lt $deadline -and $pushId) {
        $t = @((Get-Tasks $base1 $token1) | Where-Object { $_.id -eq $pushId } | Select-Object -First 1)
        if ($t) { $pushStatus = $t[0].status; if ($pushStatus -ne "running") { break } }
        Start-Sleep -Milliseconds 30
    }
    $pushCancelOk = ($pushId -ne "") -and ($pushStatus -eq "cancelled") -and (-not (Test-Path (Join-Path $dir2 "local-cancel.bin")))
    Check "cancel browse-push stops upload and leaves no final file" $pushCancelOk ("id=$pushId status=$pushStatus http=$pushRespStatus body=$pushRespBody")
    Remove-Item -LiteralPath $localBig -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $remoteBig -Force -ErrorAction SilentlyContinue

    # 5) Sync: immediate effect on interval=3600 save, bad names skipped, per-file isolation.
    $syncDir = Join-Path $work "sync-src"
    New-Item -ItemType Directory -Force -Path $syncDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $syncDir "ok.txt"), "ok")
    [IO.File]::WriteAllText((Join-Path $syncDir "bad~1.txt"), "skip")
    $syncBody = @{ autoAccept = "all"; sync = @{ enabled = $true; folder = $syncDir; peerIp = "127.0.0.1"; peerPort = $listener2; intervalSecs = 3600 } }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncBody
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "ok.txt"))) { Start-Sleep -Milliseconds 50 }
    $sw.Stop()
    $firstMs = $sw.ElapsedMilliseconds
    Check "sync enable triggers immediate run without waiting interval (3600s)" ((Test-Path (Join-Path $dir2 "ok.txt")) -and ($firstMs -lt 5000) -and -not (Test-Path (Join-Path $dir2 "bad~1.txt"))) ("elapsedMs=$firstMs")
    $state1 = ApiJson $base1 $token1 "Get" "/api/state"
    Check "sync status reports skipped bad filename" ($state1.syncStatus.lastSkipped -ge 1 -and $state1.syncStatus.lastFailed -eq 0) ("syncStatus=" + ($state1.syncStatus | ConvertTo-Json -Compress))
    [IO.File]::WriteAllText((Join-Path $syncDir "later.txt"), "later")
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncBody
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "later.txt"))) { Start-Sleep -Milliseconds 50 }
    $sw.Stop()
    $secondMs = $sw.ElapsedMilliseconds
    Check "sync config save notifies worker immediately (new file)" ((Test-Path (Join-Path $dir2 "later.txt")) -and ($secondMs -lt 5000)) ("elapsedMs=$secondMs")
    $syncOff = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncOff

    # 6) History pagination in /api/state and /api/history.
    for ($i = 0; $i -lt 4; $i++) {
        $p = Join-Path $work ("pg-$i.txt")
        [IO.File]::WriteAllText($p, "page-$i")
        $null = Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 30 -Method Post -Uri "$base1/api/send?peerIp=127.0.0.1&peerPort=$listener2&name=pg-$i.txt" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -InFile $p
    }
    $page = ApiJson $base1 $token1 "Get" "/api/state?historyOffset=0&historyLimit=3"
    Check "api_state supports history pagination" (($page.history.Count -eq 3) -and ($page.historyTotal -ge 5) -and ($null -ne $page.historyNextOffset) -and ($page.historyOffset -eq 0)) ("count=$($page.history.Count) total=$($page.historyTotal) next=$($page.historyNextOffset)")
    $page2 = ApiJson $base1 $token1 "Get" "/api/history?offset=$($page.historyNextOffset)&limit=2"
    Check "api_history supports offset/limit" (($page2.history.Count -ge 1) -and ($page2.history.Count -le 2) -and ($page2.offset -eq $page.historyNextOffset)) ("count=$($page2.history.Count) offset=$($page2.offset)")
    $badCancel = ApiJson $base1 $token1 "Post" "/api/tasks/cancel" @{ id = "unknown-id" }
    Check "cancel unknown task reports false" ($badCancel.cancelled -eq $false)
    $http.Dispose()

    $null = ApiHeader $base1 $token1 "Post" "/api/daemon/stop" @{}
    $null = ApiHeader $base2 $token2 "Post" "/api/daemon/stop" @{}
    Start-Sleep -Milliseconds 800
} catch {
    $script:fail++
    Write-Host ("FAIL  acceptance aborted: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
} finally {
    foreach ($process in $script:daemons) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host ("RESULT: {0} PASS / {1} FAIL" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }