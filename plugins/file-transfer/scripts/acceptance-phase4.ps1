# Phase 4/5 acceptance: unified panel markers, no pair token, history filters,
# immediate sync endpoint, open-dir path guard, state response size, version bump.
# Loopback only. Never touches the running MobiHop node or real network.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance-phase4"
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
        return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 120 -Method $method -Uri ($base + $path) -Headers $headers
    }
    $json = $body | ConvertTo-Json -Compress -Depth 8
    return Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 120 -Method $method -ContentType "application/json" -Body $json -Uri ($base + $path) -Headers $headers
}
function ApiJson([string]$base, [string]$token, [string]$method, [string]$path, $body = $null) {
    return (ApiHeader $base $token $method $path $body).Content | ConvertFrom-Json
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "a"; $dir2 = Join-Path $work "b"
$manifest = Get-Content -Raw -LiteralPath (Join-Path $root "plugin\mhop-plugin.toml")

try {
    Check "manifest version bumped to 0.6.0" ($manifest -match '(?m)^version = "0\.6\.0"$') "manifest=$manifest"

    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "b.log")
    $token1 = [Uri]::UnescapeDataString(([Uri]$daemon1.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString(([Uri]$daemon2.url).Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$panel1"; $base2 = "http://127.0.0.1:$panel2"
    $defaultSettings1 = (ApiJson $base1 $token1 "Get" "/api/settings").settings
    Check "default auto-accept trusts mesh peers (all) and no pair token exists" ($defaultSettings1.autoAccept -eq "all" -and $null -eq $defaultSettings1.pairToken) "settings=$($defaultSettings1 | ConvertTo-Json -Compress -Depth 5)"
    $pair = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $pair
    $null = ApiHeader $base2 $token2 "Post" "/api/settings" $pair

    $panelHtml = (ApiHeader $base1 $token1 "Get" "/").Content
    $panelOk = ($panelHtml -match '状态总览') -and ($panelHtml -match 'id="tab-browse"') -and ($panelHtml -match 'id="localList"') -and ($panelHtml -match 'id="remoteList"') -and ($panelHtml -match 'id="dropzone"') -and ($panelHtml -match 'id="queue"') -and ($panelHtml -match 'id="history"') -and ($panelHtml -match 'id="auto-accept"') -and ($panelHtml -match 'id="btn-open-dir"') -and ($panelHtml -match 'id="btn-sync-now"') -and ($panelHtml -match 'historyLimit=1') -and -not ($panelHtml -match '47820') -and -not ($panelHtml -match 'pair-token|pairToken|rotatePairToken|X-MobiHop-Peer-Token')
    Check "panel HTML is unified (dual-pane + send/receive/sync/history) without pair token or hardcoded 47820" $panelOk

    $browserHtml = (ApiHeader $base1 $token1 "Get" "/browser").Content
    $browserOk = ($browserHtml -match 'id="peer-select"') -and ($browserHtml -match 'id="localCrumb"') -and ($browserHtml -match 'id="remoteCrumb"') -and ($browserHtml -match '/api/browse/pull') -and ($browserHtml -match '/api/browse/push') -and ($browserHtml -match 'cancel-task') -and ($browserHtml -match 'findActiveTask') -and ($browserHtml -match 'id="tab-browse"')
    Check "browser route serves the unified panel with device dropdown, breadcrumbs, task cancel and pagination markers" $browserOk

    $entryHtml = Get-Content -Raw -LiteralPath (Join-Path $root "plugin\ui\index.html")
    $entryJs = Get-Content -Raw -LiteralPath (Join-Path $root "plugin\ui\app.js")
    $entryOk = ($entryHtml -match 'id="loading-text"') -and ($entryHtml -match 'id="error-box"') -and ($entryHtml -match 'id="btn-retry"') -and -not ($entryHtml -match 'host-state|daemon-state|btn-open|btn-refresh|btn-browse|btn-copy-token|id="pair-token"|rotatePairToken') -and ($entryJs -match 'host\.open\.url') -and ($entryJs -match 'open_ui') -and ($entryJs -match 'open_panel') -and ($entryJs -match 'openPanel') -and -not ($entryJs -match 'pairToken|copyToken|nodeReady')
    Check "plugin entry is a minimal auto-launch splash that directly opens the unified panel" $entryOk

    # Send one file: taskId in response + completed task + history filters.
    $src = Join-Path $work "phase4-note.txt"
    [IO.File]::WriteAllText($src, "phase4-history-filter")
    $sendResp = Invoke-WebRequest -SkipHttpErrorCheck -TimeoutSec 60 -Method Post -Uri "$base1/api/send?peerIp=127.0.0.1&peerPort=$listener2&name=phase4-note.txt" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -InFile $src
    $sendJson = $sendResp.Content | ConvertFrom-Json
    Check "/api/send response includes taskId" (($sendResp.StatusCode -eq 200) -and ($sendJson.ok -eq $true) -and ([string]$sendJson.taskId).Length -gt 0) "body=$($sendResp.Content)"
    $tasks = @((ApiJson $base1 $token1 "Get" "/api/tasks").tasks)
    $task = @($tasks | Where-Object { $_.id -eq $sendJson.taskId } | Select-Object -First 1)
    Check "completed send task is queryable by taskId" (($task.Count -eq 1) -and ($task[0].status -eq "completed")) "tasks=$($tasks | ConvertTo-Json -Compress)"

    $sendHist = ApiJson $base1 $token1 "Get" "/api/history?direction=send&status=completed&offset=0&limit=20"
    $failHist = ApiJson $base1 $token1 "Get" "/api/history?direction=receive&status=failed&offset=0&limit=20"
    $sendFilterOk = ($sendHist.total -ge 1) -and (@($sendHist.history | Where-Object { $_.direction -ne "send" -or $_.status -ne "completed" }).Count -eq 0)
    $failFilterOk = (@($failHist.history | Where-Object { $_.direction -ne "receive" -or $_.status -ne "failed" }).Count -eq 0) -and ($failHist.total -eq @($failHist.history).Count)
    Check "api_history filters by direction and status" ($sendFilterOk -and $failFilterOk) ("sendTotal=$($sendHist.total) failTotal=$($failHist.total)")

    # Mesh peers are trusted without a plugin-level pair token; settings never expose one.
$settingsAfter = ApiJson $base1 $token1 "Post" "/api/settings" @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 }; rotatePairToken = $true }
$settingsRead = (ApiJson $base1 $token1 "Get" "/api/settings").settings
$browseNoToken = ApiJson $base2 $token2 "Post" "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener1; path = ""; limit = 5; offset = 0 }
Check "settings carry no pair token and mesh browsing works without one" (($settingsAfter.ok -eq $true) -and ($null -eq $settingsAfter.pairToken) -and ($null -eq $settingsRead.pairToken) -and ($settingsRead.autoAccept -eq "all") -and ($browseNoToken.ok -eq $true)) ("browseOk=$($browseNoToken.ok)")

    # /api/sync/run disabled returns 400; enabled wakes worker immediately.
    $syncDisabled = ApiHeader $base1 $token1 "Post" "/api/sync/run" @{}
    Check "/api/sync/run rejects when sync disabled" ($syncDisabled.StatusCode -eq 400 -and $syncDisabled.Content -match '启用')
    $syncDir = Join-Path $work "sync-src"
    New-Item -ItemType Directory -Force -Path $syncDir | Out-Null
    [IO.File]::WriteAllText((Join-Path $syncDir "first.txt"), "first")
    $syncOn = @{ autoAccept = "all"; sync = @{ enabled = $true; folder = $syncDir; peerIp = "127.0.0.1"; peerPort = $listener2; intervalSecs = 3600 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncOn
    $deadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "first.txt"))) { Start-Sleep -Milliseconds 50 }
    [IO.File]::WriteAllText((Join-Path $syncDir "second.txt"), "second")
    $trigger = ApiJson $base1 $token1 "Post" "/api/sync/run" @{}
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "second.txt"))) { Start-Sleep -Milliseconds 50 }
    Check "/api/sync/run triggers immediate sync without waiting interval" (($trigger.ok -eq $true) -and ($trigger.triggered -eq $true) -and (Test-Path (Join-Path $dir2 "second.txt"))) ("trigger=" + ($trigger | ConvertTo-Json -Compress))
    $syncOff = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $syncOff

    # local share import (dual-pane "添加文件") writes into share dir without overwriting.
    $importResp = Invoke-WebRequest -SkipHttpErrorCheck -Method Post -Uri "$base1/api/share/import?path=&name=imported-note.txt" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -Body ([Text.Encoding]::UTF8.GetBytes("imported-body"))
    $importJson = $importResp.Content | ConvertFrom-Json
    $importResp2 = Invoke-WebRequest -SkipHttpErrorCheck -Method Post -Uri "$base1/api/share/import?path=&name=imported-note.txt" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -Body ([Text.Encoding]::UTF8.GetBytes("imported-body-2"))
    $importJson2 = $importResp2.Content | ConvertFrom-Json
    $localAfter = ApiJson $base1 $token1 "Get" "/api/browse/local?path="
    $importNames = @($localAfter.entries | ForEach-Object name)
    Check "/api/share/import puts files into local share dir and never overwrites" (($importResp.StatusCode -eq 200) -and ($importJson.ok -eq $true) -and ($importResp2.StatusCode -eq 200) -and ($importJson2.name -ne $importJson.name) -and ($importNames -contains $importJson.name) -and ($importNames -contains $importJson2.name) -and ((Get-Content -Raw -LiteralPath (Join-Path $dir1 $importJson.name)) -eq "imported-body")) ("first=$($importResp.Content) second=$($importResp2.Content)")

    # open-dir path guard (do not launch a GUI in automation).
    $badOpen = ApiHeader $base1 $token1 "Post" "/api/open-dir" @{ dir = ".." }
    Check "/api/open-dir rejects path traversal" ($badOpen.StatusCode -eq 400 -and $badOpen.Content -match '路径|拒绝|非法' ) "status=$($badOpen.StatusCode) body=$($badOpen.Content)"

    # /api/state with historyLimit=1 stays far below 20 KiB.
    $stateResp = ApiHeader $base1 $token1 "Get" "/api/state?historyLimit=1"
    $stateJson = $stateResp.Content | ConvertFrom-Json
    $stateBytes = [Text.Encoding]::UTF8.GetByteCount($stateResp.Content)
    Check "api_state default/limited response stays under 20 KiB" (($stateJson.history.Count -eq 1) -and ($stateBytes -lt 20480)) ("bytes=$stateBytes historyCount=$($stateJson.history.Count)")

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