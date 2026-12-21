# D5-P3 local acceptance: background daemon, mesh peer trust (no pair token), unified dual-pane browser, one-way sync.
# Loopback only. Never touches the running MobiHop node or real network.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance-d5p3"
$script:pass = 0
$script:fail = 0
$daemons = @()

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
    $process = Start-Process -FilePath $exe -ArgumentList $arguments -PassThru -RedirectStandardOutput $log -RedirectStandardError ($log + ".err")
    $script:daemons += $process
    $marker = Join-Path $dir "daemon.json"
    for ($i = 0; $i -lt 60; $i++) {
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
function Api([string]$url, [string]$token, [string]$path) {
    $separator = if ($path.Contains("?")) { "&" } else { "?" }
    return Invoke-RestMethod -Uri ($url + $path + $separator + "token=" + [Uri]::EscapeDataString($token))
}
function ApiPost([string]$url, [string]$token, [string]$path, $body) {
    $separator = if ($path.Contains("?")) { "&" } else { "?" }
    $json = $body | ConvertTo-Json -Compress -Depth 8
    return Invoke-RestMethod -Method Post -ContentType "application/json" -Body $json -Uri ($url + $path + $separator + "token=" + [Uri]::EscapeDataString($token))
}
function Invoke-Send([string]$target, [string]$file, [string]$token, [string]$dir) {
    $output = & $exe send --to $target --file $file --dir $dir --token $token 2>&1 | Out-String
    return @{ code = $LASTEXITCODE; output = $output }
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe; run scripts/build-companion.ps1" }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "recv-a"; $dir2 = Join-Path $work "recv-b"
$senderDir = Join-Path $work "sender"; New-Item -ItemType Directory -Force -Path $senderDir | Out-Null

try {
    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "daemon-a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "daemon-b.log")
    $url1 = $daemon1.url; $url2 = $daemon2.url
    $uri1 = [Uri]$url1; $uri2 = [Uri]$url2
    $token1 = [Uri]::UnescapeDataString($uri1.Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString($uri2.Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$($uri1.Port)"; $base2 = "http://127.0.0.1:$($uri2.Port)"

    $state = Api $base1 $token1 "/api/state"
    Check "daemon binds listener" ($state.listening -eq $true)
    $settings1 = (Api $base1 $token1 "/api/settings").settings
    $settings2 = (Api $base2 $token2 "/api/settings").settings
    Check "default auto-accept trusts mesh peers and no pair token exists" ($settings1.autoAccept -eq "all" -and $settings2.autoAccept -eq "all" -and $null -eq $settings1.pairToken -and $null -eq $settings2.pairToken)
    Check "daemon marker exists" ((Test-Path (Join-Path $dir1 "daemon.json")) -and (Test-Path (Join-Path $dir2 "daemon.json")))

    $payload = Join-Path $senderDir "trusted.txt"; [IO.File]::WriteAllText($payload, "trusted-payload")
    $sent = Invoke-Send "127.0.0.1:$listener2" $payload "" $senderDir
    Check "mesh peer send works without pair token" ($sent.code -eq 0 -and (Test-Path (Join-Path $dir2 "trusted.txt"))) $sent.output

    $local = Api $base1 $token1 "/api/browse/local?path="
    $names = @($local.entries | ForEach-Object name)
    Check "browser hides internal files" (-not ($names -contains "settings.json") -and -not ($names -contains "history.json") -and -not ($names -contains "daemon.json"))
    $remote = ApiPost $base1 $token1 "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "" }
    Check "browser lists remote root" (@($remote.entries | Where-Object name -eq "trusted.txt").Count -eq 1)
    $pushSource = Join-Path $dir1 "browser-push.txt"; [IO.File]::WriteAllText($pushSource, "push-payload")
    $pushed = ApiPost $base1 $token1 "/api/browse/push" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "browser-push.txt"; dir = "from-browser" }
    Check "browser pushes file" ($pushed.ok -eq $true -and (Test-Path (Join-Path $dir2 "from-browser\browser-push.txt")))
    $pulled = ApiPost $base1 $token1 "/api/browse/pull" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "from-browser/browser-push.txt" }
    Check "browser pulls file" ($pulled.ok -eq $true)

    $syncSource = Join-Path $work "sync-source"
    New-Item -ItemType Directory -Force -Path (Join-Path $syncSource "sub") | Out-Null
    [IO.File]::WriteAllText((Join-Path $syncSource "one.txt"), "one")
    [IO.File]::WriteAllText((Join-Path $syncSource "sub\two.txt"), "two")
    $sync = @{ autoAccept = "all"; sync = @{ enabled = $true; folder = $syncSource; peerIp = "127.0.0.1"; peerPort = $listener2; intervalSecs = 2 } }
    $null = ApiPost $base1 $token1 "/api/settings" $sync
    $deadline = (Get-Date).AddSeconds(25)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "sub\two.txt"))) { Start-Sleep -Milliseconds 500 }
    Check "sync copies nested file" ((Test-Path (Join-Path $dir2 "one.txt")) -and (Test-Path (Join-Path $dir2 "sub\two.txt")))
    $syncState = Api $base1 $token1 "/api/state"
    Check "sync status is reported" ($syncState.syncStatus.lastRunMs -gt 0 -and $null -eq $syncState.syncStatus.lastError)
    [IO.File]::WriteAllText((Join-Path $syncSource "one.txt"), "one-updated")
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline -and -not (Test-Path (Join-Path $dir2 "one (1).txt"))) { Start-Sleep -Milliseconds 500 }
    Check "sync keeps a copy on change" (Test-Path (Join-Path $dir2 "one (1).txt"))
    Remove-Item (Join-Path $syncSource "one.txt") -Force
    Start-Sleep -Seconds 4
    Check "sync never propagates deletion" (Test-Path (Join-Path $dir2 "one.txt"))

    $null = ApiPost $base1 $token1 "/api/daemon/stop" @{}
    $null = ApiPost $base2 $token2 "/api/daemon/stop" @{}
    Start-Sleep -Milliseconds 700
    Check "daemon stops and removes marker" ((-not (Test-Path (Join-Path $dir1 "daemon.json"))) -and (-not (Test-Path (Join-Path $dir2 "daemon.json"))))
} finally {
    foreach ($process in $script:daemons) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host ("RESULT: {0} PASS / {1} FAIL" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }