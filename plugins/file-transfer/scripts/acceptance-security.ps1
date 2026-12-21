# Phase 2 security acceptance: header auth, Host/Origin guard, reserved-name/traversal/symlink
# defense, token redaction, and reserved upload rejection.
# Loopback only. Never touches the running MobiHop node or real network.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance-security"
$script:pass = 0
$script:fail = 0
$daemons = @()
$junctions = @()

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
function ApiHeader([string]$base, [string]$token, [string]$method, [string]$path, $body = $null, [hashtable]$extra = @{}) {
    $headers = @{ "X-MobiHop-Token" = $token }
    foreach ($key in $extra.Keys) { $headers[$key] = $extra[$key] }
    if ($null -eq $body) {
        return Invoke-WebRequest -SkipHttpErrorCheck -Method $method -Uri ($base + $path) -Headers $headers
    }
    $json = $body | ConvertTo-Json -Compress -Depth 8
    return Invoke-WebRequest -SkipHttpErrorCheck -Method $method -ContentType "application/json" -Body $json -Uri ($base + $path) -Headers $headers
}
function Send-RawHttp([int]$port, [string]$request) {
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $client.Connect("127.0.0.1", $port)
        $stream = $client.GetStream()
        $stream.ReadTimeout = 1500
        $bytes = [Text.Encoding]::UTF8.GetBytes($request)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        $buffer = [byte[]]::new(4096)
        $ms = [IO.MemoryStream]::new()
        while ($true) {
            try { $n = $stream.Read($buffer, 0, $buffer.Length) } catch { break }
            if ($n -le 0) { break }
            $ms.Write($buffer, 0, $n)
        }
        $text = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $status = 0
        $first = ($text -split "`r`n")[0]
        if ($first -match '^HTTP/\d\.\d\s+(\d{3})') { $status = [int]$Matches[1] }
        $body = ""
        $sep = $text.IndexOf("`r`n`r`n")
        if ($sep -ge 0) { $body = $text.Substring($sep + 4) }
        return @{ status = $status; body = $body; raw = $text }
    } finally {
        $client.Close()
    }
}

if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
New-Item -ItemType Directory -Force -Path $work | Out-Null
$listener1 = New-FreePort; $panel1 = New-FreePort
$listener2 = New-FreePort; $panel2 = New-FreePort
$dir1 = Join-Path $work "recv-a"; $dir2 = Join-Path $work "recv-b"
$outside = Join-Path $work "outside-secret"
New-Item -ItemType Directory -Force -Path $outside | Out-Null
[IO.File]::WriteAllText((Join-Path $outside "secret.txt"), "TOP-SECRET")

try {
    $daemon1 = Start-Daemon $listener1 $panel1 $dir1 (Join-Path $work "daemon-a.log")
    $daemon2 = Start-Daemon $listener2 $panel2 $dir2 (Join-Path $work "daemon-b.log")
    $uri1 = [Uri]$daemon1.url
    $uri2 = [Uri]$daemon2.url
    $token1 = [Uri]::UnescapeDataString($uri1.Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $token2 = [Uri]::UnescapeDataString($uri2.Query.TrimStart('?').Split('&')[0].Split('=')[1])
    $base1 = "http://127.0.0.1:$($uri1.Port)"
    $base2 = "http://127.0.0.1:$panel2"
    $port1 = $uri1.Port
    $pair = @{ autoAccept = "all"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } }
    $null = ApiHeader $base1 $token1 "Post" "/api/settings" $pair
    $null = ApiHeader $base2 $token2 "Post" "/api/settings" $pair

    # 1) Header token works; query token still works for backwards compatibility.
    $hostHeader = "127.0.0.1:$port1"
    $r = Send-RawHttp $port1 "GET /api/state HTTP/1.1`r`nHost: $hostHeader`r`nX-MobiHop-Token: $token1`r`nConnection: close`r`n`r`n"
    Check "header X-MobiHop-Token authenticates /api/state" ($r.status -eq 200) ("status=$($r.status)")
    $r = Send-RawHttp $port1 "GET /api/state HTTP/1.1`r`nHost: $hostHeader`r`nConnection: close`r`n`r`n"
    Check "missing token rejected" ($r.status -eq 403) ("status=$($r.status)")
    $r = Send-RawHttp $port1 "GET /api/state?token=$token1 HTTP/1.1`r`nHost: $hostHeader`r`nConnection: close`r`n`r`n"
    Check "legacy query token still accepted" ($r.status -eq 200) ("status=$($r.status)")

    # 2) Host / Origin guard.
    $r = Send-RawHttp $port1 "GET /api/state?token=$token1 HTTP/1.1`r`nHost: evil.example`r`nConnection: close`r`n`r`n"
    Check "foreign Host header rejected" ($r.status -eq 403) ("status=$($r.status)")
    $r = Send-RawHttp $port1 "POST /api/stop HTTP/1.1`r`nHost: $hostHeader`r`nOrigin: http://evil.example`r`nX-MobiHop-Token: $token1`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    Check "cross-origin POST rejected" ($r.status -eq 403) ("status=$($r.status)")

    # 3) settings API no longer exposes panel token; logs contain no credentials.
    $settingsRaw = (Send-RawHttp $port1 "GET /api/settings HTTP/1.1`r`nHost: $hostHeader`r`nX-MobiHop-Token: $token1`r`nConnection: close`r`n`r`n").body
    Check "/api/settings does not echo panel token" ($settingsRaw -notmatch [regex]::Escape($token1)) "token leaked"
    $logText = ""
    foreach ($logFile in @((Join-Path $work "daemon-a.log"), (Join-Path $work "daemon-b.log"))) {
        if (Test-Path -LiteralPath $logFile) { $logText += (Get-Content -LiteralPath $logFile -Raw) }
    }
    Check "daemon logs do not contain panel tokens or pair token fields" (($logText -notmatch [regex]::Escape($token1)) -and ($logText -notmatch 'pairToken')) "credential in log"

    # 4) Reserved names rejected for HTTP send/upload.
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes("should-not-save")
    $r = Invoke-WebRequest -SkipHttpErrorCheck -Method Post -Uri "$base1/api/send?peerIp=127.0.0.1&peerPort=$listener2&name=SETTINGS.JSON" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -Body $bodyBytes
    Check "reserved name rejected by /api/send" ($r.StatusCode -eq 400) ("status=$($r.StatusCode) body=$($r.Content)")
    # 5) /api/send succeeds to an auto-accepting mesh peer without a plugin pair token.
    $r = Invoke-WebRequest -SkipHttpErrorCheck -Method Post -Uri "$base1/api/send?peerIp=127.0.0.1&peerPort=$listener2&name=header-send.txt" -Headers @{ "X-MobiHop-Token" = $token1 } -ContentType "application/octet-stream" -Body $bodyBytes
    $sendOk = $false
    try { $sendOk = (($r.Content | ConvertFrom-Json).ok -eq $true) } catch { }
    Check "mesh-trusted /api/send delivers file without pair token" (($r.StatusCode -eq 200) -and $sendOk -and (Test-Path (Join-Path $dir2 "header-send.txt"))) ("status=$($r.StatusCode) body=$($r.Content)")

    # 6) Traversal / reserved path rejected by local & remote browse.
    $r = Invoke-WebRequest -SkipHttpErrorCheck -Uri "$base1/api/browse/local?path=..%2Foutside-secret" -Headers @{ "X-MobiHop-Token" = $token1 }
    Check "local browse rejects traversal path" ($r.StatusCode -eq 400) ("status=$($r.StatusCode)")
    $r = Invoke-WebRequest -SkipHttpErrorCheck -Uri "$base1/api/browse/local?path=settings.json" -Headers @{ "X-MobiHop-Token" = $token1 }
    Check "local browse rejects reserved path" ($r.StatusCode -eq 400) ("status=$($r.StatusCode)")

    # 7) Junction/symlink inside share cannot escape root.
    $junction = Join-Path $dir2 "escape-link"
    $created = $false
    if ($IsWindows -or $env:OS -eq "Windows_NT") {
        $proc = Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "mklink", "/J", $junction, $outside) -Wait -PassThru -WindowStyle Hidden
        $created = ($proc.ExitCode -eq 0)
        if ($created) { $script:junctions += $junction }
    } else {
        try { New-Item -ItemType SymbolicLink -Path $junction -Target $outside | Out-Null; $created = $true } catch { }
    }
    if ($created) {
        $remote = ApiHeader $base1 $token1 "Post" "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "escape-link" }
        $blockedRemote = ($remote.StatusCode -eq 400) -or ($remote.Content -match "error")
        Check "remote browse rejects symlink/junction escape" $blockedRemote ("status=$($remote.StatusCode) body=$($remote.Content)")
        $r = Invoke-WebRequest -SkipHttpErrorCheck -Uri "$base1/api/browse/local?path=escape-link" -Headers @{ "X-MobiHop-Token" = $token1 }
        Check "local browse rejects junction path" ($r.StatusCode -eq 400) ("status=$($r.StatusCode)")
        Check "escaped secret never appears in browse listings" (-not (($remote.Content) -match "secret\.txt"))
    } else {
        Check "junction/symlink creation available for escape test" $false "could not create link"
    }

    # 8) Panel token still guards local API; mesh browse works without a peer pair token.
    $noPanelToken = ApiHeader $base1 "bad-panel-token" "Post" "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "" }
    Check "browse API still requires the panel token" ($noPanelToken.StatusCode -eq 403) ("status=$($noPanelToken.StatusCode)")
    $trustedBrowse = ApiHeader $base1 $token1 "Post" "/api/browse/remote" @{ peerIp = "127.0.0.1"; peerPort = $listener2; path = "" }
    $trustedOk = $false
    try { $trustedOk = (($trustedBrowse.Content | ConvertFrom-Json).ok -eq $true) } catch { }
    Check "remote browse trusts mesh peers without pair token" $trustedOk ("status=$($trustedBrowse.StatusCode)")

    # 9) Same-origin POST with header token passes (stops listener only; daemon lives on).
    $r = Send-RawHttp $port1 "POST /api/stop HTTP/1.1`r`nHost: $hostHeader`r`nOrigin: http://$hostHeader`r`nX-MobiHop-Token: $token1`r`nContent-Length: 0`r`nConnection: close`r`n`r`n"
    Check "same-origin POST with header token accepted" ($r.status -eq 200) ("status=$($r.status)")

    # 10) Cleanup stops both daemons and removes markers.
    $null = ApiHeader $base1 $token1 "Post" "/api/daemon/stop" @{}
    $null = ApiHeader $base2 $token2 "Post" "/api/daemon/stop" @{}
    Start-Sleep -Milliseconds 800
    Check "daemons stop and remove markers" ((-not (Test-Path (Join-Path $dir1 "daemon.json"))) -and (-not (Test-Path (Join-Path $dir2 "daemon.json"))))
} catch {
    $script:fail++
    Write-Host ("FAIL  acceptance aborted: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
} finally {
    foreach ($junction in $script:junctions) {
        try { Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "rmdir", $junction) -Wait -WindowStyle Hidden | Out-Null } catch {}
    }
    foreach ($process in $script:daemons) {
        if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host ("RESULT: {0} PASS / {1} FAIL" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }