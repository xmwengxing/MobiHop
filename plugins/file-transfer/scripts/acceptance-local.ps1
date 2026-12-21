# Local acceptance for D5-P1: native JSON-RPC + localhost panel + TCP data plane.
# It never touches the running MobiHop node; all traffic is 127.0.0.1.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$work = Join-Path $root "target\acceptance"
$recv = Join-Path $work "recv"
$sendDir = Join-Path $work "sender"
$companion = $null
$senders = @()
$script:pass = 0
$script:fail = 0

function Check([string]$name, [bool]$condition, [string]$detail = "") {
    if ($condition) {
        $script:pass++
        Write-Host ("PASS  {0}" -f $name)
    } else {
        $script:fail++
        Write-Host ("FAIL  {0}  {1}" -f $name, $detail) -ForegroundColor Red
    }
}
function Read-RpcLine($process) {
    $task = $process.StandardOutput.ReadLineAsync()
    if (-not $task.Wait(15000)) { throw "companion stdout timeout" }
    if ($null -eq $task.Result) { throw "companion stdout closed" }
    return $task.Result
}
function Invoke-Rpc($process, $payload) {
    $process.StandardInput.WriteLine(($payload | ConvertTo-Json -Compress -Depth 10))
    $process.StandardInput.Flush()
    $line = Read-RpcLine $process
    $response = $line | ConvertFrom-Json
    if ($response.error) { throw ("RPC error: " + $response.error.message) }
    return $response
}
function Start-Sender([string]$file, [string]$to) {
    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $exe
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($arg in @("send", "--to", $to, "--file", $file, "--dir", $sendDir)) { $info.ArgumentList.Add($arg) }
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $info
    $null = $process.Start()
    $script:senders += $process
    return $process
}
function Wait-Sender($process) {
    if (-not $process.WaitForExit(20000)) { $process.Kill(); throw "sender timeout" }
    return @{
        code = $process.ExitCode
        stdout = $process.StandardOutput.ReadToEnd()
        stderr = $process.StandardError.ReadToEnd()
    }
}
function Get-Incoming([string]$uri, [string]$id, [string]$name) {
    for ($i = 0; $i -lt 120; $i++) {
        $response = Invoke-RestMethod -Uri $uri
        $match = @($response.incoming | Where-Object { $_.name -eq $name -and ([string]::IsNullOrEmpty($id) -or $_.id -eq $id) })
        if ($match.Count -gt 0) { return $match[0] }
        Start-Sleep -Milliseconds 100
    }
    return $null
}
function Read-Exact([System.IO.Stream]$stream, [int]$count) {
    $buffer = [byte[]]::new($count)
    $offset = 0
    while ($offset -lt $count) {
        $read = $stream.Read($buffer, $offset, $count - $offset)
        if ($read -le 0) { throw "unexpected EOF" }
        $offset += $read
    }
    return ,$buffer
}
function Send-Offer([System.Net.Sockets.TcpClient]$client, $offer) {
    $stream = $client.GetStream()
    $json = [System.Text.Encoding]::UTF8.GetBytes(($offer | ConvertTo-Json -Compress))
    $stream.Write([System.Text.Encoding]::ASCII.GetBytes("MHF1"), 0, 4)
    $length = [BitConverter]::GetBytes([uint32]$json.Length)
    [Array]::Reverse($length)
    $stream.Write($length, 0, 4)
    $stream.Write($json, 0, $json.Length)
    $stream.Flush()
    return $stream
}
function Read-Control([System.IO.Stream]$stream) {
    $magic = Read-Exact $stream 4
    if ([System.Text.Encoding]::ASCII.GetString($magic) -ne "MHF1") { throw "bad magic" }
    $lengthBytes = Read-Exact $stream 4
    [Array]::Reverse($lengthBytes)
    $length = [BitConverter]::ToUInt32($lengthBytes, 0)
    $body = Read-Exact $stream $length
    return ([System.Text.Encoding]::UTF8.GetString($body) | ConvertFrom-Json)
}

try {
    if (-not (Test-Path -LiteralPath $exe)) { throw "missing release companion: $exe" }
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $recv, $sendDir | Out-Null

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
    foreach ($key in @("SystemRoot", "WINDIR", "TEMP", "TMP", "LOCALAPPDATA")) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { $psi.Environment[$key] = $value }
    }
    $companion = [System.Diagnostics.Process]::new()
    $companion.StartInfo = $psi
    $null = $companion.Start()

    $init = Invoke-Rpc $companion @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = 1; pluginId = "com.mobihop.file-transfer"; pluginVersion = "0.1.0" } }
    Check "native initialize protocol v1" ($init.result.protocolVersion -eq 1)
    $tools = Invoke-Rpc $companion @{ jsonrpc = "2.0"; id = 2; method = "tools/list"; params = @{} }
    $toolNames = @($tools.result.tools | ForEach-Object { $_.name })
    Check "native tools/list exposes open_ui/status" (($toolNames -contains "open_ui") -and ($toolNames -contains "status")) ($toolNames -join ",")

    $open = Invoke-Rpc $companion @{
        jsonrpc = "2.0"; id = 3; method = "tools/call";
        params = @{ name = "open_ui"; arguments = @{ selfIp = "127.0.0.1"; peers = @(); downloadDir = $recv; background = $false; openBrowser = $false } }
    }
    $panelUrl = [string]$open.result.url
    Check "open_ui returns localhost URL" ($panelUrl -match "^http://127\.0\.0\.1:\d+/\?token=[0-9a-f]{32}$") $panelUrl
    $uri = [Uri]$panelUrl
    $base = "http://127.0.0.1:$($uri.Port)"
    $token = [Uri]::UnescapeDataString($uri.Query.TrimStart("?").Split("&")[0].Split("=")[1])

    $panel = Invoke-WebRequest -Uri $panelUrl
    Check "panel HTML served" ($panel.StatusCode -eq 200 -and $panel.Content.Contains("文件传输"))
    $csp = $panel.Headers["Content-Security-Policy"] -join ";"
    Check "panel sends CSP and nosniff" ($csp.Contains("default-src 'none'") -and (($panel.Headers["X-Content-Type-Options"] -join ";") -eq "nosniff"))
    $unauthStatus = 0
    try { $unauth = Invoke-WebRequest -Uri "$base/api/state"; $unauthStatus = $unauth.StatusCode } catch { if ($_.Exception.Response) { $unauthStatus = [int]$_.Exception.Response.StatusCode } }
    Check "panel rejects missing token" ($unauthStatus -eq 403) ("status=" + $unauthStatus)
    $stateResponse = Invoke-WebRequest -Uri "$base/api/state?token=$token"
    $state = $stateResponse.Content | ConvertFrom-Json
    Check "panel reports self IP and download dir" ($state.selfIp -eq "127.0.0.1" -and $state.downloadDir -eq $recv)
    Check "API responses are no-store" ((($stateResponse.Headers["Cache-Control"] -join ";")) -eq "no-store")

    # Default trust model is autoAccept=all; switch to "off" to exercise explicit accept/reject flow.
    $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ autoAccept = "off"; sync = @{ enabled = $false; folder = ""; peerIp = ""; peerPort = 0; intervalSecs = 5 } } | ConvertTo-Json -Compress) -Uri "$base/api/settings?token=$token"

    $listen = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ ip = "127.0.0.1"; port = 0 } | ConvertTo-Json -Compress) -Uri "$base/api/listen?token=$token"
    Check "panel starts listener on loopback" ([bool]$listen.ok)
    $state = Invoke-RestMethod -Uri "$base/api/state?token=$token"
    $port = [int]($state.bind.Split(":")[-1])
    Check "listener reports bound port" ($port -gt 0) $state.bind

    $bytes = [byte[]]::new(4 * 1024 * 1024)
    ([System.Random]::new(20261206)).NextBytes($bytes)
    $payload = Join-Path $work "payload.bin"
    [System.IO.File]::WriteAllBytes($payload, $bytes)
    $wantHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $payload).Hash.ToLowerInvariant()

    $sender = Start-Sender $payload "127.0.0.1:$port"
    $offer = Get-Incoming "$base/api/incoming?token=$token" "" "payload.bin"
    Check "sender offer reaches panel" ($null -ne $offer)
    if ($null -ne $offer) {
        $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ id = $offer.id; accept = $true } | ConvertTo-Json -Compress) -Uri "$base/api/accept?token=$token"
    }
    $senderResult = Wait-Sender $sender
    $dest = Join-Path $recv "payload.bin"
    $gotHash = if (Test-Path -LiteralPath $dest) { (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant() } else { "" }
    Check "consented transfer completes" ($senderResult.code -eq 0 -and $gotHash -eq $wantHash) $senderResult.stderr
    $senderJson = $senderResult.stdout | ConvertFrom-Json
    Check "sender reports completed" ($senderJson.status -eq "completed") $senderResult.stdout
    Check "receiver history persists completed" (@((Invoke-RestMethod -Uri "$base/api/history?token=$token").history | Where-Object { $_.direction -eq "receive" -and $_.status -eq "completed" }).Count -ge 1)

    foreach ($case in @(
        @{ name = "size-0.bin"; size = 0 },
        @{ name = "size-1k.bin"; size = 1024 },
        @{ name = "size-64k.bin"; size = 64 * 1024 },
        @{ name = "size-10m.bin"; size = 10 * 1024 * 1024 }
    )) {
        $caseBytes = [byte[]]::new([int]$case.size)
        ([System.Random]::new([int]$case.size + 7)).NextBytes($caseBytes)
        $casePath = Join-Path $work $case.name
        [System.IO.File]::WriteAllBytes($casePath, $caseBytes)
        $caseHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $casePath).Hash.ToLowerInvariant()
        $caseSender = Start-Sender $casePath "127.0.0.1:$port"
        $caseOffer = Get-Incoming "$base/api/incoming?token=$token" "" $case.name
        Check ("size " + $case.size + " offer reaches panel") ($null -ne $caseOffer)
        if ($null -ne $caseOffer) {
            $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ id = $caseOffer.id; accept = $true } | ConvertTo-Json -Compress) -Uri "$base/api/accept?token=$token"
        }
        $caseResult = Wait-Sender $caseSender
        $caseDest = Join-Path $recv $case.name
        $caseGot = if (Test-Path -LiteralPath $caseDest) { (Get-FileHash -Algorithm SHA256 -LiteralPath $caseDest).Hash.ToLowerInvariant() } else { "" }
        Check ("size " + $case.size + " SHA-256") ($caseResult.code -eq 0 -and $caseGot -eq $caseHash) $caseResult.stderr
    }

    $rejectFile = Join-Path $work "reject.bin"
    [System.IO.File]::WriteAllBytes($rejectFile, $bytes[0..1023])
    $rejectSender = Start-Sender $rejectFile "127.0.0.1:$port"
    $rejectOffer = Get-Incoming "$base/api/incoming?token=$token" "" "reject.bin"
    Check "second offer reaches panel" ($null -ne $rejectOffer)
    if ($null -ne $rejectOffer) {
        $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ id = $rejectOffer.id; accept = $false } | ConvertTo-Json -Compress) -Uri "$base/api/accept?token=$token"
    }
    $rejectResult = Wait-Sender $rejectSender
    Check "reject is reported to sender" ($rejectResult.code -ne 0 -and $rejectResult.stderr -match "拒绝|超时") $rejectResult.stderr
    Check "rejected file is not saved" (-not (Test-Path -LiteralPath (Join-Path $recv "reject.bin")))

    $id = [Guid]::NewGuid().ToString("N")
    $resumeName = "resume.bin"
    $offerObj = @{ id = $id; name = $resumeName; size = $bytes.Length; sha256 = $wantHash }
    $client = [System.Net.Sockets.TcpClient]::new()
    $client.Connect("127.0.0.1", $port)
    $stream = Send-Offer $client $offerObj
    $pending = Get-Incoming "$base/api/incoming?token=$token" $id $resumeName
    Check "resume first offer queued" ($null -ne $pending)
    if ($null -ne $pending) {
        $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ id = $pending.id; accept = $true } | ConvertTo-Json -Compress) -Uri "$base/api/accept?token=$token"
    }
    $firstDecision = Read-Control $stream
    Check "first resume decision offset 0" ($firstDecision.accept -and $firstDecision.offset -eq 0)
    $prefix = 1024 * 1024
    $stream.Write($bytes, 0, $prefix)
    $stream.Flush()
    $client.Close()
    $part = Join-Path $recv (".mhft-{0}.part" -f $id)
    $partSize = 0
    for ($i = 0; $i -lt 50; $i++) {
        if (Test-Path -LiteralPath $part) { $partSize = (Get-Item -LiteralPath $part).Length; if ($partSize -eq $prefix) { break } }
        Start-Sleep -Milliseconds 100
    }
    Check "interrupted transfer leaves resumable part" ($partSize -eq $prefix) ("size=" + $partSize)

    $client2 = [System.Net.Sockets.TcpClient]::new()
    $client2.Connect("127.0.0.1", $port)
    $stream2 = Send-Offer $client2 $offerObj
    $pending2 = Get-Incoming "$base/api/incoming?token=$token" $id $resumeName
    Check "resume second offer queued" ($null -ne $pending2)
    if ($null -ne $pending2) {
        $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body (@{ id = $pending2.id; accept = $true } | ConvertTo-Json -Compress) -Uri "$base/api/accept?token=$token"
    }
    $secondDecision = Read-Control $stream2
    Check "second resume decision offset matches part" ($secondDecision.accept -and $secondDecision.offset -eq $prefix) ("offset=" + $secondDecision.offset)
    $stream2.Write($bytes, $prefix, $bytes.Length - $prefix)
    $stream2.Flush()
    $transferResult = Read-Control $stream2
    $client2.Close()
    $resumeDest = Join-Path $recv $resumeName
    $resumeHash = if (Test-Path -LiteralPath $resumeDest) { (Get-FileHash -Algorithm SHA256 -LiteralPath $resumeDest).Hash.ToLowerInvariant() } else { "" }
    Check "resumed transfer verifies full SHA-256" ($transferResult.ok -and $resumeHash -eq $wantHash) $transferResult.error
    Check "resume part is removed after rename" (-not (Test-Path -LiteralPath $part))

    $traversalCode = 0
    try {
        $null = Invoke-WebRequest -Method Post -ContentType "application/octet-stream" -Body ([byte[]](1, 2, 3)) -Uri "$base/api/send?token=$token&peerIp=127.0.0.1&peerPort=1&name=..%2Fescape.bin"
        $traversalCode = 200
    } catch { if ($_.Exception.Response) { $traversalCode = [int]$_.Exception.Response.StatusCode } }
    Check "panel rejects traversal file name" ($traversalCode -eq 400) ("status=" + $traversalCode)
    Check "no escaped file created" (-not (Test-Path -LiteralPath (Join-Path $work "escape.bin")))

    $null = Invoke-RestMethod -Method Post -ContentType "application/json" -Body "{}" -Uri "$base/api/stop?token=$token"
    $state = Invoke-RestMethod -Uri "$base/api/state?token=$token"
    Check "panel stops listener" (-not $state.listening)
} catch {
    $script:fail++
    Write-Host ("FAIL  acceptance aborted: " + $_.Exception.Message) -ForegroundColor Red
    if ($_.ScriptStackTrace) { Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray }
} finally {
    foreach ($process in $senders) {
        if ($process -and -not $process.HasExited) { try { $process.Kill(); $process.WaitForExit(2000) | Out-Null } catch {} }
    }
    if ($companion -and -not $companion.HasExited) {
        try { $companion.StandardInput.Close() } catch {}
        if (-not $companion.WaitForExit(3000)) { try { $companion.Kill() } catch {} }
    }
}

Write-Host ("D5-P1 local acceptance: {0} passed, {1} failed" -f $script:pass, $script:fail)
if ($script:fail -gt 0) { exit 1 }
