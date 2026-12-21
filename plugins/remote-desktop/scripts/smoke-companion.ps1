# Protocol smoke test against the real staged binary. No network, no capture.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root "plugin\bin\mobihop-rd-host.exe"
if (-not (Test-Path -LiteralPath $exe)) { throw "missing $exe; run scripts/build-companion.ps1 first" }

$requests = @(
 '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":1,"pluginId":"com.mobihop.remote-desktop","pluginVersion":"0.1.1"}}',
 '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}',
 '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"desktop_displays_list","arguments":{}}}',
 '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"desktop_host_start","arguments":{"display":0,"maxFps":30,"allowControl":true}}}',
 '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"desktop_viewer_open","arguments":{"invite":"mrd1.demo-only-not-a-secret"}}}',
 '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"desktop_status","arguments":{}}}',
 # invite TTL: an illegal tier must be rejected with invalid_arguments.
 '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"desktop_host_start","arguments":{"inviteTtlSeconds":123}}}',
 # explicit invite generation: without a host session it must fail loudly, never silently.
 '{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"desktop_host_invite","arguments":{}}}'
)

$env:MHOP_COMPANION = "1"
try {
    $responses = $requests | & $exe
    if ($LASTEXITCODE -ne 0) { throw "companion exited with $LASTEXITCODE" }
    $responses | ForEach-Object { $_ }
    if (($responses | Measure-Object).Count -ne $requests.Count) {
        throw "expected $($requests.Count) responses, got $(($responses | Measure-Object).Count)"
    }
} finally {
    Remove-Item Env:\MHOP_COMPANION -ErrorAction SilentlyContinue
}
