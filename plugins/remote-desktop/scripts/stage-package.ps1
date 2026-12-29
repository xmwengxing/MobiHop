# Stage a directory package that `mobihop plugin install <PATH>` can consume directly.
# The 0.1.2 release CLI has no `plugin pack`; Phase D source can sign later.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$repoRoot = Split-Path -Parent (Split-Path -Parent $root)
$plugin = Join-Path $root "plugin"
$stage = Join-Path $root "dist\package"
$exe = Join-Path $plugin "bin\mobihop-rd-host.exe"

if (-not (Test-Path -LiteralPath $exe)) { throw "missing staged companion; run scripts/build-companion.ps1 first" }
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

& (Join-Path $repoRoot "tools\render-plugin-manifest.ps1") -PluginRoot $root -Os windows -Out (Join-Path $stage "mhop-plugin.toml")
if (-not (Test-Path -LiteralPath (Join-Path $stage "mhop-plugin.toml"))) { throw "failed to render plugin manifest" }
Copy-Item -LiteralPath (Join-Path $plugin "ui") -Destination $stage -Recurse
New-Item -ItemType Directory -Force -Path (Join-Path $stage "bin") | Out-Null
Copy-Item -LiteralPath $exe -Destination (Join-Path $stage "bin\mobihop-rd-host.exe")

Get-ChildItem -LiteralPath $stage -Recurse -File | ForEach-Object {
    $rel = $_.FullName.Substring($stage.Length + 1)
    Write-Host ("{0}  {1:N0} bytes" -f $rel, $_.Length)
}
Write-Host "install with: mobihop.exe plugin install `"$stage`" --data-dir <node-data-dir>"
