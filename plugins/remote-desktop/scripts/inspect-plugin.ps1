# Validate the manifest with the installed release CLI. Does not install or execute code.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$plugin = Join-Path $root "plugin"
$exe = $env:MOBIHOP_BIN
if ([string]::IsNullOrWhiteSpace($exe)) {
    $repoRoot = Split-Path -Parent (Split-Path -Parent $root)
    $exe = Join-Path $repoRoot "target\release\mobihop.exe"
}
if (-not (Test-Path -LiteralPath $exe)) { throw "mobihop.exe not found: $exe (set MOBIHOP_BIN)" }

& $exe plugin inspect $plugin
if ($LASTEXITCODE -ne 0) { throw "plugin inspect failed with exit code $LASTEXITCODE" }
