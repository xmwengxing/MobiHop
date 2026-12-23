# Build the native companion and stage it at the exact path declared in mhop-plugin.toml.
# Uses this plugin's dedicated workspace; does not touch the main repository target/.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root "target\release\mobihop-rd-host.exe"
$destDir = Join-Path $root "plugin\bin"
$dest = Join-Path $destDir "mobihop-rd-host.exe"

Push-Location $root
try {
    cargo build --release -p mobihop-rd-companion
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    Copy-Item -LiteralPath $source -Destination $dest -Force
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant()
    $size = (Get-Item -LiteralPath $dest).Length
    Write-Host ("staged: {0} ({1:N0} bytes, sha256={2})" -f $dest, $size, $hash)
} finally {
    Pop-Location
}
