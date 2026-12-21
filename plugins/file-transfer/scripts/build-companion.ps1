# Build the native companion and stage it at the manifest entrypoint path.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root "companion\target\release\mobihop-transfer.exe"
$destDir = Join-Path $root "plugin\bin"
$dest = Join-Path $destDir "mobihop-transfer.exe"

Push-Location (Join-Path $root "companion")
try {
    cargo build --release
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null
    Copy-Item -LiteralPath $source -Destination $dest -Force
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $dest).Hash.ToLowerInvariant()
    $size = (Get-Item -LiteralPath $dest).Length
    Write-Host ("staged: {0} ({1:N0} bytes, sha256={2})" -f $dest, $size, $hash)
} finally {
    Pop-Location
}
