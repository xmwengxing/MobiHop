[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)] [string]$Destination,
  [Parameter(Mandatory = $true)] [string]$BundleVersion,
  [ValidateSet('amd64', 'arm64')] [string]$Architecture = 'amd64',
  [string]$Archive = ''
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$pinPath = Join-Path $root "packaging/windows/wintun-$Architecture.json"
if (-not (Test-Path -LiteralPath $pinPath)) { throw "Missing Wintun pin metadata: $pinPath" }
$pin = Get-Content -LiteralPath $pinPath -Raw -Encoding UTF8 | ConvertFrom-Json
if ($pin.architecture -ne $Architecture) {
  throw "Wintun pin architecture mismatch: requested $Architecture, metadata has $($pin.architecture)"
}
$expectedMachine = if ($Architecture -eq 'arm64') { 0xAA64 } else { 0x8664 }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.Net.Http

function Assert-Sha256([byte[]]$Bytes, [string]$Expected, [string]$Name) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { $actual = [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
  finally { $sha.Dispose() }
  if ($actual -ne $Expected) { throw "$Name SHA256 mismatch: expected $Expected, got $actual" }
}

function Assert-PeMachine([byte[]]$Bytes, [int]$ExpectedMachine, [string]$Name) {
  if ($Bytes.Length -lt 0x40 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) {
    throw "$Name is not a valid PE binary"
  }
  $peOffset = [BitConverter]::ToUInt32($Bytes, 0x3C)
  if ($peOffset -lt 0 -or ($peOffset + 6) -gt $Bytes.Length) { throw "$Name has an invalid PE header offset" }
  if ([BitConverter]::ToUInt32($Bytes, $peOffset) -ne 0x00004550) { throw "$Name is missing the PE signature" }
  $machine = [BitConverter]::ToUInt16($Bytes, $peOffset + 4)
  if ($machine -ne $ExpectedMachine) {
    throw ("{0} PE machine mismatch: expected 0x{1:X4} ({2}), got 0x{3:X4}" -f $Name, $ExpectedMachine, $Architecture, $machine)
  }
}

function Read-PinnedZipEntry($Zip, [string]$EntryPath, [string]$Expected) {
  $entry = $Zip.GetEntry($EntryPath)
  if (-not $entry) { throw "Missing entry in official Wintun ZIP: $EntryPath" }
  $stream = $entry.Open()
  $buffer = [IO.MemoryStream]::new()
  try {
    $stream.CopyTo($buffer)
    $bytes = $buffer.ToArray()
    Assert-Sha256 $bytes $Expected $EntryPath
    return ,$bytes
  } finally { $stream.Dispose(); $buffer.Dispose() }
}

$download = $false
if ($Archive) {
  $archivePath = (Resolve-Path -LiteralPath $Archive).ProviderPath
} else {
  $archivePath = Join-Path $root "target/wintun-cache/wintun-$($pin.version).zip"
  $download = -not (Test-Path -LiteralPath $archivePath -PathType Leaf)
}
if ($download) {
  $client = [Net.Http.HttpClient]::new()
  $client.Timeout = [TimeSpan]::FromSeconds(30)
  $client.MaxResponseContentBufferSize = 4MB
  try { $archiveBytes = $client.GetByteArrayAsync($pin.archiveUrl).GetAwaiter().GetResult() }
  finally { $client.Dispose() }
} else {
  $archiveBytes = [IO.File]::ReadAllBytes($archivePath)
}
Assert-Sha256 $archiveBytes $pin.archiveSha256 $archivePath

$memory = [IO.MemoryStream]::new($archiveBytes)
try {
  $zip = [IO.Compression.ZipArchive]::new($memory, [IO.Compression.ZipArchiveMode]::Read, $true)
  try {
    $dll = Read-PinnedZipEntry $zip $pin.dllEntry $pin.dllSha256
    $license = Read-PinnedZipEntry $zip $pin.licenseEntry $pin.licenseSha256
  } finally { $zip.Dispose() }
} finally { $memory.Dispose() }
Assert-PeMachine $dll $expectedMachine $pin.dllEntry

if ($download) {
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $archivePath) | Out-Null
  $temporary = "$archivePath.$([guid]::NewGuid().ToString('N')).tmp"
  try {
    [IO.File]::WriteAllBytes($temporary, $archiveBytes)
    Move-Item -LiteralPath $temporary -Destination $archivePath -Force
  } finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
  }
}

$destinationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
$docs = Join-Path $destinationPath 'docs'
New-Item -ItemType Directory -Force -Path $docs | Out-Null
[IO.File]::WriteAllBytes((Join-Path $destinationPath 'wintun.dll'), $dll)
[IO.File]::WriteAllBytes((Join-Path $docs 'WINTUN-LICENSE.txt'), $license)
$licenseName = 'Wintun Prebuilt Binaries License'
$notice = @"
MobiHop Windows installer - third-party binary notice

Wintun $($pin.version) ($($pin.architecture)), copyright WireGuard LLC.
This is the unmodified, officially signed wintun.dll. It is used only via
the public Wintun API and distributed under the $licenseName.
The original license is in WINTUN-LICENSE.txt.
Source archive: $($pin.archiveUrl)
DLL SHA256: $($pin.dllSha256)
"@
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $docs 'WINTUN-NOTICE.txt'), $notice, $utf8)
$componentRef = "pkg:generic/wintun@$($pin.version)?arch=$($pin.architecture)"
$sbom = [ordered]@{
  bomFormat = 'CycloneDX'; specVersion = '1.5'; version = 1
  metadata = [ordered]@{
    component = [ordered]@{ type = 'application'; 'bom-ref' = 'mobihop-windows-installer'; name = 'MobiHop Windows installer'; version = $BundleVersion }
  }
  components = @([ordered]@{
    type = 'library'; 'bom-ref' = $componentRef; purl = $componentRef
    name = 'Wintun'; version = $pin.version; publisher = 'WireGuard LLC'; scope = 'required'
    hashes = @(@{ alg = 'SHA-256'; content = $pin.dllSha256 })
    licenses = @(@{ license = @{ name = $licenseName; text = @{ contentType = 'text/plain'; encoding = 'base64'; content = [Convert]::ToBase64String($license) } } })
    externalReferences = @(@{ type = 'distribution'; url = $pin.archiveUrl })
    properties = @(@{ name = 'mobihop:installed-path'; value = 'wintun.dll' })
  })
  dependencies = @(@{ ref = 'mobihop-windows-installer'; dependsOn = @($componentRef) })
}
[IO.File]::WriteAllText((Join-Path $docs 'WINTUN-SBOM.cdx.json'), ($sbom | ConvertTo-Json -Depth 12), $utf8)
Write-Host "  bundled Wintun $($pin.version) $($pin.architecture): SHA256 verified ($archivePath)"
