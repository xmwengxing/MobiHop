# Render a plugin package manifest from the shared source manifest plus a
# per-platform fragment (plugins/<plugin>/plugin/platform/<os>.toml).
#
# Usage:
#   pwsh -NoProfile -File tools/render-plugin-manifest.ps1 `
#     -PluginRoot plugins/remote-desktop -Os linux -Out dist/mhop-plugin.toml
#
# Fragment format: top-level `key = value` lines (blank lines and `#` comments
# are ignored). Each fragment key must already exist at the top level of the
# source manifest; the source line is replaced in place. This matches
# tools/render-plugin-manifest.sh so both renderers produce identical bytes.
param(
    [Parameter(Mandatory = $true)]
    [string]$PluginRoot,

    [Parameter(Mandatory = $true)]
    [ValidateSet("windows", "linux", "macos")]
    [string]$Os,

    [Parameter(Mandatory = $true)]
    [string]$Out
)

$ErrorActionPreference = "Stop"

$basePath = Join-Path $PluginRoot "plugin/mhop-plugin.toml"
$fragmentPath = Join-Path $PluginRoot "plugin/platform/$Os.toml"
if (-not (Test-Path -LiteralPath $basePath)) {
    throw "render-plugin-manifest: missing source manifest: $basePath"
}
if (-not (Test-Path -LiteralPath $fragmentPath)) {
    throw "render-plugin-manifest: missing platform fragment: $fragmentPath"
}

$fragmentLines = [System.Collections.Generic.List[string]]::new()
$fragmentKeys = [System.Collections.Generic.List[string]]::new()
$fragmentMap = @{}
foreach ($raw in [System.IO.File]::ReadAllLines($fragmentPath)) {
    $line = $raw.Trim()
    if ($line -eq "" -or $line.StartsWith("#")) { continue }
    if ($line -notmatch '^([A-Za-z0-9_]+)[ \t]*=') {
        throw "render-plugin-manifest: invalid fragment line in ${fragmentPath}: $line"
    }
    $key = $Matches[1]
    if ($fragmentMap.ContainsKey($key)) {
        throw "render-plugin-manifest: duplicate fragment key $key in $fragmentPath"
    }
    $fragmentMap[$key] = $line
    $fragmentKeys.Add($key)
}
if ($fragmentKeys.Count -eq 0) {
    throw "render-plugin-manifest: fragment $fragmentPath has no keys"
}

$baseLines = [System.IO.File]::ReadAllLines($basePath)
$outLines = [System.Collections.Generic.List[string]]::new()
$replaced = @{}
$top = $true
foreach ($raw in $baseLines) {
    $line = $raw.TrimEnd("`r")
    if ($top -and $line.StartsWith("[")) { $top = $false }
    if ($top -and $line -match '^([A-Za-z0-9_]+)[ \t]*=') {
        $key = $Matches[1]
        if ($fragmentMap.ContainsKey($key)) {
            if ($replaced.ContainsKey($key)) {
                throw "render-plugin-manifest: duplicate top-level key $key in $basePath"
            }
            $outLines.Add($fragmentMap[$key])
            $replaced[$key] = $true
            continue
        }
    }
    $outLines.Add($line)
}
foreach ($key in $fragmentKeys) {
    if (-not $replaced.ContainsKey($key)) {
        throw "render-plugin-manifest: fragment key $key from $fragmentPath not found at top level of $basePath"
    }
}

$outDir = Split-Path -Parent $Out
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null
}
$content = ($outLines -join "`n") + "`n"
[System.IO.File]::WriteAllText($Out, $content, [System.Text.UTF8Encoding]::new($false))