<#
.SYNOPSIS
    Measure MobiHop desktop process tree memory (main process + WebView2 children).

.DESCRIPTION
    Collects WorkingSet64, PrivateMemorySize64, and WorkingSetPrivate (Task Manager
    "Memory" / private working set) for mhop-desktop.exe and all descendant processes
    (matched strictly by ParentProcessId chain). Optionally performs a window action
    (minimize / restore / close) on visible top-level windows owned by mhop-desktop.exe
    before sampling.

.EXAMPLE
    pwsh -File tools/measure-desktop-memory.ps1 -Label tray-only -Samples 3 -IntervalSec 5
    pwsh -File tools/measure-desktop-memory.ps1 -Label console-min -Action minimize -DelaySec 60 -Json
#>
[CmdletBinding()]
param(
    [string]$Label = 'sample',
    [int]$Samples = 3,
    [int]$IntervalSec = 5,
    [ValidateSet('none', 'minimize', 'restore', 'close')]
    [string]$Action = 'none',
    [int]$DelaySec = 0,
    [int]$TargetPid = 0,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $IsWindows) {
    throw 'This script only supports Windows.'
}

function Invoke-DesktopWindowAction {
    param(
        [Parameter(Mandatory)][int]$ProcessId,
        [Parameter(Mandatory)][string]$WindowAction
    )

    if (-not ('MhopWin32MemProbe' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class MhopWin32MemProbe {
    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    public static extern bool PostMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextLength(IntPtr hWnd);

    public const int SW_MINIMIZE = 6;
    public const int SW_RESTORE = 9;
    public const uint WM_CLOSE = 0x0010;

    public static List<IntPtr> FindVisibleTopWindows(uint targetPid) {
        var found = new List<IntPtr>();
        EnumWindows((hWnd, lParam) => {
            uint pid;
            GetWindowThreadProcessId(hWnd, out pid);
            if (pid == targetPid && IsWindowVisible(hWnd) && GetWindowTextLength(hWnd) > 0) {
                found.Add(hWnd);
            }
            return true;
        }, IntPtr.Zero);
        return found;
    }
}
'@
    }

    $windows = [MhopWin32MemProbe]::FindVisibleTopWindows([uint32]$ProcessId)
    $acted = 0
    foreach ($hwnd in $windows) {
        switch ($WindowAction) {
            'minimize' { [void][MhopWin32MemProbe]::ShowWindow($hwnd, [MhopWin32MemProbe]::SW_MINIMIZE); $acted++ }
            'restore'  { [void][MhopWin32MemProbe]::ShowWindow($hwnd, [MhopWin32MemProbe]::SW_RESTORE);  $acted++ }
            'close'    { [void][MhopWin32MemProbe]::PostMessage($hwnd, [MhopWin32MemProbe]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero); $acted++ }
        }
    }
    return $acted
}

function Get-DesktopTreeSnapshot {
    param([int]$RootPid)

    $allProcs = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,Name,CommandLine)
    $perfMap = @{}
    try {
        foreach ($row in (Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -Property IDProcess,WorkingSetPrivate)) {
            $perfMap[[int]$row.IDProcess] = [double]$row.WorkingSetPrivate
        }
    } catch {
        # Fallback: leave WorkingSetPrivate null if performance counters are unavailable.
    }

    $roots = if ($RootPid -gt 0) {
        @($allProcs | Where-Object { [int]$_.ProcessId -eq $RootPid })
    } else {
        @($allProcs | Where-Object { $_.Name -ieq 'mhop-desktop.exe' })
    }
    if ($roots.Count -eq 0) {
        return $null
    }

    $ids = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($r in $roots) { [void]$ids.Add([int]$r.ProcessId) }
    $changed = $true
    while ($changed) {
        $changed = $false
        foreach ($p in $allProcs) {
            $ppid = [int]$p.ParentProcessId
            $pidInt = [int]$p.ProcessId
            if ($ids.Contains($ppid) -and -not $ids.Contains($pidInt)) {
                [void]$ids.Add($pidInt)
                $changed = $true
            }
        }
    }

    $items = New-Object System.Collections.Generic.List[object]
    foreach ($p in $allProcs) {
        $pidInt = [int]$p.ProcessId
        if (-not $ids.Contains($pidInt)) { continue }

        $procObj = Get-Process -Id $pidInt -ErrorAction SilentlyContinue
        if ($null -eq $procObj) { continue }

        $cmd = if ($null -ne $p.CommandLine) { [string]$p.CommandLine } else { '' }
        $kind = if ($p.Name -ieq 'mhop-desktop.exe') {
            'main'
        } elseif ($cmd -match '--type=([^\s"]+)') {
            $matches[1]
        } elseif ($p.Name -ieq 'msedgewebview2.exe') {
            'browser'
        } else {
            'child'
        }

        $wsPrivateMb = if ($perfMap.ContainsKey($pidInt)) {
            [math]::Round($perfMap[$pidInt] / 1MB, 2)
        } else {
            $null
        }

        $items.Add([pscustomobject]@{
            name        = [string]$p.Name
            pid         = $pidInt
            ppid        = [int]$p.ParentProcessId
            type        = $kind
            ws_mb       = [math]::Round([double]$procObj.WorkingSet64 / 1MB, 2)
            private_mb  = [math]::Round([double]$procObj.PrivateMemorySize64 / 1MB, 2)
            ws_priv_mb  = $wsPrivateMb
        })
    }

    $wsSum = [math]::Round((($items | Measure-Object -Property ws_mb -Sum).Sum), 2)
    $privSum = [math]::Round((($items | Measure-Object -Property private_mb -Sum).Sum), 2)
    $wsPrivValues = @($items | Where-Object { $null -ne $_.ws_priv_mb })
    $wsPrivSum = if ($wsPrivValues.Count -gt 0) {
        [math]::Round((($wsPrivValues | Measure-Object -Property ws_priv_mb -Sum).Sum), 2)
    } else {
        $null
    }

    return [pscustomobject]@{
        timestamp  = (Get-Date).ToString('o')
        processes  = @($items | Sort-Object -Property type, pid)
        total_ws   = $wsSum
        total_priv = $privSum
        total_wsp  = $wsPrivSum
        count      = $items.Count
    }
}

$resolvedPid = $TargetPid
if ($resolvedPid -eq 0) {
    $first = Get-Process -Name 'mhop-desktop' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $first) {
        throw 'No running mhop-desktop.exe process found.'
    }
    $resolvedPid = [int]$first.Id
}

$actedCount = 0
if ($Action -ne 'none') {
    $actedCount = Invoke-DesktopWindowAction -ProcessId $resolvedPid -WindowAction $Action
}
if ($DelaySec -gt 0) {
    Start-Sleep -Seconds $DelaySec
}

$sampleList = New-Object System.Collections.Generic.List[object]
$totalSamples = [math]::Max(1, $Samples)
for ($i = 0; $i -lt $totalSamples; $i++) {
    if ($i -gt 0 -and $IntervalSec -gt 0) {
        Start-Sleep -Seconds $IntervalSec
    }
    $snap = Get-DesktopTreeSnapshot -RootPid $resolvedPid
    if ($null -eq $snap) {
        throw "Process $resolvedPid disappeared during sampling."
    }
    $sampleList.Add($snap)
}

$avgWs = [math]::Round((($sampleList | Measure-Object -Property total_ws -Average).Average), 2)
$avgPriv = [math]::Round((($sampleList | Measure-Object -Property total_priv -Average).Average), 2)
$wspSamples = @($sampleList | Where-Object { $null -ne $_.total_wsp })
$avgWsp = if ($wspSamples.Count -gt 0) {
    [math]::Round((($wspSamples | Measure-Object -Property total_wsp -Average).Average), 2)
} else {
    $null
}
$last = $sampleList[$sampleList.Count - 1]

$result = [pscustomobject]@{
    label        = $Label
    root_pid     = $resolvedPid
    action       = $Action
    windows_hit  = $actedCount
    samples      = $totalSamples
    avg_ws_mb    = $avgWs
    avg_priv_mb  = $avgPriv
    avg_wsp_mb   = $avgWsp
    last         = $last
}

if ($Json) {
    $result | ConvertTo-Json -Depth 6
} else {
    Write-Output "[$Label] pid=$resolvedPid action=$Action windows_hit=$actedCount samples=$totalSamples procs=$($last.count)"
    $last.processes | Format-Table -Property name,pid,type,ws_mb,private_mb,ws_priv_mb -AutoSize
    Write-Output ("LAST TOTAL : WS={0:N2} MB  Private={1:N2} MB  WSPrivate={2} MB" -f $last.total_ws, $last.total_priv, ($(if ($null -ne $last.total_wsp) { '{0:N2}' -f $last.total_wsp } else { 'N/A' })))
    Write-Output ("AVG({0})    : WS={1:N2} MB  Private={2:N2} MB  WSPrivate={3} MB" -f $totalSamples, $avgWs, $avgPriv, ($(if ($null -ne $avgWsp) { '{0:N2}' -f $avgWsp } else { 'N/A' })))
}
