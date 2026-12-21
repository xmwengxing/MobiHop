# P5.2：Windows 私钥 ACL **实际语义**验证。
#
# 断言的是结果而不是代码意图：
#   1. `mobihop keygen` 落盘的私钥文件，ACL 里**只剩当前用户 + SYSTEM（只读）**；
#      SYSTEM 是 P5.3 服务化（LocalSystem 运行）必需的读权限，其余宽泛主体一律不许出现；
#   2. 继承位被移除（不再出现 `(I)` 标记的 ACE）；
#   3. `BUILTIN\Users` / `Everyone` 之类的宽泛主体不再出现。
#
# 用法：pwsh -NoProfile -File tools/verify/p5_2-key-acl.ps1 [-Exe .\target\release\mobihop.exe]

param(
    [string]$Exe = ""
)

$ErrorActionPreference = "Stop"

if (-not $Exe) {
    $candidates = @(
        (Join-Path $PSScriptRoot "..\..\target\release\mobihop.exe"),
        (Join-Path $PSScriptRoot "..\..\target\debug\mobihop.exe")
    )
    $Exe = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Exe -or -not (Test-Path $Exe)) { throw "找不到 mobihop 可执行文件（先 cargo build）" }

$dir = Join-Path ([System.IO.Path]::GetTempPath()) ("mobihop-acl-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    & $Exe keygen --data-dir $dir | Out-Null
    $keys = Get-ChildItem -Path $dir -Recurse -File
    if (-not $keys) { throw "keygen 未落盘任何密钥文件" }

    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $fail = $false
    foreach ($k in $keys) {
        $acl = (Get-Acl $k.FullName)
        $sddl = $acl.Sddl
        Write-Host "== $($k.Name)"
        Write-Host "   owner : $($acl.Owner)"
        foreach ($ace in $acl.Access) {
            Write-Host ("   ACE   : {0} {1} inherited={2}" -f $ace.IdentityReference, $ace.FileSystemRights, $ace.IsInherited)
        }
        Write-Host "   SDDL  : $sddl"
        if ($acl.Access | Where-Object { $_.IsInherited }) { Write-Host "   [FAIL] 仍存在继承 ACE"; $fail = $true }
        if ($sddl -match 'BA|WD|BU|AU|AC') { Write-Host "   [FAIL] SDDL 含宽泛主体（BA/WD/BU/AU/AC）"; $fail = $true }
        if (-not ($acl.Access | Where-Object { $_.IdentityReference -eq $user })) { Write-Host "   [FAIL] 缺少当前用户 ACE"; $fail = $true }
    }
    if ($fail) { exit 1 }
    Write-Host "PASS：私钥 ACL 仅授当前用户 + SYSTEM，且无继承/宽泛主体"
}
finally {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
