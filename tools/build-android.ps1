<#
.SYNOPSIS
    MobiHop Android 安装包构建：交叉编译原生核心 → 放进 jniLibs → Gradle 打 APK。

.DESCRIPTION
    两步（都可单独跳过，便于排查）：

    1. `cargo build -p mhop-android --profile android-release --target <abi>`，用 NDK 的 clang 作
       linker 与 cc（ring 需要），产物 `libmhop_android.so` 复制到
       `android/app/src/main/jniLibs/<abi>/`（构建产物，不入库）。
    2. `gradle :app:assemble<Debug|Release>`。

    工具链从环境变量或本机常见位置自动发现；找不到时明确报错，不猜路径：

        ANDROID_HOME / ANDROID_SDK_ROOT       Android SDK
        ANDROID_NDK_HOME                      指定 NDK（默认取 $sdk\ndk 下最新）
        JAVA_HOME                             JDK 17（Gradle 与 AGP 8.5 的要求）
        gradle                                或 PATH 中的 gradle / 工程自带 gradlew.bat

    JDK 17 常见位置（按顺序尝试）：`$env:JAVA_HOME`、Android Studio 的 `jbr`、
    `%USERPROFILE%\Tools\android\jdk*`、`%USERPROFILE%\.jdks\*`。

.EXAMPLE
    pwsh -File tools/build-android.ps1                    # arm64-v8a + x86_64 的 debug APK
    pwsh -File tools/build-android.ps1 -Mode release       # 签名 release APK（需 android/keystore.properties 或 MHOP_KEYSTORE_*）
    pwsh -File tools/build-android.ps1 -Abi arm64 -SkipRust # 原生库已就绪时只跑 Gradle
    pwsh -File tools/build-android.ps1 -Offline            # 依赖已全部缓存时离线构建
#>
param(
    [ValidateSet('debug', 'release', 'both')]
    [string]$Mode = 'debug',
    [ValidateSet('all', 'arm64', 'x86_64')]
    [string]$Abi = 'all',
    [int]$ApiLevel = 26,
    [switch]$SkipRust,
    [switch]$SkipGradle,
    [switch]$Test,
    [switch]$Install,
    [switch]$Offline
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$androidDir = Join-Path $root 'android'
$repoName = 'mhop_android'

# 官方默认盲中继端点与优选清单验签公钥（唯一真源：tools/official-edge.json）。
# 非秘密；未配置时开源构建仍可成功，只是官方模式在 UI 中降级为不可用。
$officialEdgeFile = Join-Path $root 'tools\official-edge.json'
if (Test-Path -LiteralPath $officialEdgeFile) {
    $officialEdge = Get-Content -LiteralPath $officialEdgeFile -Raw | ConvertFrom-Json
    $edgeHost = [string]$env:MHOP_OFFICIAL_EDGE_HOST
    if ($edgeHost) { $env:MHOP_OFFICIAL_EDGE_URL = "wss://$edgeHost" } else { $env:MHOP_OFFICIAL_EDGE_URL = [string]$officialEdge.url }
    $env:MHOP_OFFICIAL_EDGE_PUBKEY = [string]$officialEdge.pubkey
    Write-Host "== official edge: $($env:MHOP_OFFICIAL_EDGE_URL)"
}

function Fail([string]$message) {
    Write-Host "FAILED: $message" -ForegroundColor Red
    exit 1
}

function Find-Jdk {
    # 候选目录（含下一层版本目录，覆盖 jdk17\jdk-17.x 与 .jdks\temurin-17.x 两种布局）。
    $candidates = New-Object System.Collections.Generic.List[string]
    $roots = New-Object System.Collections.Generic.List[string]
    if ($env:JAVA_HOME) { $roots.Add($env:JAVA_HOME) }
    $roots.Add((Join-Path $env:LOCALAPPDATA 'Programs\Android Studio\jbr'))
    $roots.Add('C:\Program Files\Android\Android Studio\jbr')
    $roots.Add('C:\Program Files\Eclipse Adoptium')
    foreach ($name in @('Tools\android', '.jdks', 'scoop\apps')) {
        $base = Join-Path $env:USERPROFILE $name
        if (Test-Path $base) { $roots.Add($base) }
    }
    foreach ($root in $roots) {
        $candidates.Add($root)
        Get-ChildItem -Path $root -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            $candidates.Add($_.FullName)
            # 两层：`Tools\android\jdk17\jdk-17.x`、`.jdks\temurin-17.x` 这类布局。
            Get-ChildItem -Path $_.FullName -Directory -ErrorAction SilentlyContinue |
                ForEach-Object { $candidates.Add($_.FullName) }
        }
    }
    foreach ($candidate in $candidates) {
        if (Test-Path (Join-Path $candidate 'bin\java.exe')) {
            return $candidate
        }
    }
    return $null
}

function Find-Gradle {
    # 优先本机已装的发行版：wrapper 首次运行必须下载 distribution，在受限网络下会直接卡死。
    $command = Get-Command gradle -ErrorAction SilentlyContinue
    if ($command) { return $command.Source }
    $local = Get-ChildItem -Path (Join-Path $env:USERPROFILE 'Tools\android\gradle-*') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1
    if ($local) {
        $bat = Join-Path $local.FullName 'bin\gradle.bat'
        if (Test-Path $bat) { return $bat }
    }
    $wrapper = Join-Path $androidDir 'gradlew.bat'
    if (Test-Path $wrapper) { return $wrapper }
    return $null
}

# ---- Android SDK / NDK ----
$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
if (-not $sdk) { $sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk' }
if (-not (Test-Path $sdk)) { Fail "未找到 Android SDK（设 ANDROID_HOME，或安装到 $sdk）" }

$ndk = $env:ANDROID_NDK_HOME
if (-not $ndk) {
    $ndk = Get-ChildItem -Path (Join-Path $sdk 'ndk') -Directory -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending |
        Select-Object -First 1 |
        ForEach-Object { $_.FullName }
}
if (-not $ndk -or -not (Test-Path $ndk)) { Fail "未找到 NDK（设 ANDROID_NDK_HOME，或用 sdkmanager 安装）" }

$hostTag = if ($IsWindows -or $env:OS -eq 'Windows_NT') { 'windows-x86_64' } elseif ($IsMacOS) { 'darwin-x86_64' } else { 'linux-x86_64' }
$ndkBin = Join-Path $ndk "toolchains\llvm\prebuilt\$hostTag\bin"
if (-not (Test-Path $ndkBin)) { Fail "NDK 工具链缺失：$ndkBin" }

$jdk = Find-Jdk
if (-not $jdk) {
    Fail '未找到 JDK 17：设 JAVA_HOME（Android Studio 自带 jbr 亦可）'
}
$env:JAVA_HOME = $jdk
$env:PATH = (Join-Path $jdk 'bin') + [IO.Path]::PathSeparator + $env:PATH
$env:ANDROID_HOME = $sdk
$env:ANDROID_SDK_ROOT = $sdk
$env:ANDROID_NDK_HOME = $ndk

Write-Host "SDK : $sdk"
Write-Host "NDK : $ndk"
Write-Host "JDK : $jdk"

# ---- 1. 原生库 ----
$targets = @{
    arm64  = @{ Rust = 'aarch64-linux-android'; Clang = 'aarch64-linux-android'; Abi = 'arm64-v8a' }
    x86_64 = @{ Rust = 'x86_64-linux-android'; Clang = 'x86_64-linux-android'; Abi = 'x86_64' }
}
$selected = if ($Abi -eq 'all') { @('arm64', 'x86_64') } else { @($Abi) }

if (-not $SkipRust) {
    $installed = & rustup target list --installed 2>$null
    foreach ($key in $selected) {
        $rustTarget = $targets[$key].Rust
        if ($installed -notcontains $rustTarget) {
            Write-Host "安装 rust target $rustTarget"
            & rustup target add $rustTarget
            if ($LASTEXITCODE -ne 0) { Fail "rustup target add $rustTarget 失败" }
        }
    }

    Push-Location $root
    try {
        foreach ($key in $selected) {
            $entry = $targets[$key]
            $clang = Join-Path $ndkBin ("{0}{1}-clang.cmd" -f $entry.Clang, $ApiLevel)
            if (-not (Test-Path $clang)) { Fail "NDK clang 缺失：$clang" }
            $ar = Join-Path $ndkBin 'llvm-ar.exe'
            $triple = $entry.Rust
            $envName = $triple.Replace('-', '_')
            Set-Item -Path "env:CC_$envName" -Value $clang
            Set-Item -Path "env:AR_$envName" -Value $ar
            $upper = $triple.Replace('-', '_').ToUpper()
            Set-Item -Path "env:CARGO_TARGET_${upper}_LINKER" -Value $clang
            Set-Item -Path "env:RANLIB_$envName" -Value (Join-Path $ndkBin 'llvm-ranlib.exe')

            Write-Host ""
            Write-Host "=== cargo build -j 2 -p mhop-android --profile android-release --target $triple ===" -ForegroundColor Cyan
            & cargo build -j 2 -p mhop-android --profile android-release --target $triple
            if ($LASTEXITCODE -ne 0) { Fail "cargo build ($triple) 失败" }

            $so = Join-Path $root "target\$triple\android-release\lib$repoName.so"
            if (-not (Test-Path $so)) { Fail "未找到原生库：$so" }
            $destDir = Join-Path $androidDir "app\src\main\jniLibs\$($entry.Abi)"
            New-Item -ItemType Directory -Force -Path $destDir | Out-Null
            Copy-Item -Force $so (Join-Path $destDir "lib$repoName.so")
            $size = [math]::Round((Get-Item $so).Length / 1MB, 2)
            Write-Host ("原生库 {0} -> {1}（{2} MB）" -f $triple, $entry.Abi, $size)
        }
    }
    finally {
        Pop-Location
    }
}
else {
    Write-Host 'SKIP: -SkipRust（使用现有 jniLibs）'
}

# 清理未选中的旧 ABI 缓存，避免单 ABI 构建（含 -SkipRust 复用 jniLibs）误打入陈旧 .so。
$selectedAbiNames = $selected | ForEach-Object { $targets[$_].Abi }
$jniRoot = Join-Path $androidDir 'app\src\main\jniLibs'
Get-ChildItem -Path $jniRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    if ($selectedAbiNames -notcontains $_.Name) {
        Remove-Item -Recurse -Force $_.FullName
        Write-Host "已清理未选中 ABI 缓存：$($_.Name)" -ForegroundColor DarkGray
    }
}

if ($SkipGradle) {
    Write-Host 'SKIP: -SkipGradle'
    exit 0
}

# ---- 2. APK ----
$gradle = Find-Gradle
if (-not $gradle) { Fail '未找到 gradle：装 Gradle 8.9、把 gradle 放 PATH，或生成 wrapper' }

$cargoToml = Get-Content -Raw (Join-Path $root 'Cargo.toml')
if ($cargoToml -notmatch '(?ms)\[workspace\.package\].*?^version\s*=\s*"(\d+)\.(\d+)\.(\d+)([^"]*)"') {
    Fail '无法从 Cargo.toml 解析 [workspace.package].version'
}
$verMajor = [int]$Matches[1]
$verMinor = [int]$Matches[2]
$verPatch = [int]$Matches[3]
# 预发布后缀（如 `-beta.3`）原样保留在 versionName 中，versionCode 仍只由数字段计算。
$verSuffix = $Matches[4]
$versionName = "$verMajor.$verMinor.$verPatch$verSuffix"
$versionCode = $verMajor * 10000 + $verMinor * 100 + $verPatch
Write-Host "Version: $versionName (versionCode=$versionCode)" -ForegroundColor DarkGray

$tasks = @()
if ($Test) {
    $tasks += ':core-native:testDebugUnitTest'
    $tasks += ':core-api:test'
    $tasks += ':app:testDebugUnitTest'
    $tasks += ':app:lintDebug'
}
if ($Mode -eq 'debug' -or $Mode -eq 'both') { $tasks += ':app:assembleDebug' }
if ($Mode -eq 'release' -or $Mode -eq 'both') {
    $keystoreProps = Join-Path $androidDir 'keystore.properties'
    $hasEnvSigning = $env:MHOP_KEYSTORE_PATH -and $env:MHOP_KEYSTORE_PASSWORD -and $env:MHOP_KEY_ALIAS -and $env:MHOP_KEY_PASSWORD
    if (-not (Test-Path $keystoreProps) -and -not $hasEnvSigning) {
        Fail '缺少 release 签名配置：请创建 android/keystore.properties（不入库）或设置 MHOP_KEYSTORE_* 环境变量'
    }
    $tasks += ':app:assembleRelease'
}

$gradleArgs = @('--project-dir', $androidDir, "-PmhopVersionName=$versionName", "-PmhopVersionCode=$versionCode") + $tasks
if ($Offline) { $gradleArgs += '--offline' }

Write-Host ""
Write-Host "=== $gradle $($gradleArgs -join ' ') ===" -ForegroundColor Cyan
& $gradle @gradleArgs
if ($LASTEXITCODE -ne 0) { Fail "Gradle 构建失败（exit=$LASTEXITCODE）" }

$apks = Get-ChildItem -Path (Join-Path $androidDir 'app\build\outputs\apk') -Recurse -Filter *.apk -ErrorAction SilentlyContinue |
    Sort-Object LastWriteTime -Descending
Write-Host ""
Write-Host '=== 产物 ===' -ForegroundColor Cyan
foreach ($apk in $apks) {
    Write-Host ("{0}  {1} MB  {2:yyyy-MM-dd HH:mm}" -f $apk.FullName, [math]::Round($apk.Length / 1MB, 2), $apk.LastWriteTime)
}
if (@($apks).Count -eq 0) { Fail '没有生成 APK 文件' }

if ($Install) {
    $adb = Join-Path $sdk 'platform-tools\adb.exe'
    if (-not (Test-Path $adb)) {
        $cmd = Get-Command adb -ErrorAction SilentlyContinue
        if ($cmd) { $adb = $cmd.Source } else { Fail '未找到 adb' }
    }
    $targetApk = $apks | Where-Object { $_.Name -like '*debug*' } | Select-Object -First 1
    if (-not $targetApk) { $targetApk = $apks | Select-Object -First 1 }
    Write-Host ""
    Write-Host "=== 安装并启动 $($targetApk.Name) ===" -ForegroundColor Cyan
    & $adb install -r $targetApk.FullName
    if ($LASTEXITCODE -ne 0) { Fail 'adb install 失败' }
    & $adb shell am start -n 'com.mobihop.android/.MainActivity'
    if ($LASTEXITCODE -ne 0) { Fail 'adb 启动 MainActivity 失败' }
}
Write-Host ""
Write-Host '安装到设备：adb install -r <apk>' -ForegroundColor DarkGray
