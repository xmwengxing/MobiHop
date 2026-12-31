//! M8：安装包生成（Windows NSIS / Linux deb / AppImage 的元数据与脚本模板）。
//!
//! 设计取舍（**如实记录**）：
//! - 真正的二进制打包依赖平台工具链（Windows: NSIS `makensis`；Linux: `dpkg-deb` /
//!   `appimagetool`）。本 crate 提供**可测试的打包规格生成器**：
//!   生成 NSIS 脚本、deb 的 `control`/`postinst`/`prerm`、AppImage AppDir 布局，
//!   并把产物交给平台工具链执行。规格本身有单元测试覆盖。
//! - 这样做的收益：打包逻辑（路径、安装/卸载脚本、配置目录、服务注册）**可测试且跨平台**，
//!   平台工具只负责最后的封装。
//! - 产物：`dist/bundle/`；SBOM 由 `tools/gen-sbom.sh` 生成。

use std::collections::BTreeMap;
use std::path::PathBuf;

/// 打包目标平台。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Windows,
    Linux,
}

impl Target {
    /// 当前主机平台。
    pub fn host() -> Self {
        if cfg!(target_os = "windows") {
            Target::Windows
        } else {
            Target::Linux
        }
    }

    /// 平台名（用于文件名）。
    pub fn name(self) -> &'static str {
        match self {
            Target::Windows => "windows",
            Target::Linux => "linux",
        }
    }
}

/// Phase E：签名升级清单与健康检查回滚。
pub mod update;

/// Windows 安装包目标架构。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowsArch {
    Amd64,
    Arm64,
}

impl WindowsArch {
    /// 接受 `amd64` / `x64` / `arm64`（大小写不敏感）。
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "amd64" | "x64" | "x86_64" => Some(Self::Amd64),
            "arm64" | "aarch64" => Some(Self::Arm64),
            _ => None,
        }
    }

    /// 用于文件名与 Wintun 固定清单的规范架构名。
    pub fn label(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    /// 产物文件名中的架构后缀（AMD64 保持既有文件名兼容）。
    pub fn artifact_suffix(self) -> &'static str {
        match self {
            Self::Amd64 => "",
            Self::Arm64 => "-arm64",
        }
    }

    /// Windows 环境变量 `PROCESSOR_ARCHITECTURE` 的取值。
    pub fn env_arch(self) -> &'static str {
        match self {
            Self::Amd64 => "AMD64",
            Self::Arm64 => "ARM64",
        }
    }

    /// PE 头里的 Machine 字段。
    pub fn pe_machine(self) -> u16 {
        match self {
            Self::Amd64 => 0x8664,
            Self::Arm64 => 0xaa64,
        }
    }
}

/// 打包规格。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleSpec {
    /// 产品名。
    pub product: String,
    /// 版本号。
    pub version: String,
    /// 目标平台。
    pub target: Target,
    /// Windows 目标架构（AMD64 / ARM64）；Linux/macOS 构建忽略该字段。
    pub windows_arch: WindowsArch,
    /// 主可执行文件名（与 CLI 的 `[[bin]] name = "mobihop"` 严格一致）。
    ///
    /// ADR-0008 裁决：守护进程沿用 `mobihop up`，不再使用 `mobihopd` 别名。
    /// 安装包、systemd 单元与卸载逻辑全部引用同一名字，避免「装了却跑不起来」。
    pub binary_name: String,
    /// 附带的可执行文件（相对名 → 源路径）。
    pub extra_binaries: BTreeMap<String, PathBuf>,
    /// 需要随包分发的数据文件（相对名 → 源路径）。
    pub extra_files: BTreeMap<String, PathBuf>,
    /// 需要随包分发的内置插件目录（相对安装目录的子目录名，例如 `plugins-bundled`）。
    ///
    /// NSIS 生成 `SetOutPath "$INSTDIR\<dir>"` + `File /r`；卸载时递归删除。
    /// 目录内容由 `tools/stage-bundled-plugins.ps1` 生成（catalog.json + 平台包）。
    pub bundled_dir: Option<String>,
    /// 默认配置文件内容。
    pub default_config: String,
    /// 安装后的配置目录（Windows: `%ProgramData%`；Linux: `/etc/mobihop`）。
    pub config_dir: String,
    /// 安装后的数据目录。
    pub data_dir: String,
    /// 是否注册为系统服务。
    pub register_service: bool,
    /// 可选的桌面托盘客户端 exe 名（相对安装目录）。
    ///
    /// 当给出时，Windows 安装包会同时附带它，并在完成页启动它（而不是守护进程）。
    /// 桌面端提供托盘 + WebView GUI，连接本机守护进程的 127.0.0.1:19900 API。
    /// 守护进程仍随包安装并注册为服务，二者共同构成完整的「客户端」。
    pub desktop_binary: Option<String>,
    /// deb `Depends` 中除 `libc6 (>= …)` 之外的附加依赖（桌面端运行库等）。
    pub extra_depends: Vec<String>,
    /// deb `Recommends`（内置插件的可选运行库；缺失不影响安装）。
    pub extra_recommends: Vec<String>,
    /// 覆盖 deb `Depends` 的 `libc6 (>= …)` 下限（由打包脚本按二进制实测符号回填）。
    pub libc_floor: Option<String>,
}

impl BundleSpec {
    /// 构造规格。
    pub fn new(product: impl Into<String>, version: impl Into<String>, target: Target) -> Self {
        let data_dir = default_data_dir(target);
        Self {
            product: product.into(),
            version: version.into(),
            target,
            windows_arch: WindowsArch::Amd64,
            binary_name: "mobihop".into(),
            extra_binaries: BTreeMap::new(),
            extra_files: BTreeMap::new(),
            bundled_dir: None,
            // 显式写入平台数据目录（空串会把密钥写进当前工作目录）。
            default_config: default_config_for(&data_dir),
            config_dir: default_config_dir(target),
            data_dir,
            register_service: true,
            desktop_binary: None,
            extra_depends: Vec::new(),
            extra_recommends: Vec::new(),
            libc_floor: None,
        }
    }

    /// 产物文件名（不含扩展名）。
    pub fn artifact_stem(&self) -> String {
        let arch_suffix = match self.target {
            Target::Windows => self.windows_arch.artifact_suffix(),
            Target::Linux => "",
        };
        format!(
            "{}-{}-{}{}",
            self.product,
            self.version,
            self.target.name(),
            arch_suffix
        )
    }
}

/// Windows 默认配置目录。
pub fn default_config_dir(target: Target) -> String {
    match target {
        Target::Windows => r"C:\ProgramData\MobiHop".into(),
        Target::Linux => "/etc/mobihop".into(),
    }
}

/// 默认数据目录。
pub fn default_data_dir(target: Target) -> String {
    match target {
        Target::Windows => r"C:\ProgramData\MobiHop\data".into(),
        Target::Linux => "/var/lib/mobihop".into(),
    }
}

/// 默认配置文件内容（守护进程/服务器部署：本地控制 API 默认关闭）。
///
/// `data_dir` 必须显式给出：空字符串会绕过 serde 的默认值，把密钥写进**当前工作
/// 目录**（实测把 identity.key 落在仓库根）；这里按平台填入安装数据目录。
pub fn default_config_for(data_dir: &str) -> String {
    // Windows 路径含反斜杠：TOML 基本字符串里 `\P` 是非法转义，必须用**字面量单引号**
    // （`'C:\ProgramData\...'` 不做转义解析）。Linux 路径无反斜杠，两种写法都安全。
    let data_literal = toml_literal(data_dir);
    format!(
        r#"# MobiHop 节点配置
# 首次安装保持**未入网**：network_name / psk 留空，节点只提供本地控制 API。
# 启动时仍会创建一个空 TUN 占位，但**不下发下面的 virtual_ipv4 / 路由**；
# 由控制台引导「创建网络」或「加入网络」后写入这两项并重启（运行态由面板控制）。
network_name = ""
psk = ""
listen = "0.0.0.0:52018"
# 默认开启 TCP 直连回退（与 UDP 同端口）；留空/删除地址并设 tcp_listen_enabled = false 可关闭。
tcp_listen = "0.0.0.0:52018"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop0"
data_dir = {data_literal}

# M8：本地控制 API（嵌入式 Web 控制台）。默认**不启用**；
# 需要时取消注释并确认只监听回环地址。
# local_api_listen = "127.0.0.1:19900"

# M7：控制面（不配置则保持去中心化 PSK 入网）。
# control_endpoint = "https://control.example.com:19900"
"#
    )
}

/// 把路径写成 TOML 字面量单引号字符串（不解析转义，适合 Windows 反斜杠路径）。
fn toml_literal(value: &str) -> String {
    if value.contains('\'') {
        // 极少数情况：路径含单引号，退回基本字符串并转义反斜杠。
        format!("\"{}\"", value.replace('\\', "\\\\"))
    } else {
        format!("'{value}'")
    }
}

/// 默认配置（**桌面客户端**部署：本地控制 API 启用，托盘/控制台需要）。
///
/// 桌面托盘客户端连接 `127.0.0.1:19900`，因此该变体显式开启 `local_api_listen`
/// 且只监听回环（不暴露到局域网）。其余占位项与 `default_config_for` 相同。
pub fn default_client_config_for(data_dir: &str) -> String {
    let data_literal = toml_literal(data_dir);
    format!(
        r#"# MobiHop 节点配置（桌面客户端）
# 首次安装保持**未入网**：network_name / psk 留空，节点只提供本地控制 API。
# 启动时仍会创建一个空 TUN 占位，但**不下发下面的 virtual_ipv4 / 路由**；
# 由控制台引导「创建网络」或「加入网络」后写入这两项并重启（运行态由面板控制）。
network_name = ""
psk = ""
listen = "0.0.0.0:52018"
# 默认开启 TCP 直连回退（与 UDP 同端口）；留空/删除地址并设 tcp_listen_enabled = false 可关闭。
tcp_listen = "0.0.0.0:52018"
virtual_ipv4 = "10.77.0.1/24"
interface_name = "mobihop0"
data_dir = {data_literal}

# 桌面托盘 / Web 控制台需要本地控制 API（仅回环，不暴露到局域网）。
local_api_listen = "127.0.0.1:19900"

# M7：控制面（不配置则保持去中心化 PSK 入网）。
# control_endpoint = "https://control.example.com:19900"
"#
    )
}

/// 兼容旧调用（无数据目录上下文；仅供测试与预览）。
pub fn default_config() -> String {
    default_config_for("")
}

/// 兼容旧调用（无数据目录上下文）。
pub fn default_client_config() -> String {
    default_client_config_for("")
}

/// 安装前置检查：结束正在运行的托盘/服务进程，并检查端口占用。
///
/// 为什么必须有这一段（真机踩过的坑）：
/// 1. Windows 不允许覆盖正在运行的 exe —— 旧版托盘开着时 `File` 直接报
///    `Error opening file for writing`，用户只看到一句看不懂的错误就退出；
/// 2. 就算托盘退出了，系统服务（或被手工启动的 `mobihop.exe`）仍占着
///    TCP 19900 / UDP 52018（升级保留的旧配置另检 40000/51820），
///    安装完成后健康检查失败，看起来还是「装坏了」；
/// 3. 端口也可能是**别的程序**占着（比如另一个 VPN 客户端），这时不能替用户杀，
///    必须明确告诉他是谁占的、要不要继续。
///
/// 结果：先检测，再让用户确认（明确说明会断开现有隧道），然后强制结束并轮询等待；
/// 端口若是自己残留就按 PID 杀掉，若是别人的程序就弹出「谁占着、要不要继续」。
fn nsis_architecture_guard(arch: WindowsArch) -> String {
    let expected = arch.env_arch();
    let mismatch_message = match arch {
        WindowsArch::Amd64 => {
            "This installer is for 64-bit x86 (AMD64) Windows. Download the ARM64 installer for ARM64 Windows."
        }
        WindowsArch::Arm64 => {
            "This installer is for ARM64 Windows. Download the AMD64 installer for 64-bit x86 Windows."
        }
    };
    format!(
        r#"; Refuse installing a package built for a different CPU architecture.
Function MobiHopCheckArchitecture
  ReadEnvStr $R0 "PROCESSOR_ARCHITEW6432"
  StrCmp $R0 "" mh_arch_native
  Goto mh_arch_check
mh_arch_native:
  ReadEnvStr $R0 "PROCESSOR_ARCHITECTURE"
mh_arch_check:
  StrCmp $R0 "{expected}" mh_arch_ok
  MessageBox MB_ICONSTOP|MB_OK "{mismatch_message}" /SD IDOK
  Abort
mh_arch_ok:
FunctionEnd
"#,
        expected = expected,
        mismatch_message = mismatch_message,
    )
}

fn nsis_preflight(binary: &str, desktop: &str) -> String {
    let script = nsis_port_check_script();
    let maintenance = nsis_embed_ps_file(
        "$PLUGINSDIR\\mh-maintenance.ps1",
        nsis_maintenance_ps_source(),
    );
    format!(
        r#"; ---- Running-instance / port preflight (see nsis_preflight in the generator) ----
Var MhPortConflict

Function .onInit
  Call MobiHopCheckArchitecture
  StrCpy $MhPortConflict ""
  ; Keep the user's previous install directory on upgrade/reinstall. InstallDirRegKey
  ; already adopts InstallLocation when present; installers before 0.2.0 only recorded
  ; UninstallString, so derive the folder from it as a legacy fallback (strip optional
  ; surrounding quotes, take the parent directory, adopt only when it still exists).
  ReadRegStr $R8 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "InstallLocation"
  ${{If}} $R8 == ""
    ReadRegStr $R8 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "UninstallString"
    ${{If}} $R8 != ""
      StrCpy $R7 $R8 1
      ${{If}} $R7 == '"'
        StrCpy $R8 $R8 -1 1
      ${{EndIf}}
      ${{GetParent}} $R8 $R8
    ${{EndIf}}
  ${{EndIf}}
  ${{If}} $R8 != ""
  ${{AndIf}} ${{FileExists}} "$R8\*.*"
    StrCpy $INSTDIR $R8
    DetailPrint "Using the previous install directory: $R8"
  ${{EndIf}}
  ReadRegStr $R9 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "DisplayVersion"
  StrCmp $R9 "" mh_init_done
  StrCmp $R9 "${{VERSION}}" mh_init_done
    MessageBox MB_ICONINFORMATION|MB_OK "MobiHop $R9 is already installed. Setup will upgrade it to ${{VERSION}}.$\r$\n$\r$\nYour configuration and node identity in %PROGRAMDATA%\MobiHop are kept; the tray client and the node service are restarted.$\r$\nInstall directory: $INSTDIR" /SD IDOK
  mh_init_done:
FunctionEnd

; The maintenance script stops the service via SCM (graceful wait, then force-kill),
; disables failure recovery so SCM cannot respawn the old binary, and verifies that
; the installed files (especially wintun.dll) are really writable before NSIS copies.
Function MobiHopPrepareInstall
  InitPluginsDir
  IfFileExists "$PLUGINSDIR\mh-maintenance.ps1" mh_maint_ready
{maintenance}
  mh_maint_ready:
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq {binary}" /NH | "$SYSDIR\find.exe" /I "{binary}" >NUL"'
  Pop $R5
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq {desktop}" /NH | "$SYSDIR\find.exe" /I "{desktop}" >NUL"'
  Pop $R6
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq mobihop-rd-host.exe" /NH | "$SYSDIR\find.exe" /I "mobihop-rd-host.exe" >NUL"'
  Pop $R7
  Pop $1
  StrCmp $R5 "0" mh_running
  StrCmp $R6 "0" mh_running
  StrCmp $R7 "0" mh_running
  Goto mh_stop_service
  mh_running:
    DetailPrint "MobiHop is running: asking the user before closing it."
    MessageBox MB_ICONEXCLAMATION|MB_YESNO "MobiHop is already running.$\r$\n$\r$\nSetup must close the tray client and the node service before it can replace their files. Any active tunnel disconnects and unfinished transfers are lost; the app starts again when Setup finishes.$\r$\n$\r$\nClose MobiHop now and continue?" /SD IDYES IDYES mh_stop_service
    DetailPrint "Installation cancelled: MobiHop is still running."
    Abort
  mh_stop_service:
    DetailPrint "Stopping MobiHop service and closing its processes..."
    nsExec::ExecToStack /TIMEOUT=70000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\mh-maintenance.ps1" -Mode install -InstallDir "$INSTDIR"'
    Pop $R8
    Pop $R7
    StrCmp $R8 "0" mh_stopped
      DetailPrint "Could not stop MobiHop or release its files (result: $R8): $R7"
      SetErrorLevel 1
      MessageBox MB_ICONSTOP|MB_OK "Setup could not stop the MobiHop service or release its files (result: $R8).$\r$\n$R7$\r$\n$\r$\nClose MobiHop from Task Manager or restart Windows, then run Setup again." /SD IDOK
      Abort
  mh_stopped:
    DetailPrint "MobiHop stopped and its files are writable."
  IfFileExists "$PLUGINSDIR\mh-port-check.ps1" mh_ps_ready
{script}
  mh_ps_ready:
    nsExec::ExecToStack /TIMEOUT=20000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\mh-port-check.ps1"'
    Pop $R8
    Pop $R7
    StrCmp $R8 "0" mh_ports_parsed mh_ports_skipped
  mh_ports_parsed:
    StrCpy $R6 $R7 3
    StrCmp $R6 "OWN" mh_ports_own mh_ports_foreign_check
  mh_ports_own:
    StrCpy $R6 $R7 "" 4
    DetailPrint "Killing leftover MobiHop process $R6 that still holds a needed port..."
    nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\taskkill.exe" /F /PID $R6'
    Pop $0
    Pop $1
    Sleep 1500
    Goto mh_ports_skipped
  mh_ports_foreign_check:
    StrCpy $R6 $R7 7
    StrCmp $R6 "FOREIGN" mh_ports_foreign mh_ports_skipped
  mh_ports_foreign:
    StrCpy $MhPortConflict $R7 "" 8
    MessageBox MB_ICONEXCLAMATION|MB_OKCANCEL "$MhPortConflict$\r$\n$\r$\nMobiHop needs TCP 19900 (local console) and UDP 52018 (tunnel). Setup can copy the files, but the console and the tunnel will not start until that port is free.$\r$\n$\r$\nContinue anyway (for example if you plan to change the ports)?" /SD IDCANCEL IDOK mh_ports_skipped
    DetailPrint "Installation cancelled: a required port is in use."
    Abort
  mh_ports_skipped:
    DetailPrint "Port check finished."
FunctionEnd

; Uninstall counterpart: ask before closing a running tray/node; the PowerShell
; maintenance script (run from the Uninstall section) actually stops the service,
; removes it, and deletes the install directory with verification.
Function un.MobiHopPrepareUninstall
  InitPluginsDir
  IfFileExists "$PLUGINSDIR\mh-maintenance.ps1" mh_un_maint_ready
{maintenance}
  mh_un_maint_ready:
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq {binary}" /NH | "$SYSDIR\find.exe" /I "{binary}" >NUL"'
  Pop $R5
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq {desktop}" /NH | "$SYSDIR\find.exe" /I "{desktop}" >NUL"'
  Pop $R6
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq mobihop-rd-host.exe" /NH | "$SYSDIR\find.exe" /I "mobihop-rd-host.exe" >NUL"'
  Pop $R7
  Pop $1
  StrCmp $R5 "0" mh_un_running
  StrCmp $R6 "0" mh_un_running
  StrCmp $R7 "0" mh_un_running
  Goto mh_un_done
  mh_un_running:
    DetailPrint "MobiHop is running: asking the user before closing it for removal."
    MessageBox MB_ICONEXCLAMATION|MB_YESNO "MobiHop is still running.$\r$\n$\r$\nUninstall must close the tray client and the node service to remove their files, so any active tunnel disconnects now.$\r$\n$\r$\nClose MobiHop and continue uninstalling?" /SD IDYES IDYES mh_un_stop
    DetailPrint "Uninstall cancelled: MobiHop is still running."
    Abort
  mh_un_stop:
    DetailPrint "Uninstall confirmed while MobiHop is running."
  mh_un_done:
    DetailPrint "Running-instance check finished."
FunctionEnd
"#,
        binary = binary,
        desktop = desktop,
        script = script,
        maintenance = maintenance,
    )
}

/// 端口检查用的 PowerShell 脚本（写成文件再执行，避免超长命令行的引号地狱）。
///
/// 输出约定（前端不需要知道，只有安装脚本解析）：
/// - `FREE`            —— 两个端口都没被占；
/// - `OWN|<pid>`       —— 被残留的 MobiHop 进程占着（按 PID 杀掉即可）；
/// - `FOREIGN|<说明>`  —— 被**别的程序**占着（不能替用户杀，必须提示）。
///
/// 注意：PowerShell 源码里不能出现单引号（NSIS 用单引号包裹 `FileWrite`），
/// 且 NSIS 会把 `$` 当变量前缀，所以这里把 `$` 全部转义成 `$$`。
/// 安装/卸载共用的 PowerShell 维护脚本源码（全 ASCII、不含单引号）。
///
/// - `-Mode install`：停止服务（先禁用恢复策略避免 SCM 重新拉起）、结束残留进程、
///   等待 `wintun.dll` / 主程序文件真正可写；失败返回非 0，安装器据此报出明确原因，
///   而不是 NSIS 原生的 `Error opening file for writing`。
/// - `-Mode uninstall`：停止服务、删除服务、等待并删除整个安装目录，删除失败时
///   返回非 0 并列出残留文件，绝不把「已计划重启后删除」当成卸载成功。
fn nsis_maintenance_ps_source() -> &'static str {
    r#"param([string]$Mode, [string]$InstallDir)
$ErrorActionPreference = "SilentlyContinue"
$serviceName = "MobiHop"
$logDir = Join-Path $env:PROGRAMDATA "MobiHop"
function Write-Log([string]$msg) {
  try {
    if (-not (Test-Path -LiteralPath $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }
    $line = "[" + (Get-Date -Format "yyyy-MM-dd HH:mm:ss") + "] " + $Mode + ": " + $msg
    Add-Content -LiteralPath (Join-Path $logDir "maintenance.log") -Value $line -Encoding UTF8
  } catch {}
}
function Get-MobiHopService {
  return Get-Service -Name $serviceName -ErrorAction SilentlyContinue
}
function Test-MobiHopProcess([string]$imageName) {
  $base = [System.IO.Path]::GetFileNameWithoutExtension($imageName)
  return [bool](Get-Process -Name $base -ErrorAction SilentlyContinue)
}
function Stop-MobiHopService {
  Write-Log "stopping service and processes"
  $svc = Get-MobiHopService
  if ($svc) {
    & "$env:SystemRoot\System32\sc.exe" config $serviceName start= disabled | Out-Null
    & "$env:SystemRoot\System32\sc.exe" failure $serviceName reset= 0 actions= "" | Out-Null
    if ($svc.Status -ne "Stopped") {
      try { $svc.Stop() } catch {}
    }
  }
  # Tray/helper processes do not own TUN; close them first so they cannot force-kill the service,
  # which would skip graceful TUN release and leave a stale adapter for the next start.
  foreach ($n in @("mhop-desktop.exe", "mobihop-rd-host.exe")) {
    if (Test-MobiHopProcess $n) {
      Write-Log ("closing helper process: " + $n)
      & "$env:SystemRoot\System32\taskkill.exe" /F /T /IM $n | Out-Null
    }
  }
  $deadline = (Get-Date).AddSeconds(12)
  while ((Get-Date) -lt $deadline) {
    $s = Get-MobiHopService
    if ((-not $s) -or ($s.Status -eq "Stopped")) { break }
    Start-Sleep -Milliseconds 300
  }
  $s = Get-MobiHopService
  if ($s -and ($s.Status -ne "Stopped")) {
    Write-Log "graceful service stop timed out; forcing service exit"
    if (Test-MobiHopProcess "mobihop.exe") {
      & "$env:SystemRoot\System32\taskkill.exe" /F /T /IM "mobihop.exe" | Out-Null
    }
  } elseif (Test-MobiHopProcess "mobihop.exe") {
    Write-Log "leftover mobihop process found; forcing exit"
    & "$env:SystemRoot\System32\taskkill.exe" /F /T /IM "mobihop.exe" | Out-Null
  }
  $deadline = (Get-Date).AddSeconds(20)
  while ((Get-Date) -lt $deadline) {
    $busy = $false
    foreach ($n in @("mhop-desktop.exe", "mobihop.exe", "mobihop-rd-host.exe")) {
      if (Test-MobiHopProcess $n) { $busy = $true }
    }
    $s = Get-MobiHopService
    $svcOk = (-not $s) -or ($s.Status -eq "Stopped")
    if ((-not $busy) -and $svcOk) { Write-Log "processes stopped"; return $true }
    Start-Sleep -Milliseconds 400
  }
  $s = Get-MobiHopService
  $state = if ($s) { $s.Status.ToString() } else { "missing" }
  Write-Log ("stop failed; service status=" + $state)
  return $false
}
function Wait-FilesUnlocked {
  $names = @("mobihop.exe", "wintun.dll", "mhop-desktop.exe", "mobihop-rd-host.exe")
  $deadline = (Get-Date).AddSeconds(20)
  while ($true) {
    $locked = @()
    foreach ($name in $names) {
      $path = Join-Path $InstallDir $name
      if (-not (Test-Path -LiteralPath $path)) { continue }
      try {
        $stream = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $stream.Close()
      } catch { $locked += $name }
    }
    if ($locked.Count -eq 0) { return "OK" }
    if ((Get-Date) -ge $deadline) { return ("LOCKED:" + ($locked -join ",")) }
    Start-Sleep -Milliseconds 400
  }
}
if ($Mode -eq "install") {
  if (-not (Stop-MobiHopService)) { Write-Output "ERROR:could not stop the MobiHop service or its processes"; exit 2 }
  $unlock = Wait-FilesUnlocked
  Write-Log ("unlock check: " + $unlock)
  if ($unlock -ne "OK") { Write-Output ("ERROR:" + $unlock); exit 3 }
  Write-Output "OK"
  exit 0
}
if ($Mode -eq "uninstall") {
  if (-not (Stop-MobiHopService)) { Write-Output "ERROR:could not stop the MobiHop service or its processes"; exit 2 }
  $s = Get-MobiHopService
  if ($s) {
    & "$env:SystemRoot\System32\sc.exe" delete $serviceName | Out-Null
    $deadline = (Get-Date).AddSeconds(15)
    while (((Get-Date) -lt $deadline) -and (Get-MobiHopService)) { Start-Sleep -Milliseconds 300 }
    if (Get-MobiHopService) {
      Write-Log "service still registered after delete (marked for deletion)"
      Write-Output "ERROR:the MobiHop service is still marked for deletion; restart Windows and run the uninstaller again"
      exit 4
    }
  }
  Write-Log "service removed"
  if ((Test-Path -LiteralPath $InstallDir) -and ($InstallDir -match "^[A-Za-z]:\\?$")) {
    Write-Output "ERROR:refusing to delete a drive root path"
    exit 5
  }
  if (Test-Path -LiteralPath $InstallDir) {
    $deadline = (Get-Date).AddSeconds(20)
    while ((Get-Date) -lt $deadline) {
      Remove-Item -LiteralPath $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
      if (-not (Test-Path -LiteralPath $InstallDir)) { Write-Log "install directory removed"; Write-Output "OK"; exit 0 }
      Start-Sleep -Milliseconds 400
    }
    $left = @()
    try { $left = @(Get-ChildItem -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) } catch {}
    $text = ($left -join ",")
    Write-Log ("leftover files: " + $text)
    Write-Output ("ERROR:LEFTOVER:" + $text)
    exit 6
  }
  Write-Output "OK"
  exit 0
}
Write-Output "ERROR:unknown maintenance mode"
exit 9
"#
}

/// 把 PowerShell 源码以 NSIS `FileWrite` 行形式写入 `$PLUGINSDIR` 指定路径。
/// NSIS 字符串里 `$` 是变量前缀，必须写成 `$$`；源码不得含单引号。
fn nsis_embed_ps_file(nsis_path: &str, source: &str) -> String {
    assert!(
        !source.contains('\''),
        "PowerShell 源码不能含单引号：NSIS 的 FileWrite 用单引号包裹"
    );
    let mut out = String::new();
    out.push_str(&format!("    FileOpen $9 \"{nsis_path}\" w\n"));
    for line in source.lines() {
        let escaped = line.replace('$', "$$");
        out.push_str(&format!("    FileWrite $9 '{escaped}$\\r$\\n'\n"));
    }
    out.push_str("    FileClose $9");
    out
}

fn nsis_port_check_script() -> String {
    let source = r#"$ErrorActionPreference = "SilentlyContinue"
$result = "FREE"
foreach ($port in @(19900, 40000, 51820, 52018)) {
  $owners = @()
  $owners += Get-NetTCPConnection -LocalPort $port -State Listen | ForEach-Object { $_.OwningProcess }
  $owners += Get-NetUDPEndpoint -LocalPort $port | ForEach-Object { $_.OwningProcess }
  foreach ($owner in ($owners | Sort-Object -Unique)) {
    if (-not $owner) { continue }
    $proc = Get-Process -Id $owner
    $name = "unknown"
    if ($proc) { $name = $proc.ProcessName }
    if ($name -like "mobihop*") {
      $result = "OWN|" + $owner
    } else {
      $result = "FOREIGN|port " + $port + " is already used by " + $name + " (PID " + $owner + ")."
      break
    }
  }
  if ($result.StartsWith("FOREIGN")) { break }
}
[Console]::Out.Write($result)"#;
    assert!(
        !source.contains('\''),
        "PowerShell 源码不能含单引号：NSIS 的 FileWrite 用单引号包裹"
    );
    // 逐行写成 NSIS `FileWrite`，行尾用 NSIS 的 $\r$\n 转义。
    let mut out = String::new();
    out.push_str("    FileOpen $9 \"$PLUGINSDIR\\mh-port-check.ps1\" w\n");
    for line in source.lines() {
        let escaped = line.replace('$', "$$");
        out.push_str(&format!("    FileWrite $9 '{escaped}$\\r$\\n'\n"));
    }
    out.push_str("    FileClose $9");
    out
}

/// 生成 NSIS 安装脚本（Windows）。
///
/// 编码纪律：脚本**全英文**（含 Section 名 / 语言 / 注释），调用方必须以
/// **UTF-8 with BOM** 写入磁盘（`write_nsis_script`），否则 makensis 的
/// `Bad text encoding` 会让构建失败（实测）。`Unicode true` 用于安装路径中文兼容。
pub fn nsis_script(spec: &BundleSpec) -> String {
    // NSIS 3.13 没有 `$PROGRAMDATA` 内置常量（会触发 warning 6000 并保留字面文本，
    // 导致 CreateDirectory 建出错误目录、File 写入失败）。用 ExpandEnvStrings 从
    // 环境变量取真实路径到 $0，Section 内统一用 $0\MobiHop。
    let install_dir = r"$PROGRAMFILES64\MobiHop";
    let config_dir = r"$R1\MobiHop";
    let data_dir = r"$R1\MobiHop\data";
    let mut files = String::new();
    // `File` 指令的源路径在**编译期**解析（相对于脚本目录），不能用 `$INSTDIR`
    // 这类安装期变量 —— 否则 makensis 报 "no files found"（实测）。
    let mut doc_files = String::new();
    // 内置插件目录：安装包携带 catalog.json + 平台包；`File /r` 保留子目录结构。
    // 源目录由打包脚本放在 NSIS 脚本同级，`File` 在编译期解析相对路径。
    let bundled_files = spec
        .bundled_dir
        .as_ref()
        .map(|dir| {
            format!(
                "  ; Bundled official plugins (catalog + per-platform packages).\n  \
                 SetOutPath \"$INSTDIR\\{dir}\"\n  File /r \"{dir}\\*\"\n  SetOutPath \"$INSTDIR\"\n"
            )
        })
        .unwrap_or_default();
    let bundled_delete = spec
        .bundled_dir
        .as_ref()
        .map(|dir| format!("  RMDir /r \"$INSTDIR\\{dir}\"\n"))
        .unwrap_or_default();
    // 带子目录的条目（`docs/README.md`）进 `$INSTDIR\docs`，其余进安装根目录。
    for name in spec.extra_files.keys() {
        if name.contains('/') {
            // NSIS 的 `File` 找不到带正斜杠的子路径（实测报 `Usage: File`），
            // 清单里的 `docs/README.md` 在脚本里必须写成 `docs\README.md`。
            doc_files.push_str(&format!("  File \"{}\"\n", name.replace('/', "\\")));
        } else {
            files.push_str(&format!("  File \"{name}\"\n"));
        }
    }
    // 桌面托盘客户端作为附带二进制打包（源在打包目录，编译期相对路径）。
    if let Some(desktop) = &spec.desktop_binary {
        files.push_str(&format!("  File \"{desktop}\"\n"));
    }
    // 完成页启动目标：有桌面端则启动桌面端（托盘 GUI），否则退回守护进程版本检查。
    let finish_run = match &spec.desktop_binary {
        Some(desktop) => format!("$INSTDIR\\{desktop}"),
        None => format!("$INSTDIR\\{}.exe --version", spec.binary_name),
    };
    // 开始菜单快捷方式的目标：优先桌面托盘客户端（GUI 子系统，不弹控制台）。
    let shortcut_target = match &spec.desktop_binary {
        Some(desktop) => format!("$INSTDIR\\{desktop}"),
        None => format!("$INSTDIR\\{}.exe", spec.binary_name),
    };
    // 前置检查 / 卸载共用的镜像名：桌面端缺失时用一个必然不存在的名字。
    let desktop_image = match &spec.desktop_binary {
        Some(desktop) => desktop.clone(),
        None => "mhop-nonexistent.exe".to_string(),
    };
    let preflight = nsis_preflight(&format!("{}.exe", spec.binary_name), &desktop_image);
    let arch_guard = nsis_architecture_guard(spec.windows_arch);
    let win_arch = spec.windows_arch.label();
    let wintun_pin_json = match spec.windows_arch {
        WindowsArch::Amd64 => include_str!("../../../packaging/windows/wintun-amd64.json"),
        WindowsArch::Arm64 => include_str!("../../../packaging/windows/wintun-arm64.json"),
    };
    let wintun_pin: serde_json::Value =
        serde_json::from_str(wintun_pin_json).expect("valid Wintun packaging metadata");
    assert_eq!(
        wintun_pin["architecture"].as_str(),
        Some(spec.windows_arch.label()),
        "Wintun packaging metadata architecture must match installer architecture"
    );
    let wintun_sha256 = wintun_pin["dllSha256"].as_str().expect("Wintun SHA256");
    assert!(wintun_sha256.len() == 64 && wintun_sha256.bytes().all(|c| c.is_ascii_hexdigit()));
    format!(
        r#"!define PRODUCT "{product}"
!define VERSION "{version}"
!define PUBLISHER "MobiHop"

Name "${{PRODUCT}} ${{VERSION}}"
OutFile "{stem}-setup.exe"
Unicode true
InstallDir "{install_dir}"
; Adopt the previous install directory recorded by an earlier install so upgrades
; keep the user's choice instead of resetting to Program Files every time.
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "InstallLocation"
RequestExecutionLevel admin

; NOTE: do NOT declare classic Page/UninstPage here - MUI2's MUI_PAGE_*/MUI_UNPAGE_*
; below already add those pages. Declaring both makes the installer/uninstaller
; loop back to the directory/confirm page after finishing (real bug, fixed).
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

{arch_guard}
{preflight}

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "{finish_run}"
!define MUI_FINISHPAGE_RUN_TEXT "Launch MobiHop desktop client"
!define MUI_FINISHPAGE_TEXT "MobiHop is installed. Wintun is included; the node does not need to download it.$\r$\n$\r$\nLaunch MobiHop and use the quick panel to create or join a network. The MobiHop service starts at boot; when the desktop tray exits, the service keeps running.$\r$\n$\r$\nLogs: C:\ProgramData\MobiHop\service.log and service-error.log."
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function MobiHopVerifyWintun
  Pop $R3
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\mh-wintun-check.ps1" "$R3"'
  Pop $0
  Pop $1
  Push $0
FunctionEnd

Section "MobiHop Core" SecCore
  InitPluginsDir
  SetOutPath "$PLUGINSDIR"
  ClearErrors
  FileOpen $9 "$PLUGINSDIR\mh-wintun-check.ps1" w
  IfErrors wintun_payload_failed
  FileWrite $9 'param([string]$$Path)$\r$\n'
  FileWrite $9 '$$ErrorActionPreference = "Stop"$\r$\n'
  FileWrite $9 'if ((Get-FileHash -LiteralPath $$Path -Algorithm SHA256).Hash -ine "{wintun_sha256}") {{ exit 1 }}$\r$\n'
  FileWrite $9 'exit 0$\r$\n'
  FileClose $9
  IfErrors wintun_payload_failed
  File /oname=mhop-wintun.dll "wintun.dll"
  IfErrors wintun_payload_failed
  Push "$PLUGINSDIR\mhop-wintun.dll"
  Call MobiHopVerifyWintun
  Pop $0
  StrCmp $0 "0" wintun_payload_ready
  wintun_payload_failed:
    SetErrorLevel 1
    MessageBox MB_ICONSTOP|MB_OK "Setup could not verify its bundled wintun.dll. No existing MobiHop files were replaced. Check Windows PowerShell and the installer checksum; use an intact offline installer." /SD IDOK
    Abort
  wintun_payload_ready:
  ; Resolve PROGRAMDATA into $R1 (dedicated register: $0 is used for helper exit codes below).
  ExpandEnvStrings $R1 "%PROGRAMDATA%"
  StrCmp $R1 "" 0 have_programdata
    StrCpy $R1 "$COMMONFILES\.."
  have_programdata:
  ;  MUST run before touching installed files: a running exe cannot be overwritten, and a
  ;  leftover process holding 19900/52018 makes the service fail right after install.
  ;  (Kept in English: makensis + this template are ASCII-only by policy.)
  Call MobiHopPrepareInstall
  SetOutPath "$INSTDIR"
  SetOverwrite on
  ClearErrors
  File "wintun.dll"
  IfErrors wintun_install_failed
  Push "$INSTDIR\wintun.dll"
  Call MobiHopVerifyWintun
  Pop $0
  StrCmp $0 "0" wintun_install_ready
  wintun_install_failed:
    SetErrorLevel 1
    MessageBox MB_ICONSTOP|MB_OK "Setup could not install and verify wintun.dll. Check the destination permissions and available disk space, close MobiHop, and rerun the offline installer." /SD IDOK
    Abort
  wintun_install_ready:
  File "{binary_name}.exe"
{files}
{bundled_files}
  ; Bundled docs (README / LICENSE) live next to the binaries.
  SetOutPath "$INSTDIR\docs"
  File "docs\WINTUN-LICENSE.txt"
  File "docs\WINTUN-NOTICE.txt"
  File "docs\WINTUN-SBOM.cdx.json"
{doc_files}
  SetOutPath "$INSTDIR"
  ; Config and data directories (must be writable by the service account).
  CreateDirectory "{config_dir}"
  CreateDirectory "{data_dir}"
  StrCpy $R2 0
  ; Keep existing config on upgrade: only write the default when node.toml is absent.
  IfFileExists "{config_dir}\node.toml" skip_default_config
    SetOutPath "{config_dir}"
    File /oname=node.toml "node.toml.default"
  skip_default_config:
  SetOutPath "$INSTDIR"
  ${{IfNot}} ${{FileExists}} "{config_dir}\node.toml"
    DetailPrint "Configuration file is missing: $R1\MobiHop\node.toml"
    SetErrorLevel 1
    MessageBox MB_ICONEXCLAMATION|MB_OK "Setup could not create $R1\MobiHop\node.toml. Check permissions and disk space, then rerun Setup." /SD IDOK
    Goto core_install_record
  ${{EndIf}}
  ; Migrate an existing (upgraded) node.toml: early builds shipped a config without
  ; local_api_listen, so the service started but never listened on 19900 and the tray
  ; only showed "connection refused". Idempotent, keeps user psk/network_name.
  ; nsExec keeps helper commands off-screen: a console-subsystem child would
  ; otherwise flash a terminal window during an otherwise GUI install.
  nsExec::ExecToStack /TIMEOUT=10000 '"$INSTDIR\{binary_name}.exe" config-ensure --config "$R1\MobiHop\node.toml"'
  Pop $0
  Pop $1
  ${{If}} $0 S!= 0
    DetailPrint "Configuration setup failed (result: $0)."
    SetErrorLevel 1
    ; Do NOT append $1 (captured child stdout/stderr) to MessageBox: nsExec decodes pipe
    ; output with the system ANSI codepage (GBK) while Rust prints UTF-8, producing mojibake.
    MessageBox MB_ICONEXCLAMATION|MB_OK "Setup could not update $R1\MobiHop\node.toml (result: $0). Check $R1\MobiHop\node.toml permissions and TOML syntax, then rerun Setup." /SD IDOK
    Goto core_install_record
  ${{EndIf}}
  StrCpy $R2 1
  core_install_record:
  ; Write the uninstaller so users can remove the product via Add/Remove Programs.
  WriteUninstaller "$INSTDIR\uninstall.exe"
  ; Register in Add/Remove Programs (DisplayVersion + UninstallString).
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "DisplayName" "MobiHop ${{VERSION}}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "DisplayVersion" "${{VERSION}}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "Publisher" "${{PUBLISHER}}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "UninstallString" "$INSTDIR\uninstall.exe"
  ; Remember the chosen directory so the next upgrade lands here automatically.
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop" "InstallLocation" "$INSTDIR"
  ; Service logs live under the data directory (WebUI also shows them as events).
  CreateDirectory "{data_dir}\logs"
  ; Shortcuts: tray client (no console), docs, and the uninstaller.
  CreateDirectory "$SMPROGRAMS\MobiHop"
  CreateShortCut "$SMPROGRAMS\MobiHop\MobiHop.lnk" "{shortcut_target}"
  CreateShortCut "$SMPROGRAMS\MobiHop\Uninstall MobiHop.lnk" "$INSTDIR\uninstall.exe"
  ; Desktop shortcut for the tray client so the app is reachable right after install.
  CreateShortCut "$DESKTOP\MobiHop.lnk" "{shortcut_target}"
  IfFileExists "$INSTDIR\docs\README.md" 0 skip_docs_shortcut
    CreateShortCut "$SMPROGRAMS\MobiHop\MobiHop docs.lnk" "$INSTDIR\docs\README.md"
  skip_docs_shortcut:
  ; install.ini: human-readable install record for support (no secrets).
  WriteINIStr "$INSTDIR\install.ini" "install" "version" "${{VERSION}}"
  WriteINIStr "$INSTDIR\install.ini" "install" "arch" "{win_arch}"
  WriteINIStr "$INSTDIR\install.ini" "install" "configDir" "{config_dir}"
  WriteINIStr "$INSTDIR\install.ini" "install" "dataDir" "{data_dir}"
  WriteINIStr "$INSTDIR\install.ini" "install" "installedAt" "${{__DATE__}} ${{__TIME__}}"
SectionEnd

{service_section}
Section "Uninstall"
  ; Detect a running tray/node first and ask before closing it: this is what the
  ; user reported ("uninstall did not clean up"). Refusing aborts the uninstall.
  Call un.MobiHopPrepareUninstall
  ; The maintenance script stops the service through SCM, removes the service
  ; registration, waits for file handles to be released, deletes the install
  ; directory, and fails loudly with the leftover list when anything remains.
  DetailPrint "Removing MobiHop service and installation files..."
  nsExec::ExecToStack /TIMEOUT=90000 '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "$PLUGINSDIR\mh-maintenance.ps1" -Mode uninstall -InstallDir "$INSTDIR"'
  Pop $R8
  Pop $R7
  StrCmp $R8 "0" mh_un_removed
    DetailPrint "Uninstall failed (result: $R8): $R7"
    SetErrorLevel 1
    MessageBox MB_ICONSTOP|MB_OK "MobiHop could not be removed completely (result: $R8).$\r$\n$R7$\r$\n$\r$\nDetails: C:\ProgramData\MobiHop\maintenance.log$\r$\nRestart Windows and run the uninstaller again." /SD IDOK
    Abort
  mh_un_removed:
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="MobiHop"'
  Pop $0
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="mobihop.exe"'
  Pop $0
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="MobiHop Mesh Interface Inbound"'
  Pop $0
  Pop $1
  RMDir /r "$SMPROGRAMS\MobiHop"
  Delete "$DESKTOP\MobiHop.lnk"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop"
  ; The maintenance script already removed the install directory; these calls are
  ; harmless fallbacks and never schedule deletion for reboot (no silent half-uninstall).
  RMDir /r "$INSTDIR\docs"
{bundled_delete}
  RMDir "$INSTDIR"
  ; User data under %PROGRAMDATA%\MobiHop (network configs + node identity) is
  ; NEVER deleted by uninstall: reinstalls must keep mesh settings and identity,
  ; otherwise every troubleshooting reinstall forces manual reconfiguration and
  ; previously issued invite links stop working.
SectionEnd
"#,
        product = spec.product,
        version = spec.version,
        stem = spec.artifact_stem(),
        install_dir = install_dir,
        config_dir = config_dir,
        data_dir = data_dir,
        binary_name = spec.binary_name,
        files = files,
        doc_files = doc_files,
        bundled_files = bundled_files,
        bundled_delete = bundled_delete,
        shortcut_target = shortcut_target,
        wintun_sha256 = wintun_sha256,
        win_arch = win_arch,
        arch_guard = arch_guard,
        finish_run = finish_run,
        preflight = preflight,
        service_section = if spec.register_service {
            format!(
                r#"Section "Register System Service" SecService
  StrCmp $R2 1 0 svc_done
  ; Resolve PROGRAMDATA into $R0: $0 is used as the ExecToStack exit-code output below
  ; and would otherwise clobber the path (the dialog used to show "0\MobiHop\...").
  ExpandEnvStrings $R0 "%PROGRAMDATA%"
  StrCmp $R0 "" 0 svc_have_pd
    StrCpy $R0 "$COMMONFILES\.."
  svc_have_pd:
  ; Allow inbound traffic for the node process. Windows blocks inbound UDP by default,
  ; so without this rule two machines never complete a handshake even though both are
  ; installed and running (real M2 failure on Windows). Program-based rule keeps it
  ; valid when the user changes the listen port.
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="MobiHop"'
  Pop $0
  Pop $1
  nsExec::ExecToStack /TIMEOUT=10000 '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="MobiHop" dir=in action=allow program="$INSTDIR\{binary_name}.exe" enable=yes profile=any'
  Pop $0
  Pop $1
  ; Register SCM + crash recovery (sc failure 5s/10s/30s, reset after 1 day).
  ; On upgrade the binary updates the existing service in place (stop + ChangeServiceConfig)
  ; instead of delete/recreate, which avoids the "marked for deletion until reboot" state.
  nsExec::ExecToStack /TIMEOUT=45000 '"$INSTDIR\{binary_name}.exe" service install --config "$R0\MobiHop\node.toml"'
  Pop $0
  Pop $1
  ${{If}} $0 S!= 0
    DetailPrint "Service registration failed (result: $0)."
    SetErrorLevel 1
    MessageBox MB_ICONEXCLAMATION|MB_OK "Setup could not register the MobiHop service (result: $0). Check $R0\MobiHop\node.toml and whether a previous uninstall is still pending, then restart Windows and rerun Setup." /SD IDOK
    Goto svc_done
  ${{EndIf}}
  ; Do NOT start the service during setup: a TUN failure at that moment would
  ; leave a half-working install. The service itself is registered as AutoStart
  ; (service install), so it starts at boot and keeps running when the tray exits.
  ; Let the interactive user start/stop the service without a UAC prompt on every
  ; launch: grant SERVICE_START/SERVICE_STOP + query/read to IU (and SU). The
  ; process still runs as LocalSystem, so TUN creation keeps its privileges.
  nsExec::ExecToStack /TIMEOUT=15000 '"$SYSDIR\sc.exe" sdset MobiHop "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWRPWPDTLOCRRC;;;IU)(A;;CCLCSWRPWPDTLOCRRC;;;SU)"'
  Pop $0
  Pop $1
  ${{If}} $0 S!= 0
    DetailPrint "Could not grant service start/stop rights to the current user (result: $0)."
  ${{EndIf}}
  DetailPrint "Service registered as AutoStart; it starts at boot and outlives the tray."
  DetailPrint "Logs: $R0\MobiHop\service.log and service-error.log"
  svc_done:
SectionEnd

"#,
                binary_name = spec.binary_name,
            )
        } else {
            String::new()
        },
    )
}

/// 以 **UTF-8 with BOM** 写入 NSIS 脚本（makensis 对无 BOM 的非 ASCII 内容会报
/// `Bad text encoding`；脚本已全英文，BOM 仍作为显式编码标记保留，避免工具链差异）。
pub fn write_nsis_script(path: &std::path::Path, spec: &BundleSpec) -> std::io::Result<()> {
    let content = nsis_script(spec);
    let mut bytes = Vec::with_capacity(content.len() + 3);
    bytes.extend_from_slice(&[0xEF, 0xBB, 0xBF]); // UTF-8 BOM
    bytes.extend_from_slice(content.as_bytes());
    std::fs::write(path, bytes)
}

/// 包维护者（deb Maintainer / 发布署名统一使用，后期 npm 发布同此标识）。
pub const MAINTAINER: &str = "xmwengxing";

/// deb 的 `Architecture` 字段（Debian 命名）。
///
/// 交叉编译 armv7（群晖 armv7 DSM 等）时必须写 `armhf`，否则 dpkg 会拒绝安装或把它
/// 当成 x86 包。`std::env::consts::ARCH` 在 armv7 目标上是 `arm`。
pub fn deb_arch_for(target_arch: &str) -> &'static str {
    match target_arch {
        "aarch64" => "arm64",
        "arm" | "armv7" => "armhf",
        "x86" => "i386",
        "x86_64" => "amd64",
        _ => "amd64",
    }
}

/// deb 的最低 glibc（与交叉编译使用的 zig sysroot 对齐：armv7 用 2.28）。
fn deb_libc_floor(deb_arch: &str) -> &'static str {
    match deb_arch {
        "armhf" => "2.28",
        _ => "2.31",
    }
}

/// 生成 deb 的 `control` 文件。
pub fn deb_control(spec: &BundleSpec) -> String {
    deb_control_for(spec, deb_arch_for(std::env::consts::ARCH))
}

/// 指定 `Architecture` 生成 `control`（交叉编译打包与测试用）。
pub fn deb_control_for(spec: &BundleSpec, deb_arch: &str) -> String {
    let mut depends = vec![format!(
        "libc6 (>= {})",
        spec.libc_floor
            .as_deref()
            .unwrap_or_else(|| deb_libc_floor(deb_arch))
    )];
    depends.extend(spec.extra_depends.iter().cloned());
    let mut out = format!(
        "Package: {pkg}\nVersion: {version}\nSection: net\nPriority: optional\nArchitecture: {arch}\nMaintainer: MobiHop <{maintainer}>\nDescription: MobiHop 异地组网守护进程\n 虚拟网卡 + 端到端加密隧道（自研洁净室实现）。\n .\n 控制台与守护进程分离；服务化支持 systemd。\nDepends: {depends}\n",
        pkg = spec.product.to_lowercase(),
        version = spec.version,
        arch = deb_arch,
        depends = depends.join(", "),
        maintainer = MAINTAINER,
    );
    if !spec.extra_recommends.is_empty() {
        out.push_str(&format!(
            "Recommends: {}\n",
            spec.extra_recommends.join(", ")
        ));
    }
    out
}

/// 生成 deb 的 `postinst`（创建专用系统用户 + 注册并启动 systemd 服务）。
///
/// 权限模型与 Windows（LocalSystem + ProgramData）/ macOS（root LaunchDaemon）对齐：
/// - 服务以 root 运行（为 remote-desktop 进入已登录用户图形会话保留切换 uid 的能力）；
/// - 数据目录 `0755`、token `0644`：同机普通用户的桌面托盘可以读取 token 访问回环 API；
/// - 日志目录 `/var/log/mobihop` 由 systemd 单元 append 写入，桌面端「打开日志」直接可见。
pub fn deb_postinst(spec: &BundleSpec) -> String {
    format!(
        r#"#!/bin/sh
set -e

# Dedicated system account (idempotent: keep it on upgrades) for data ownership
# and for the desktop session lookup performed by bundled plugins.
if ! getent passwd mobihop >/dev/null 2>&1; then
    useradd --system --no-create-home --home-dir {data} --shell /usr/sbin/nologin mobihop || \
      adduser --system --no-create-home --home {data} --shell /usr/sbin/nologin mobihop
fi

# Dedicated access group for local RPC token / socket (P0-7): no longer world-readable
# (0644). The desktop tray user must be in this group to talk to the local API.
if ! getent group mobihop-rpc >/dev/null 2>&1; then
    groupadd --system mobihop-rpc || addgroup --system mobihop-rpc || true
fi
# Add existing human login users to the access group (best effort, idempotent).
for u in $(awk -F: '$3>=1000 && $3<65534 && $7 !~ /(nologin|false)$/ {{print $1}}' /etc/passwd); do
    usermod -aG mobihop-rpc "$u" >/dev/null 2>&1 || true
done

# Data dir: 0750 root:mobihop-rpc (desktop tray group can traverse); secrets inside
# (identity.key / token) stay 0600/0640. Log dir: 0755 for desktop log viewer.
mkdir -p {data} {log}
chown -R mobihop:mobihop {data} {log}
chown root:mobihop-rpc {data}
chmod 0750 {data}
chmod 0755 {log}
# Upgrade from the old 0755/0644 layout: tighten the existing token to 0640 root:mobihop-rpc.
if [ -f {data}/mhop-rpc.token ]; then
    chown root:mobihop-rpc {data}/mhop-rpc.token || true
    chmod 0640 {data}/mhop-rpc.token || true
fi

# Seed the config on first install; never overwrite edits on upgrade.
if [ ! -e {config}/node.toml ] && [ -f {config}/node.toml.default ]; then
    install -m 0660 -o root -g mobihop {config}/node.toml.default {config}/node.toml
fi
chown root:mobihop {config}
# 目录 0755 让桌面端能判断 /etc/mobihop/node.toml 是否存在（stat 需要目录 x 位）；
# 文件本身仍是 0660 root:mobihop（含 PSK，普通用户不可读）。
chmod 0755 {config}

# systemd unit is installed under /lib/systemd/system (dpkg multiarch path).
# Enable at boot and (re)start now: fresh installs start the node, upgrades pick
# up the newly replaced binaries.
if [ -f /lib/systemd/system/mobihop.service ]; then
    systemctl daemon-reload || true
    systemctl enable mobihop.service || true
    systemctl restart mobihop.service || true
fi

exit 0
"#,
        data = spec.data_dir,
        log = mhop_rpc_linux_log_dir(),
        config = spec.config_dir
    )
}

/// Linux 日志目录（与 `mhop_rpc::paths::LINUX_LOG_DIR` 保持一致；bundle crate
/// 不依赖 mhop-rpc，避免把 RPC 依赖带进打包器）。
fn mhop_rpc_linux_log_dir() -> &'static str {
    "/var/log/mobihop"
}

/// 生成 deb 的 `prerm`（卸载前停服务）。
pub fn deb_prerm() -> String {
    r#"#!/bin/sh
set -e

if [ -x /etc/init.d/mobihop ]; then
    /etc/init.d/mobihop stop || true
elif command -v systemctl >/dev/null 2>&1; then
    systemctl stop mobihop.service >/dev/null 2>&1 || true
    # 卸载时在单元文件仍存在前取消开机自启，避免 postrm 阶段单元已被 dpkg 删除而留下失效 wants 链接。
    case "$1" in
        remove|purge)
            systemctl disable mobihop.service >/dev/null 2>&1 || true
            ;;
    esac
fi

exit 0
"#
    .to_string()
}

/// 生成 deb 的 `postrm`（移除/清理时取消开机自启；不删除用户配置与数据）。
pub fn deb_postrm() -> String {
    r#"#!/bin/sh
set -e

case "$1" in
    remove|purge)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl disable mobihop.service >/dev/null 2>&1 || true
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        ;;
esac

exit 0
"#
    .to_string()
}

/// 生成 systemd 单元文件（Linux 安装包内附）。
///
/// Linux 完整版设计：服务以 **root** 运行（与 Windows LocalSystem /
/// macOS root LaunchDaemon 一致），这样 remote-desktop 插件才能以已登录桌面用户
/// 身份进入 X11 会话；保留 ProtectSystem/PrivateTmp 加固，但关闭 ProtectHome
/// 以便降权后的插件子进程读写该用户自己的 `$HOME`（known-hosts、偏好设置与下载目录）。
pub fn deb_systemd_unit(spec: &BundleSpec) -> String {
    format!(
        r#"[Unit]
Description={desc}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=MHOP_SERVICE_MODE=1
Environment=MOBIHOP_RPC_ACCESS_GROUP=mobihop-rpc
ExecStart=/usr/bin/{binary} up --config {config}/node.toml
WorkingDirectory={data}
; Root (same model as Windows LocalSystem / macOS root LaunchDaemon): TUN 与
; 插件进入登录用户图形会话都需要特权；文件系统与内核对服务仍按下列项收紧。
Restart=always
RestartSec=5s
PrivateTmp=true
ProtectSystem=strict
ProtectHome=false
ReadWritePaths={data} {config} {log}
StandardOutput=append:{log}/node.log
StandardError=append:{log}/node.err.log
LimitNOFILE=65535
RuntimeDirectory=mobihop

[Install]
WantedBy=multi-user.target
"#,
        desc = "MobiHop 异地组网守护进程",
        binary = spec.binary_name,
        config = spec.config_dir,
        data = spec.data_dir,
        log = mhop_rpc_linux_log_dir(),
    )
}

/// 生成 AppImage 的 AppDir 布局说明（返回需要创建的目录列表）。
pub fn appimage_dirs(spec: &BundleSpec) -> Vec<String> {
    vec![
        format!("{}-AppDir/usr/bin", spec.artifact_stem()),
        format!("{}-AppDir/usr/share/applications", spec.artifact_stem()),
        format!(
            "{}-AppDir/usr/share/icons/hicolor/256x256/apps",
            spec.artifact_stem()
        ),
    ]
}

/// 生成 AppImage 的 `.desktop` 文件。
pub fn appimage_desktop(spec: &BundleSpec) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName={product}\nExec={binary}\nIcon={product}\nCategories=Network;\nComment=MobiHop 异地组网守护进程\nTerminal=false\n",
        product = spec.product,
        binary = spec.binary_name,
    )
}

/// 生成 deb 的应用菜单入口：有桌面端时启动 `mhop-desktop`（无桌面端回退 CLI）。
pub fn deb_desktop_entry(spec: &BundleSpec) -> String {
    let exec = spec.desktop_binary.as_deref().unwrap_or(&spec.binary_name);
    format!(
        "[Desktop Entry]\nType=Application\nName={product}\nExec={exec}\nIcon={icon}\nCategories=Network;\nComment=MobiHop 异地组网桌面客户端\nTerminal=false\nStartupNotify=true\n",
        product = spec.product,
        exec = exec,
        icon = spec.product.to_lowercase(),
    )
}

/// 生成 deb 的登录自启动入口（桌面端系统托盘 `--silent` 模式）。
pub fn deb_autostart_entry(spec: &BundleSpec) -> String {
    let Some(exec) = spec.desktop_binary.as_deref() else {
        return String::new();
    };
    format!(
        "[Desktop Entry]\nType=Application\nName={product} 桌面托盘\nExec={exec} --silent\nIcon={icon}\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\nX-GNOME-Autostart-Delay=3\n",
        product = spec.product,
        exec = exec,
        icon = spec.product.to_lowercase(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nsis_script_for_arm64_uses_arm64_payload_and_arch_guard() {
        let mut spec = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        spec.windows_arch = WindowsArch::Arm64;
        let s = nsis_script(&spec);
        assert!(s.contains("OutFile \"MobiHop-0.0.1-windows-arm64-setup.exe\""));
        assert!(s.contains("f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"));
        assert!(!s.contains("e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"));
        assert!(s.contains("Function MobiHopCheckArchitecture"));
        assert!(s.contains("StrCmp $R0 \"ARM64\" mh_arch_ok"));
        assert!(s.contains("This installer is for ARM64 Windows"));
        assert!(s.contains("WriteINIStr \"$INSTDIR\\install.ini\" \"install\" \"arch\" \"arm64\""));
        assert!(s.is_ascii(), "NSIS 脚本必须全 ASCII/英文");
        assert_eq!(spec.artifact_stem(), "MobiHop-0.0.1-windows-arm64");
    }

    #[test]
    fn windows_arch_labels_parse_and_match_pe_machine() {
        assert_eq!(WindowsArch::parse("AMD64"), Some(WindowsArch::Amd64));
        assert_eq!(WindowsArch::parse("x64"), Some(WindowsArch::Amd64));
        assert_eq!(WindowsArch::parse("arm64"), Some(WindowsArch::Arm64));
        assert_eq!(WindowsArch::parse("aarch64"), Some(WindowsArch::Arm64));
        assert_eq!(WindowsArch::parse("mips"), None);
        assert_eq!(WindowsArch::Amd64.pe_machine(), 0x8664);
        assert_eq!(WindowsArch::Arm64.pe_machine(), 0xaa64);
        assert_eq!(WindowsArch::Arm64.artifact_suffix(), "-arm64");
        assert_eq!(WindowsArch::Amd64.artifact_suffix(), "");
    }

    #[test]
    fn nsis_script_contains_required_parts() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        let s = nsis_script(&spec);
        assert!(s.contains("OutFile \"MobiHop-0.0.1-windows-setup.exe\""));
        assert!(s.contains("RequestExecutionLevel admin"));
        assert!(s.contains("$PROGRAMFILES64\\MobiHop"));
        // 全英文：不得含非 ASCII（makensis 编码问题根因）。
        assert!(s.is_ascii(), "NSIS 脚本必须全 ASCII/英文");
        assert!(s.contains("MUI_LANGUAGE \"English\""));
        // 配置写到 ProgramData\MobiHop（经 ExpandEnvStrings 解析 $0），
        // 不再用 NSIS 3.13 不支持的 $PROGRAMDATA 常量（曾导致安装写文件失败）。
        assert!(s.contains("ExpandEnvStrings $R1 \"%PROGRAMDATA%\""));
        assert!(s.contains("SetOutPath \"$R1\\MobiHop\""));
        // 升级保留旧配置时也要迁移：补齐 local_api_listen（否则 19900 从不监听）。
        assert!(s.contains("config-ensure --config"));
        // 注释里提到 $PROGRAMDATA 无妨；实际指令不得使用它。
        assert!(!s.lines().any(|l| {
            let t = l.trim();
            !t.starts_with(';') && !t.starts_with(";") && t.contains("$PROGRAMDATA")
        }));
        assert!(s.contains("service install --config \"$R0\\MobiHop\\node.toml\""));
        // 安装即注册：NSIS 调用二进制的 service install（含恢复策略）。
        assert!(s.contains("service install --config"));
        // Windows 默认阻断入站 UDP；没有防火墙规则两台机器永远握不上手（M2 真机验证）。
        // ISS-P3-01：必须走 `$SYSDIR` 绝对路径（裸 `netsh` 会被 PATH 里的 Git MSYS 版截走）。
        assert!(s.contains("netsh.exe\" advfirewall firewall add rule name=\"MobiHop\""));
        assert!(s.contains("netsh.exe\" advfirewall firewall delete rule name=\"MobiHop\""));
        assert!(!s.contains("'netsh "), "不得残留裸 netsh 调用");
        assert!(!s.contains("'sc "), "不得残留裸 sc 调用");
        // 升级保留配置：仅在 node.toml 缺失时写入默认配置。
        assert!(s.contains("IfFileExists"));
        assert!(s.contains("skip_default_config"));
        // 卸载通过维护脚本停服、删服务并验证安装目录已删除；不再用 /REBOOTOK 假装成功。
        assert!(s.contains("mh-maintenance.ps1"));
        assert!(s.contains("-Mode uninstall -InstallDir \"$INSTDIR\""));
        assert!(!s.contains("/REBOOTOK"));
        assert!(s.contains("WriteUninstaller"));
        assert!(s.contains("Uninstall\\MobiHop"));
        // 二进制名与 CLI 一致（不再用 mobihopd）。
        assert!(s.contains("File \"mobihop.exe\""));
        assert!(!s.contains("mobihopd"));
        assert!(s.contains("Wintun is included"));
        assert!(!s.contains("fetch-wintun"));
        assert!(!s.contains("$EXEDIR\\wintun.dll"));
        // 安装时**不启动**服务，也不做会失败的 curl 健康检查（那会在 TUN
        // 创建失败时把服务停掉、清掉恢复策略，留下永远 Failed to fetch 的状态）。
        // 但服务注册必须是 AutoStart，不能降级为 Manual；否则重启后网络不可用。
        assert!(!s.contains("config MobiHop start= demand"));
        assert!(s.contains("sdset MobiHop"));
        assert!(!s.contains("sc.exe\" start MobiHop"), "安装时不得启动服务");
        assert!(!s.contains("curl.exe"), "安装时不得依赖 curl 健康检查");
        assert!(s.contains("service.log"));
        // 托盘菜单早已没有「Open log directory」入口，完成页不得再指路不存在的菜单项。
        assert!(!s.contains("Open log directory"));
    }

    #[test]
    fn nsis_script_gates_service_on_prerequisites_and_keeps_auto_start() {
        let mut spec = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        let script = nsis_script(&spec);
        let (core, after_core) = script
            .split_once("Section \"Register System Service\"")
            .unwrap();
        let (service, uninstall) = after_core.split_once("Section \"Uninstall\"").unwrap();

        let (_, after_config) = core.split_once("config-ensure --config").unwrap();
        let (config_result, _) = after_config.split_once("StrCpy $R2 1").unwrap();
        assert!(config_result.contains("${If} $0 S!= 0"));
        assert!(config_result.contains("Goto core_install_record"));
        assert!(service.contains("StrCmp $R2 1 0 svc_done"));
        let (_, after_registration) = service.split_once("service install --config").unwrap();
        // 注册失败要停在 svc_done，不再继续配置一个不存在的服务。
        let (before_acl, after_acl) = after_registration.split_once("sdset MobiHop").unwrap();
        assert!(before_acl.contains("${If} $0 S!= 0"));
        assert!(before_acl.contains("Goto svc_done"));
        assert!(!before_acl.contains("start= demand"));
        // 失败弹窗绝不拼接子进程原始输出 $1（UTF-8 被 GBK 解码产生乱码的真实回归）。
        assert!(!before_acl.contains(r"then rerun Setup.$\r$\n$1"));
        assert!(!config_result.contains(r"then rerun Setup.$\r$\n$1"));
        // AutoStart + 授予交互用户启停权限；安装过程不启动服务。
        assert!(after_acl.contains("CCLCSWRPWPDTLOCRRC;;;IU"));
        assert!(!service.contains("sc.exe\" start MobiHop"));
        assert!(uninstall.contains(r#"delete rule name="MobiHop Mesh Interface Inbound""#));

        spec.register_service = false;
        let core_only = nsis_script(&spec);
        assert!(!core_only.contains("Section \"Register System Service\""));
        assert!(!core_only.contains("service install --config"));
        assert!(core_only.contains(r#"File "wintun.dll""#));
    }

    #[test]
    fn nsis_verifies_bundled_driver_before_replacing_any_existing_program() {
        let spec = BundleSpec::new("MobiHop", "0.1.2", Target::Windows);
        let script = nsis_script(&spec);
        let (_, core) = script.split_once("Section \"MobiHop Core\"").unwrap();
        let (precheck, install) = core.split_once("Call MobiHopPrepareInstall").unwrap();
        assert!(precheck.contains(r#"File /oname=mhop-wintun.dll "wintun.dll""#));
        assert!(precheck.contains(r#"Push "$PLUGINSDIR\mhop-wintun.dll""#));
        assert!(precheck.contains("Call MobiHopVerifyWintun"));
        assert!(precheck.contains("SetErrorLevel 1"));
        assert!(precheck.contains("Abort"));
        assert!(!precheck.contains("$INSTDIR"));
        let (driver, _) = install.split_once(r#"File "mobihop.exe""#).unwrap();
        assert!(driver.contains(r#"File "wintun.dll""#));
        assert!(driver.contains(r#"Push "$INSTDIR\wintun.dll""#));
        assert!(driver.contains("Call MobiHopVerifyWintun"));
        assert!(driver.contains("Abort"));
        for entry in [
            "WINTUN-LICENSE.txt",
            "WINTUN-NOTICE.txt",
            "WINTUN-SBOM.cdx.json",
        ] {
            assert!(
                install.contains(&format!("File \"docs\\{entry}\"")),
                "{entry}"
            );
        }
        assert!(!script.contains("/REBOOTOK"));
        assert!(!script.contains("WintunDeleteDriver"));
        assert!(!script.contains("wintun.net"));
    }

    #[test]
    fn nsis_script_installs_docs_shortcuts_and_hides_helper_consoles() {
        let mut spec = BundleSpec::new("MobiHop", "0.2.0", Target::Windows);
        spec.desktop_binary = Some("mhop-desktop.exe".into());
        spec.extra_files
            .insert("docs/README.md".into(), PathBuf::from("docs/README.md"));
        spec.extra_files
            .insert("docs/LICENSE".into(), PathBuf::from("docs/LICENSE"));
        let script = nsis_script(&spec);

        // 随包文档进 $INSTDIR\docs
        assert!(
            script.contains(r#"SetOutPath "$INSTDIR\docs""#),
            "缺少 docs 输出目录"
        );
        assert!(script.contains(r#"File "docs\README.md""#));
        assert!(script.contains(r#"File "docs\LICENSE""#));

        // 开始菜单：托盘、卸载、文档
        assert!(script.contains(r#"CreateDirectory "$SMPROGRAMS\MobiHop""#));
        assert!(script.contains(
            r#"CreateShortCut "$SMPROGRAMS\MobiHop\MobiHop.lnk" "$INSTDIR\mhop-desktop.exe""#
        ));
        assert!(script.contains("Uninstall MobiHop.lnk"));
        assert!(script.contains("MobiHop docs.lnk"));
        // 桌面快捷方式：安装时创建、卸载时清理
        assert!(
            script.contains(r#"CreateShortCut "$DESKTOP\MobiHop.lnk" "$INSTDIR\mhop-desktop.exe""#)
        );
        assert!(script.contains(r#"Delete "$DESKTOP\MobiHop.lnk""#));

        // 日志目录 + 安装记录
        assert!(script.contains(r#"CreateDirectory "$R1\MobiHop\data\logs""#));
        assert!(script.contains(r#"WriteINIStr "$INSTDIR\install.ini""#));

        // 安装期辅助命令隐藏执行（不弹前台终端），且所有子进程都带超时。
        assert!(
            script.contains("nsExec::ExecToStack"),
            "应使用 nsExec 隐藏控制台"
        );
        assert!(
            !script.contains("ExecWait"),
            "安装器不得用 ExecWait（会弹前台终端并可能无限等待）"
        );
        for line in script.lines().map(str::trim) {
            if line.starts_with("nsExec::") {
                assert!(
                    line.starts_with("nsExec::ExecToStack /TIMEOUT="),
                    "隐藏子进程必须带超时：{line}"
                );
            }
        }

        // 卸载清理快捷方式与文档
        assert!(script.contains(r#"RMDir /r "$SMPROGRAMS\MobiHop""#));
        assert!(script.contains(r#"RMDir /r "$INSTDIR\docs""#));
    }

    /// Phase 1：内置插件目录随包安装并在卸载时清理；未设置时不产生任何相关指令。
    #[test]
    fn nsis_script_carries_bundled_plugins_only_when_set() {
        let mut spec = BundleSpec::new("MobiHop", "0.2.0", Target::Windows);
        // 默认不携带：不应出现 plugins-bundled 相关指令。
        let without = nsis_script(&spec);
        assert!(
            !without.contains("plugins-bundled"),
            "未设置 bundled_dir 时不应引用内置目录"
        );

        spec.bundled_dir = Some("plugins-bundled".into());
        let script = nsis_script(&spec);
        // 安装：切到内置目录并递归复制，再切回安装根。
        assert!(
            script.contains(r#"SetOutPath "$INSTDIR\plugins-bundled""#),
            "缺少内置目录输出路径"
        );
        assert!(
            script.contains(r#"File /r "plugins-bundled\*""#),
            "缺少内置目录递归复制"
        );
        // 卸载：递归删除内置目录。
        assert!(
            script.contains(r#"RMDir /r "$INSTDIR\plugins-bundled""#),
            "卸载未清理内置目录"
        );
    }

    /// 升级/重装沿用旧版安装目录，用户不必每次手动改目录。
    /// 新包记录 `InstallLocation`（`InstallDirRegKey` 自动继承）；旧包只有
    /// `UninstallString`，`.onInit` 从中推导父目录兜底（目录存在才采用）。
    #[test]
    fn nsis_script_remembers_previous_install_directory() {
        let spec = BundleSpec::new("MobiHop", "0.2.0", Target::Windows);
        let s = nsis_script(&spec);
        let key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\MobiHop";
        // 标准机制：启动时从卸载键继承 InstallLocation。
        assert!(
            s.contains(&format!(
                r#"InstallDirRegKey HKLM "{key}" "InstallLocation""#
            )),
            "缺少 InstallDirRegKey，无法继承旧安装目录"
        );
        // 安装时记录用户选定的目录，供下一次升级继承。
        assert!(
            s.contains(&format!(
                r#"WriteRegStr HKLM "{key}" "InstallLocation" "$INSTDIR""#
            )),
            "安装时未写入 InstallLocation"
        );
        // 兜底逻辑必须在 .onInit 内（目录页之前生效）。
        let start = s.find("Function .onInit").expect("缺少 .onInit");
        let end = start + s[start..].find("FunctionEnd").expect(".onInit 未闭合");
        let body = &s[start..end];
        assert!(body.contains(&format!(r#"ReadRegStr $R8 HKLM "{key}" "InstallLocation""#)));
        assert!(body.contains(&format!(r#"ReadRegStr $R8 HKLM "{key}" "UninstallString""#)));
        assert!(
            body.contains("${GetParent} $R8 $R8"),
            "缺少从 UninstallString 推导旧目录"
        );
        assert!(
            body.contains("StrCpy $INSTDIR $R8"),
            "旧目录未恢复到 INSTDIR"
        );
        // 目录存在才采用：旧目录被删/磁盘拔出时回退默认目录。
        assert!(body.contains(r#"${FileExists} "$R8\*.*""#));
        // 升级提示展示自动选定的安装目录（可追溯）。
        assert!(body.contains("Install directory: $INSTDIR"));
        // 全英文策略不被破坏。
        assert!(s.is_ascii());
    }

    /// 安装前置检查：用户实测的三个失败场景都要被挡住或修好。
    ///
    /// 1. 旧版正在运行 → Windows 拒绝覆盖 exe（原来只报 `Error opening file`）；
    /// 2. 托盘退出了但服务/残留进程还占着端口 → 装完健康检查失败；
    /// 3. 端口被**别的程序**占着 → 不能替用户杀，必须告诉他谁占的。
    #[test]
    fn nsis_script_preflights_running_instances_and_ports() {
        let mut spec = BundleSpec::new("MobiHop", "0.3.1", Target::Windows);
        spec.desktop_binary = Some("mhop-desktop.exe".into());
        let script = nsis_script(&spec);

        // 复制任何文件之前先做前置检查（顺序错就等于没做）。
        let call = script
            .find("Call MobiHopPrepareInstall")
            .expect("缺少 MobiHopPrepareInstall 调用");
        let first_copy = script.find("File \"mobihop.exe\"").expect("缺少主程序");
        assert!(call < first_copy, "前置检查必须在复制文件之前");

        // 检测进程后先问用户；实际停止服务/解锁文件交给维护脚本（先优雅停服，
        // 清空失败恢复策略，再兜底强制结束并轮询文件可写）。
        assert!(script.contains("Function MobiHopPrepareInstall"));
        assert!(script.contains("tasklist.exe\" /FI \"IMAGENAME eq mobihop.exe\""));
        assert!(script.contains("tasklist.exe\" /FI \"IMAGENAME eq mhop-desktop.exe\""));
        assert!(script.contains("tasklist.exe\" /FI \"IMAGENAME eq mobihop-rd-host.exe\""));
        assert!(script.contains("taskkill.exe\" /F /T /IM $$n"));
        assert!(script.contains("sc.exe\" config $$serviceName start= disabled"));
        assert!(script.contains("sc.exe\" failure $$serviceName reset= 0 actions= \"\""));
        assert!(script.contains("Wait-FilesUnlocked"));
        assert!(script.contains("[System.IO.File]::Open"));
        assert!(script.contains("LOCKED:"));
        assert!(script.contains("-Mode install -InstallDir \"$INSTDIR\""));
        assert!(script.contains("Any active tunnel disconnects"));
        // 用户拒绝 → 中止，而不是硬装出个坏状态。
        assert!(script.contains("Installation cancelled: MobiHop is still running."));
        // 停服/解锁失败要明确报错并中止，而不是继续复制触发 NSIS 原生文件占用弹窗。
        assert!(script.contains("Setup could not stop the MobiHop service or release its files"));

        // 端口检查：写临时 ps1 → 解析 OWN / FOREIGN / FREE。
        assert!(script.contains("mh-port-check.ps1"));
        assert!(script.contains("Get-NetTCPConnection -LocalPort $$port -State Listen"));
        assert!(script.contains("Get-NetUDPEndpoint -LocalPort $$port"));
        assert!(script.contains("mh_ports_own"));
        assert!(script.contains(r#"taskkill.exe" /F /PID $R6"#));
        assert!(script.contains("mh_ports_foreign"));
        assert!(script.contains("MobiHop needs TCP 19900"));
        assert!(script.contains("Installation cancelled: a required port is in use."));
        // PowerShell 不可用（精简系统）不能让安装失败。
        assert!(script.contains("Port check finished."));
        // ps1 里的 `$` 必须转义成 `$$`，否则 NSIS 会当变量吞掉。
        assert!(script.contains("$$ErrorActionPreference"));
        // 端口冲突在安装前就明确告知（不再有安装后的健康检查回放）。
        assert!(script.contains("MobiHop needs TCP 19900"));

        // 系统命令一律用 $SYSDIR 绝对路径：开发者机器的 PATH 常把 Git 的
        // usr/bin 排在 System32 前面，裸 `find`/`tasklist` 会被 MSYS 版本截走
        // （真机实测：检测静默失效 -> 又回到「文件被占用」的老 bug）。
        assert!(script.contains(r"$SYSDIR\tasklist.exe"));
        assert!(script.contains(r"$SYSDIR\find.exe"));
        assert!(script.contains(r"$SYSDIR\taskkill.exe"));
        assert!(script.contains(r"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe"));
        assert!(!script.contains("| find /I"));
        assert!(!script.contains("cmd /c tasklist"));
        // cmd /c 后面必须再包一层引号：`cmd /c "C:\...	asklist.exe" /FI ... ---` 会被
        // cmd 当成「以带引号的路径为目录」，实测 exit 1 + "目录名称无效"，检测静默失效。
        assert!(script.contains(r#""$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR"#));

        // 旧版存在时先说明「升级」，而不是让用户以为装了个新的。
        assert!(script.contains("Function .onInit"));
        assert!(script.contains("ReadRegStr $R9 HKLM"));
        assert!(script.contains("is already installed. Setup will upgrade it to"));

        // 卸载也要「先检测、先问、拒绝就中止」；确认后由维护脚本停服、删服务、
        // 删除安装目录并验证结果；禁止使用 /REBOOTOK 静默推迟删除。
        let uninstall = script.find("Section \"Uninstall\"").unwrap();
        let uninstall_body = &script[uninstall..];
        assert!(uninstall_body.contains("Call un.MobiHopPrepareUninstall"));
        assert!(uninstall_body.contains("-Mode uninstall -InstallDir \"$INSTDIR\""));
        assert!(uninstall_body.contains("Uninstall failed (result: $R8)"));
        assert!(!uninstall_body.contains("/REBOOTOK"));
        assert!(!uninstall_body.contains("service uninstall"));
        assert!(script.contains("Function un.MobiHopPrepareUninstall"));
        assert!(script.contains("Close MobiHop and continue uninstalling?"));
        assert!(script.contains("Uninstall cancelled: MobiHop is still running."));
        // 卸载函数里的检测同样走 $SYSDIR 绝对路径 + cmd 双层引号。
        assert!(script.contains(r#""$SYSDIR\cmd.exe" /d /s /c ""$SYSDIR"#));
    }

    /// ISS-P3-01 回归：NSIS 里每一个被**执行**的系统命令都必须是 `$SYSDIR\` 绝对路径。
    /// 裸 `netsh`/`sc`/`tasklist`/`find` 会被开发者机器的 Git `usr/bin` 截走（真机实测：
    /// 检测静默失效）。管道所用的命令解释器也不能依赖 PATH。
    #[test]
    fn nsis_execs_never_bare_system_commands() {
        let spec = BundleSpec::new("MobiHop", "0.1.1", Target::Windows);
        let script = nsis_script(&spec);
        let bare = [
            "netsh", "sc", "taskkill", "tasklist", "find", "curl", "ping", "cmd",
        ];
        for raw in script.lines() {
            let line = raw.trim();
            // 只审计真正执行命令的行，跳过注释/文案/寄存器操作。
            if line.starts_with(';') {
                continue;
            }
            let executed = line.starts_with("nsExec::")
                || line.starts_with("ExecWait")
                || line.starts_with("Exec ");
            if !executed {
                continue;
            }
            // 取单引号包裹的命令体。
            let quoted = match (line.find('\''), line.rfind('\'')) {
                (Some(a), Some(b)) if b > a => &line[a + 1..b],
                _ => continue,
            };
            for tool in bare {
                let as_bare_head = format!("{tool} ");
                let as_pipe = format!("| {tool} ");
                let is_bare = quoted.starts_with(&as_bare_head)
                    || quoted.contains(&as_pipe)
                    || quoted.contains(&format!("&& {tool} "))
                    || quoted.contains(&format!("; {tool} "));
                if is_bare {
                    panic!("发现裸系统命令 `{tool}`（应写 $SYSDIR\\{tool}.exe）：{line}");
                }
                // 出现 `{tool}` 时必须是 `\{tool}.exe"` 形式（带 $SYSDIR 前缀）。
                let mut rest: &str = quoted;
                while let Some(pos) = rest.find(tool) {
                    let before = &rest[..pos];
                    let after = &rest[pos + tool.len()..];
                    assert!(
                        before.ends_with("$SYSDIR\\") && after.starts_with(".exe"),
                        "系统命令 {tool} 必须以 \"$SYSDIR\\{tool}.exe\" 出现：{line}"
                    );
                    rest = after;
                }
            }
        }
    }

    #[test]
    fn port_check_script_only_uses_nsis_safe_characters() {
        let script = nsis_port_check_script();
        // FileWrite 用单引号包裹，内容里再出现单引号就会截断脚本。
        for line in script.lines() {
            let body = line.trim_start();
            if let Some(rest) = body.strip_prefix("FileWrite $9 '") {
                assert_eq!(
                    rest.matches("'").count(),
                    1,
                    "FileWrite 单引号转义错误：{line}"
                );
            }
        }
    }

    #[test]
    fn nsis_script_is_written_with_utf8_bom() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        let dir = std::env::temp_dir().join(format!("mh-bundle-bom-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("setup.nsi");
        write_nsis_script(&path, &spec).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(
            &bytes[..3],
            &[0xEF, 0xBB, 0xBF],
            "NSIS 脚本须显式 UTF-8 BOM"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn deb_control_has_required_fields() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        let c = deb_control(&spec);
        assert!(c.starts_with("Package: mobihop"));
        assert!(c.contains("Version: 0.0.1"));
        assert!(c.contains("Architecture:"));
        assert!(c.contains("Depends:"));
        assert!(c.contains("Maintainer: MobiHop <xmwengxing>"));
        assert!(!c.contains("example.invalid"), "不得保留占位 Maintainer");
    }

    #[test]
    fn deb_arch_maps_cross_targets_to_debian_names() {
        // 群晖 armv7 DSM 设备必须打成 armhf，否则 dpkg 直接拒装。
        assert_eq!(deb_arch_for("arm"), "armhf");
        assert_eq!(deb_arch_for("armv7"), "armhf");
        assert_eq!(deb_arch_for("aarch64"), "arm64");
        assert_eq!(deb_arch_for("x86_64"), "amd64");
        assert_eq!(deb_arch_for("x86"), "i386");
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        let c = deb_control_for(&spec, "armhf");
        assert!(c.contains("Architecture: armhf"));
        // armv7 sysroot 是 glibc 2.28，不能声明 2.31（否则老龄 NAS 上 dpkg 依赖校验失败）。
        assert!(c.contains("Depends: libc6 (>= 2.28)"));
        assert!(deb_control_for(&spec, "amd64").contains("Depends: libc6 (>= 2.31)"));
    }

    #[test]
    fn deb_postinst_creates_dedicated_user_and_fixes_systemd_path() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        let p = deb_postinst(&spec);
        assert!(p.contains("useradd --system"), "须创建专用系统用户");
        assert!(p.contains("chown -R mobihop:mobihop"), "数据目录归服务用户");
        assert!(
            p.contains("/lib/systemd/system/mobihop.service"),
            "systemd 单元在 /lib/systemd/system"
        );
        assert!(!p.contains("/etc/systemd/system/mobihop.service"));
        assert!(
            p.contains("install -m 0660 -o root -g mobihop /etc/mobihop/node.toml.default"),
            "首次安装必须从默认配置生成可读的 node.toml"
        );
        assert!(
            p.contains("[ ! -e /etc/mobihop/node.toml ]"),
            "升级不得覆盖已有配置"
        );
        // Linux 完整版：数据目录 0750 + token 0640 root:mobihop-rpc（仅访问组可读），日志目录独立。
        assert!(
            p.contains("chmod 0750 /var/lib/mobihop"),
            "数据目录须收紧到访问组（0750）"
        );
        assert!(
            p.contains("chmod 0640 /var/lib/mobihop/mhop-rpc.token"),
            "升级时须把已有 token 收紧到 0640 访问组"
        );
        assert!(p.contains("mkdir -p /var/lib/mobihop /var/log/mobihop"));
        assert!(
            p.contains("systemctl enable mobihop.service")
                && p.contains("systemctl restart mobihop.service"),
            "安装后启用并立即启动服务"
        );
    }

    #[test]
    fn systemd_unit_runs_as_root_with_append_logs() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        let u = deb_systemd_unit(&spec);
        assert!(u.contains("ExecStart=/usr/bin/mobihop up --config /etc/mobihop/node.toml"));
        assert!(u.contains("Environment=MHOP_SERVICE_MODE=1"));
        assert!(u.contains("WorkingDirectory=/var/lib/mobihop"));
        // 服务以 root 运行（与 Windows LocalSystem / macOS root 对齐，
        // 为 remote-desktop 进入用户图形会话保留切 uid 能力）。
        assert!(!u.contains("User=mobihop"), "不得再以 mobihop 用户运行");
        assert!(!u.contains("AmbientCapabilities"), "root 无需 ambient cap");
        assert!(!u.contains("CapabilityBoundingSet"));
        assert!(u.contains("StandardOutput=append:/var/log/mobihop/node.log"));
        assert!(u.contains("StandardError=append:/var/log/mobihop/node.err.log"));
        assert!(u.contains("ReadWritePaths=/var/lib/mobihop /etc/mobihop /var/log/mobihop"));
        assert!(u.contains("ProtectSystem=strict"));
        assert!(u.contains("ProtectHome=false"));
        assert!(u.contains("Restart=always"));
    }

    #[test]
    fn deb_postrm_disables_service_without_deleting_data() {
        let p = deb_postrm();
        assert!(p.contains("systemctl disable mobihop.service"));
        assert!(p.contains("remove|purge"));
        assert!(!p.contains("rm -rf"), "postrm 不得删除用户配置与数据");
    }

    #[test]
    fn deb_control_appends_extra_depends_and_recommends() {
        let mut spec = BundleSpec::new("MobiHop", "0.2.0", Target::Linux);
        spec.desktop_binary = Some("mhop-desktop".into());
        spec.extra_depends = vec![
            "libwebkit2gtk-4.1-0".into(),
            "libgtk-3-0t64 | libgtk-3-0".into(),
        ];
        spec.extra_recommends = vec!["gstreamer1.0-tools".into()];
        spec.libc_floor = Some("2.39".into());
        let c = deb_control_for(&spec, "amd64");
        assert!(
            c.contains("Depends: libc6 (>= 2.39), libwebkit2gtk-4.1-0, libgtk-3-0t64 | libgtk-3-0")
        );
        assert!(c.contains("Recommends: gstreamer1.0-tools"));
        // 未设置时保持旧形态（armhf CLI-only 依赖不变）。
        let plain = deb_control_for(&BundleSpec::new("MobiHop", "0.2.0", Target::Linux), "amd64");
        assert!(plain.contains("Depends: libc6 (>= 2.31)\n"));
        assert!(!plain.contains("Recommends:"));
    }

    #[test]
    fn default_config_starts_unconfigured() {
        let c = default_config();
        // 首启不得自带任何网络（真机反馈：安装后凭空出现一个网络，且不在档案里）。
        assert!(!c.contains("CHANGE-ME"), "模板占位符会被当成真实凭据");
        assert!(c.contains("network_name = \"\""));
        assert!(c.contains("psk = \"\""));
        assert!(c.contains("local_api_listen"), "应提示控制 API 默认关闭");
        assert!(
            c.contains("# local_api_listen"),
            "守护进程默认配置中本地 API 应保持注释"
        );
    }

    #[test]
    fn client_config_enables_local_api_for_tray() {
        let c = default_client_config();
        assert!(!c.contains("CHANGE-ME"));
        assert!(c.contains("network_name = \"\""));
        assert!(
            c.lines()
                .any(|l| l.trim() == "local_api_listen = \"127.0.0.1:19900\""),
            "客户端配置必须启用回环 API（托盘依赖）"
        );
        assert!(!c.contains("# local_api_listen"), "不应被注释掉");
    }

    #[test]
    fn default_config_sets_platform_data_dir() {
        // 空 data_dir 会让密钥落进当前工作目录（实测把 identity.key 写进仓库根）。
        let win = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        assert!(
            win.default_config
                .contains("data_dir = 'C:\\ProgramData\\MobiHop\\data'"),
            "Windows 配置应指向 ProgramData（TOML 字面量单引号）: {}",
            win.default_config
        );
        let linux = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        assert!(
            linux
                .default_config
                .contains("data_dir = '/var/lib/mobihop'"),
            "Linux 配置应指向 /var/lib/mobihop"
        );
        assert!(
            !win.default_config.contains("data_dir = ''"),
            "不得留空 data_dir"
        );
    }

    #[test]
    fn generated_configs_are_valid_toml() {
        // 关键回归：Windows 反斜杠路径若写成 TOML 基本字符串（双引号）会因
        // `\P` 非法转义而解析失败；必须用字面量单引号。用真实解析器验证。
        for target in [Target::Windows, Target::Linux] {
            let spec = BundleSpec::new("MobiHop", "0.0.1", target);
            let parsed: toml::Value = toml::from_str(&spec.default_config)
                .unwrap_or_else(|e| panic!("{target:?} 默认配置不是合法 TOML: {e}"));
            assert!(
                parsed
                    .get("data_dir")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty()),
                "{target:?} 的 data_dir 必须非空"
            );
            let client = default_client_config_for(&spec.data_dir);
            let parsed_client: toml::Value = toml::from_str(&client)
                .unwrap_or_else(|e| panic!("{target:?} 客户端配置不是合法 TOML: {e}"));
            assert!(parsed_client.get("local_api_listen").is_some());
        }
    }

    #[test]
    fn desktop_bundle_ships_tray_and_launches_it() {
        let mut spec = BundleSpec::new("MobiHop", "0.0.1", Target::Windows);
        spec.desktop_binary = Some("mhop-desktop.exe".into());
        let s = nsis_script(&spec);
        assert!(s.contains("File \"mhop-desktop.exe\""), "须打包托盘客户端");
        assert!(
            s.contains("MUI_FINISHPAGE_RUN \"$INSTDIR\\mhop-desktop.exe\""),
            "完成页应启动托盘而非守护进程"
        );
        assert!(
            s.contains(r#"taskkill.exe" /F /T /IM $$n"#),
            "卸载要求强制结束托盘等残留进程（只 /IM 会静默失败）"
        );
        assert!(s.contains(r#""mhop-desktop.exe", "mobihop.exe", "mobihop-rd-host.exe""#));
        assert!(!s.contains("/REBOOTOK"));
    }

    #[test]
    fn deb_desktop_and_autostart_entries_launch_tray() {
        let mut spec = BundleSpec::new("MobiHop", "0.2.0", Target::Linux);
        // CLI-only（armhf）时保持旧行为：菜单入口指向守护进程，不产生桌面托盘自启。
        let cli = deb_desktop_entry(&spec);
        assert!(cli.contains("Exec=mobihop\n"));
        assert!(cli.contains("Icon=mobihop\n"));
        assert!(deb_autostart_entry(&spec).is_empty());

        spec.desktop_binary = Some("mhop-desktop".into());
        let desk = deb_desktop_entry(&spec);
        assert!(desk.contains("Exec=mhop-desktop\n"));
        assert!(desk.contains("Icon=mobihop\n"));
        assert!(desk.contains("Terminal=false"));
        let auto = deb_autostart_entry(&spec);
        assert!(auto.contains("Exec=mhop-desktop --silent\n"));
        assert!(auto.contains("X-GNOME-Autostart-enabled=true"));
    }

    #[test]
    fn artifact_stem_includes_platform() {
        let spec = BundleSpec::new("MobiHop", "1.2.3", Target::Linux);
        assert_eq!(spec.artifact_stem(), "MobiHop-1.2.3-linux");
    }

    #[test]
    fn appimage_layout_has_required_dirs() {
        let spec = BundleSpec::new("MobiHop", "0.0.1", Target::Linux);
        let dirs = appimage_dirs(&spec);
        assert!(dirs.iter().any(|d| d.ends_with("usr/bin")));
        assert!(dirs.iter().any(|d| d.contains("applications")));
    }

    #[test]
    fn clean_install_has_no_default_network_and_uninstall_preserves_userdata() {
        let spec = BundleSpec::new("MobiHop", "0.2.0", Target::Windows);
        for cfg in [
            default_config_for(&spec.data_dir),
            default_client_config_for(&spec.data_dir),
        ] {
            let parsed: toml::Value = toml::from_str(&cfg).unwrap();
            assert_eq!(
                parsed.get("network_name").and_then(|v| v.as_str()),
                Some(""),
                "首次安装默认配置不得自带网络名"
            );
            assert_eq!(
                parsed.get("psk").and_then(|v| v.as_str()),
                Some(""),
                "首次安装默认配置不得自带入网凭据"
            );
        }
        let script = nsis_script(&spec);
        assert!(
            !script.contains(r#"RMDir /r "$R1\MobiHop""#),
            "卸载不得删除用户数据目录（重装必须保留组网参数与身份）"
        );
        assert!(
            script.contains("NEVER deleted by uninstall"),
            "卸载脚本应明确数据永久保留约定"
        );
    }
}
