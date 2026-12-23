//! 零信任沙箱策略（Harmony H1）。
//!
//! 策略采用零信任默认拒绝基线。
//!
//! **设计原则**：
//! - **默认拒绝** —— 未显式授权的操作一律拒绝，并给出**可解释的拒绝原因**；
//! - **路径规范化 + 文件系统真实名双重校验** —— 目录遍历（`..`）、符号链接 / junction
//!   逃逸、8.3 短名与大小写别名、绝对路径绕过都必须在**规范化之后**再校验，并且
//!   对**存在的目标**用 `canonicalize` 复核真实路径仍落在授权目录内
//!   （词法折叠挡不住符号链接，见 `check_path` 与 AUD-AGT-02）；
//! - **命令按 argv 词元判定，与实际执行一致** —— `check_command_argv` 先做词法切分，
//!   拒绝一切 shell 复合语句/元字符（`&&`、`||`、`;`、`|`、重定向、反引号、`$()`），
//!   白/黑名单按**词元**而不是字符串前缀匹配；执行侧（`tools::run_argv`）直接按
//!   argv 启动，绝不把整串命令交给 shell 解释（ISS-P0-04 的根因修复点）。
//!   **裸程序名条目不得凭「同名可执行文件」命中任意路径**：带路径分隔符的
//!   argv[0] 只能被同样带路径的显式条目按分量比较放行（Windows 大小写不敏感、
//!   Unix 大小写敏感），防止 `C:\evil\echo.exe` 这类同名伪造借道白名单。
//! - **命令按语义拦截** —— 高危命令（删除数据、提权、凭据提取、网络/防火墙变更）
//!   即使用户在白名单里也会被拦（除非显式提权放行）；
//! - **密钥隔离** —— 模型 API Key / 登录凭据 / SSH 私钥等**留在目标设备**：
//!   MobiHop 不收集、不传输、不入库（见 §5 策略表「提取密码、密钥、浏览器凭据 → 默认禁止」）。

use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 工具权限级别 —— **复用协议层定义**（能力宣告与本地沙箱共用同一套档位，
/// 避免两处定义漂移；见 `mobihop_proto::agent::ToolPermission`）。
pub use mobihop_proto::agent::ToolPermission;

/// 目录授权模式。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DirMode {
    /// 只读。
    ReadOnly,
    /// 读写。
    ReadWrite,
}

impl DirMode {
    /// 是否允许写入。
    pub fn allows_write(self) -> bool {
        matches!(self, DirMode::ReadWrite)
    }

    /// 文本形式（用于审计与界面）。
    pub fn as_str(self) -> &'static str {
        match self {
            DirMode::ReadOnly => "read-only",
            DirMode::ReadWrite => "read-write",
        }
    }
}

/// 沙箱策略。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// 允许访问的目录白名单（路径 → 模式）。
    #[serde(default)]
    pub allowed_dirs: Vec<AllowedDir>,
    /// 命令过滤策略。
    #[serde(default)]
    pub command_filter: CommandFilter,
    /// 是否允许剪贴板操作。
    #[serde(default)]
    pub allow_clipboard: bool,
    /// E-6：子进程超时（毫秒）；`None` = 执行器缺省 30s。
    #[serde(default)]
    pub command_timeout_ms: Option<u64>,
    /// E-6：单次工具输出上限（字节）；`None` = 执行器缺省 64 KiB。
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
}

/// 一条目录授权。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AllowedDir {
    /// 目录路径。
    pub path: PathBuf,
    /// 授权模式。
    pub mode: DirMode,
}

/// 命令过滤策略。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommandFilter {
    /// 只读模式：只允许**不产生副作用**的命令族。
    #[serde(default)]
    pub read_only: bool,
    /// 额外允许的命令白名单（精确命令名或前缀）。
    #[serde(default)]
    pub allow_list: Vec<String>,
    /// 高危命令黑名单（**优先级高于白名单**）。
    #[serde(default)]
    pub deny_list: Vec<String>,
    /// 是否允许写操作类命令（`rm`、`mv`、`>` 重定向等）。
    #[serde(default)]
    pub allow_write_commands: bool,
}

impl CommandFilter {
    /// 匹配黑名单，返回命中的**原因**（条目原文）。
    ///
    /// 规则：
    /// - 含空格的条目按**子串**匹配（如 `cat /etc/shadow`）—— 命中整条命令；
    /// - 其余按**命令基础名**精确匹配（如 `rm` 命中 `rm -rf /`）。
    ///
    /// P0-4：比较一律大小写不敏感（Windows 命令名不区分大小写），并剥掉
    /// `.exe/.com/.bat/.cmd` 后缀（`DEL` / `Del.Exe` / `rm.EXE` 都必须命中 `del` / `rm`）。
    pub fn match_deny(&self, cmd: &str, base: &str) -> Option<String> {
        let base_lower = strip_executable_suffix(&base.to_ascii_lowercase());
        let cmd_lower = cmd.to_lowercase();
        for entry in &self.deny_list {
            if entry.contains(' ') {
                if cmd_lower.contains(&entry.to_lowercase()) {
                    return Some(entry.clone());
                }
            } else {
                let entry_lower = entry.to_ascii_lowercase();
                let entry_name = strip_executable_suffix(&entry_lower);
                if base_lower == entry_name {
                    return Some(entry.clone());
                }
            }
        }
        None
    }
}

impl Default for CommandFilter {
    fn default() -> Self {
        // **默认取最严**：只读 + 拦截高危 + 不允许写操作命令。
        Self {
            read_only: true,
            allow_list: Vec::new(),
            deny_list: default_deny_list(),
            allow_write_commands: false,
        }
    }
}

/// 默认高危命令黑名单（跨平台，覆盖可行性分析「删除目录 / 提权 / 凭据提取 / 网络与防火墙变更」）。
///
/// **黑名单优先于白名单** —— 即使用户显式把某命令加进白名单，命中黑名单仍被拒
/// （除非把 [`CommandFilter::deny_list`] 整个改掉，那是显式的策略决定）。
pub fn default_deny_list() -> Vec<String> {
    vec![
        // 删除 / 清理数据
        "rm",
        "rmdir",
        "del",
        "erase",
        "rd",
        "rmdir /s",
        "format",
        "mkfs",
        "dd",
        "shred",
        // 提权 / 权限变更
        "chmod",
        "chown",
        "chgrp",
        "setfacl",
        "runas",
        "sudo",
        "su",
        "doas",
        "pkexec",
        "icacls",
        "takeown",
        // 凭据 / 密钥提取
        "ssh-keygen",
        "cat /etc/shadow",
        "shadow",
        "credentials",
        "keychain",
        "secret",
        "gpg",
        "openssl",
        "net use",
        "cmdkey",
        "vault",
        "aws configure",
        "aws-vault",
        // 网络 / 防火墙变更
        "iptables",
        "ip6tables",
        "nft",
        "ufw",
        "firewall-cmd",
        "netsh advfirewall",
        "route",
        "ifconfig",
        "ip link set",
        "systemctl stop",
        "service stop",
        // 关机 / 重启
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "init 0",
        // 进程/系统篡改
        "kill -9",
        "killall",
        "pkill",
        "systemctl disable",
        "crontab",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// 只读模式下允许的命令族（无副作用或只读取**进程自身/系统元信息**）。
///
/// P0-4：**不得**包含可读取任意路径文件的命令（`cat` / `type` / `head` / `tail` /
/// `grep` / `find` / `fd` / `sort` / `diff` / `jq` ...）。命令沙箱只校验 argv，
/// 不约束这些命令参数里的文件路径，放进只读白名单等于让任意文件读取绕过目录白名单
/// （`cat ~/.ssh/id_rsa`、`grep -r key /` 等）。同理也不放 `git diff/log/show/status`：
/// `git diff --no-index` 可读任意文件，`textconv`/`diff.external`/`core.fsmonitor`
/// 会执行外部命令。文件读取统一走 `fs_read`（带目录沙箱）。
pub fn read_only_allow_list() -> Vec<String> {
    vec![
        "pwd", "ls", "dir", "echo", "ps", "top", "uptime", "date", "whoami", "id", "uname",
        "hostname", "which", "whereis", "ip addr", "ip route", "ifconfig", "ping",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// 去掉可执行文件后缀（Windows 命令解析不区分大小写且可省略/替换扩展名）。
fn strip_executable_suffix(name: &str) -> String {
    for suffix in [".exe", ".com", ".bat", ".cmd"] {
        if let Some(stripped) = name.strip_suffix(suffix) {
            return stripped.to_string();
        }
    }
    name.to_string()
}

/// 沙箱判定错误（**每条都带可解释原因** —— 便于审计与界面展示）。
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum SandboxError {
    #[error("路径不在授权目录白名单内: {path}")]
    PathNotAllowed { path: String },
    #[error("目录 {path} 仅授权只读，写操作被拒绝")]
    WriteNotAllowed { path: String },
    #[error("路径穿越被拒绝: {path}")]
    PathTraversal { path: String },
    #[error("命令被高危黑名单拦截: {command}（原因: {reason}）")]
    DangerousCommand { command: String, reason: String },
    #[error("命令含 shell 复合语句/元字符，沙箱按 argv 直接执行不支持该语法: {command}（原因: {reason}）")]
    ShellSyntax { command: String, reason: String },
    #[error("命令不在白名单内: {command}")]
    CommandNotAllowed { command: String },
    #[error("只读模式下不允许写操作命令: {command}")]
    WriteCommandInReadOnly { command: String },
    #[error("功能未启用: {feature}")]
    FeatureDisabled { feature: String },
    #[error("IO 失败: {0}")]
    Io(String),
}

impl SandboxPolicy {
    /// 校验路径是否在授权目录内，并返回**规范化**后的路径。
    ///
    /// 判定步骤（顺序不可颠倒）：
    /// 1. **规范化**：`..` 折叠、`.` 去除、重复分隔符归一；
    /// 2. **绝对化**：相对路径以当前工作目录为基准；
    /// 3. **逐条比对**授权目录：规范化后的路径必须是授权目录的**子路径**
    ///    （按路径分量比较，Windows 忽略大小写，避免 `/a/bc` 误配 `/a/b`）；
    /// 4. **写操作**额外要求该条授权为 `ReadWrite`。
    ///
    /// > 注意：`starts_with` 按**路径分量**比较，不是字符串前缀 —— 这是防
    /// > `/data/secret` 被 `/data` 授权目录意外放行的关键。
    pub fn check_path(&self, raw: &Path, write: bool) -> Result<PathBuf, SandboxError> {
        // 1) 规范化（消除 `..` / `.`）。
        let normalized = normalize_path(raw);
        // 2) 词法粗筛：至少要落在某个授权目录（或其子路径）内。真正的权限与边界
        //    判定在 `verify_real_path` 里按 canonicalize 后的真实路径完成。
        let lexically_allowed = self.allowed_dirs.iter().any(|allowed| {
            let base = normalize_path(&allowed.path);
            path_components_match(&normalized, &base, cfg!(windows))
        });
        if !lexically_allowed {
            // 未命中：区分「路径穿越」与「不在白名单」—— 前者更具体，便于审计。
            if contains_traversal(raw) {
                return Err(SandboxError::PathTraversal {
                    path: raw.display().to_string(),
                });
            }
            return Err(SandboxError::PathNotAllowed {
                path: normalized.display().to_string(),
            });
        }
        // 3) P0-4：canonicalize 后按**真实路径**重新匹配最具体的授权目录并裁决读写权限
        //    （Windows 目录名大小写不敏感）。这样只读目录里的符号链接指向可写目录时，
        //    权限按真实目标所在目录计算，而不是沿用链接所在（只读）条目的权限。
        self.verify_real_path(&normalized, write)
    }

    /// 文件系统真实名复核（ISS-P1-04）：词法折叠挡不住**授权目录内的符号链接 /
    /// junction / 8.3 短名**，必须让 `canonicalize` 说出真相。
    ///
    /// 判定（不存在/无法解析的目录项一律**保守拒绝**，不做词法回退）：
    /// - 目标存在 → `canonicalize` 目标本身；
    /// - 目标不存在（典型为新建文件）→ 向上找**最近的已存在祖先**做 `canonicalize`，
    ///   再把缺失的尾段拼回去；悬空链接 / 无法解析的中间项 → 保守拒绝；
    /// - 无法解析真实路径的无关授权目录（如暂时离线的移动盘）跳过、不拖垮其它有效
    ///   授权目录；只有**全部**授权基目录都无法解析时才返回 Io 错误（保守拒绝，
    ///   不回退词法判定 —— 词法回退会把「校验时刻已不可信」的路径放行）。
    /// - 两者再做分量级包含比较（Windows 忽略大小写），并选出**真实路径**上最具体的
    ///   授权条目来裁决写权限（P0-4）。
    ///
    /// **TOCTOU 保证的边界**：本函数给出的是「校验时刻」的真实路径结论。std 文件
    /// API 无法以 `openat(O_NOFOLLOW)` 方式原子打开，`fs_read`/`fs_write` 在校验通过
    /// 后按路径重新解析 —— 若攻击者能在校验与打开之间把已校验路径的某分量换成
    /// 符号链接，仍可能指向目录外对象。本沙箱承诺：对校验时刻已存在的链接 /
    /// junction / 短名完全阻断；对「校验后并发替换」的竞态不做承诺，靠部署层缓解
    /// （授权目录仅守护进程账号可写，攻击者无替换能力）。
    fn verify_real_path(&self, normalized: &Path, write: bool) -> Result<PathBuf, SandboxError> {
        let real_target = canonical_with_missing_tail(normalized)?;
        let mut best: Option<(usize, bool)> = None;
        let mut resolved_bases = 0usize;
        let mut first_base_err: Option<SandboxError> = None;
        for allowed in &self.allowed_dirs {
            let base = normalize_path(&allowed.path);
            let real_base = match canonical_with_missing_tail(&base) {
                Ok(rb) => {
                    resolved_bases += 1;
                    rb
                }
                Err(e) => {
                    if first_base_err.is_none() {
                        first_base_err = Some(SandboxError::Io(format!(
                            "授权目录基路径无法解析（保守拒绝）: {e}"
                        )));
                    }
                    continue;
                }
            };
            if !path_within(&real_target, &real_base) {
                continue;
            }
            let depth = real_base.components().count();
            let writable = allowed.mode.allows_write();
            let better = match best {
                None => true,
                Some((best_depth, best_writable)) => {
                    depth > best_depth || (depth == best_depth && writable && !best_writable)
                }
            };
            if better {
                best = Some((depth, writable));
            }
        }
        if let Some(err) = first_base_err.filter(|_| resolved_bases == 0) {
            return Err(err);
        }
        let Some((_, writable)) = best else {
            return Err(SandboxError::PathTraversal {
                path: normalized.display().to_string(),
            });
        };
        if write && !writable {
            return Err(SandboxError::WriteNotAllowed {
                path: normalized.display().to_string(),
            });
        }
        Ok(real_target)
    }
    /// 判定某条授权是否覆盖给定路径（只读判定，不考虑写）。
    pub fn path_allowed(&self, raw: &Path) -> bool {
        let normalized = normalize_path(raw);
        self.allowed_dirs
            .iter()
            .any(|a| normalized.starts_with(normalize_path(&a.path)))
    }

    /// 校验命令是否允许执行，并返回**实际将被执行的 argv 词元**。
    ///
    /// 判定顺序（**黑名单优先**）：
    /// 0. **词法切分**：未闭合引号、shell 复合语句/元字符（`&&`、`||`、`;`、`|`、
    ///    `<`、`>`、`(`、`)`、反引号、`$()`、换行）直接拒绝 —— 执行侧按 argv 直执，
    ///    检查与执行必须同口径（ISS-P0-04）；
    /// 1. **高危黑名单** → 拒绝（返回具体原因）；
    /// 2. **写操作类命令**且 `allow_write_commands == false` → 拒绝；
    /// 3. **只读模式** → 命令必须在只读允许族内；
    /// 4. **显式白名单** → 允许；
    /// 5. 其余 → 拒绝（默认拒绝）。
    ///
    /// 白/黑名单匹配按**词元序列前缀**而不是字符串 `starts_with`，
    /// 堵住 `echo_badprog`（前缀命中 `echo`）这类伪命中。
    pub fn check_command_argv(&self, command: &str) -> Result<Vec<String>, SandboxError> {
        let cmd = command.trim();
        let tokens = tokenize_command(cmd)?;
        let base = command_basename(&tokens[0]);
        // 规范化后的命令串只用于含空格的黑名单条目子串匹配。
        let joined = tokens.join(" ");

        // 1) 高危黑名单（优先于一切）。
        if let Some(reason) = self.command_filter.match_deny(&joined, &base) {
            return Err(SandboxError::DangerousCommand {
                command: cmd.to_string(),
                reason,
            });
        }
        // 2) 写操作类命令。
        if !self.command_filter.allow_write_commands && is_write_command(&base) {
            return Err(SandboxError::WriteCommandInReadOnly {
                command: cmd.to_string(),
            });
        }
        // 3) 只读模式：必须在只读允许族内。
        if self.command_filter.read_only {
            if read_only_allow_list()
                .iter()
                .any(|a| tokens_match_prefix(&tokens, a))
            {
                // 只读允许族里仍有带写副作用/执行子命令的参数（如 `find -delete`、
                // `find -exec`、`sort -o`）：只读模式下按高危命令拒绝。
                if let Some(reason) = readonly_args_unsafe(&tokens) {
                    return Err(SandboxError::DangerousCommand {
                        command: cmd.to_string(),
                        reason: reason.to_string(),
                    });
                }
                return Ok(tokens);
            }
            // 4) 显式白名单（只读模式下同样做参数级副作用拦截）。
            if self
                .command_filter
                .allow_list
                .iter()
                .any(|a| tokens_match_prefix(&tokens, a))
            {
                if let Some(reason) = readonly_args_unsafe(&tokens) {
                    return Err(SandboxError::DangerousCommand {
                        command: cmd.to_string(),
                        reason: reason.to_string(),
                    });
                }
                return Ok(tokens);
            }
            return Err(SandboxError::CommandNotAllowed {
                command: cmd.to_string(),
            });
        }
        // 非只读模式：显式白名单即可（黑名单仍已拦截）。
        if self
            .command_filter
            .allow_list
            .iter()
            .any(|a| tokens_match_prefix(&tokens, a))
        {
            return Ok(tokens);
        }
        Err(SandboxError::CommandNotAllowed {
            command: cmd.to_string(),
        })
    }

    /// 兼容旧签名：只判定不返回词元（内部走 [`Self::check_command_argv`]）。
    pub fn check_command(&self, command: &str) -> Result<(), SandboxError> {
        self.check_command_argv(command).map(|_| ())
    }
}

/// 规范化路径：折叠 `..`、去掉 `.`、归一化分隔符。
///
/// **Windows 注意**：路径前缀（`C:`）与根（`\`）必须**原样保留** ——
/// 丢掉盘符会让路径失效（子进程 `cwd` 报「目录名称无效」）。
///
/// **不做**符号链接解析（那由 [`SandboxPolicy::check_path`] 里的真实名复核完成；
/// 本函数只做纯词法折叠，供无盘环境的路径比较使用）。
pub fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // 只有当 out 里**已无可回退的普通段**时才忽略 `..`
                // （已在根上，如 Unix 的 `/..` 或 Windows 的 `C:\..`）——
                // 否则正常回退（`C:\home\u\projects\..` → `C:\home\u`）。
                let has_normal = out.components().any(|c| matches!(c, Component::Normal(_)));
                if has_normal {
                    out.pop();
                } else if !out
                    .components()
                    .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
                {
                    // 相对路径且已到起点 → 保留 `..`（由调用方的白名单判定兜底）。
                    out.push("..");
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                out.push(comp.as_os_str());
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// 路径是否含 `..` 分量。
pub fn contains_traversal(path: &Path) -> bool {
    path.components().any(|c| matches!(c, Component::ParentDir))
}

/// 对已存在对象取真实名；对不存在的尾段，向上找最近已存在的祖先 `canonicalize`
/// 后拼回缺失分量（典型：新建文件写盘前的校验）。
///
/// **保守性（本轮返修）**：
/// - 存在性探测用 [`std::fs::symlink_metadata`]（不跟随末级符号链接）：悬空链接按「存在但无法
///   解析」对待 —— `exists()` 会把悬空链接当成「不存在」从而把它当作缺失尾段
///   词法拼接，链接名得以绕过真实名复核；
/// - 逐层上溯到路径顶端仍找不到任何已存在祖先（相对路径起点 / 整链缺失）→
///   保守拒绝，不再回退「按词法结果返回」；
/// - 中间任一层存在性探测出错（权限等）→ 保守拒绝。
fn canonical_with_missing_tail(path: &Path) -> Result<PathBuf, SandboxError> {
    match std::fs::canonicalize(path) {
        Ok(real) => return Ok(real),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SandboxError::Io(format!(
                "解析真实路径失败（保守拒绝）: {path:?}: {err}"
            )))
        }
    }
    // 逐层向上找第一个存在的祖先。
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    loop {
        match std::fs::symlink_metadata(&cur) {
            Ok(_) => break,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(SandboxError::Io(format!(
                    "探测路径存在性失败（保守拒绝）: {path:?}: {err}"
                )))
            }
        }
        match cur.file_name() {
            Some(name) => {
                missing_tail.push(name.to_os_string());
                cur = match cur.parent() {
                    Some(p) => p.to_path_buf(),
                    None => {
                        // 到达路径顶端仍无任何已存在祖先：保守拒绝（写入本会因
                        // 父目录缺失失败，读取也无对象可读，无需词法回退）。
                        return Err(SandboxError::Io(format!(
                            "路径无任何已存在祖先目录（拒绝词法回退）: {path:?}"
                        )));
                    }
                };
            }
            None => {
                return Err(SandboxError::Io(format!(
                    "路径无任何已存在祖先目录（拒绝词法回退）: {path:?}"
                )))
            }
        }
    }
    let real_ancestor = std::fs::canonicalize(&cur)
        .map_err(|err| SandboxError::Io(format!("解析祖先真实路径失败: {cur:?}: {err}")))?;
    let mut out = real_ancestor;
    for name in missing_tail.iter().rev() {
        // 入参已词法折叠（无 `..`），file_name 只会产出普通分量，直接拼回。
        out.push(name);
    }
    Ok(out)
}

/// 分量级包含判断；Windows 上不区分大小写（NTFS 默认大小写不敏感，且真实名与
/// 用户拼写大小写可能不同）。两个入参都应是 canonical（或已折叠词法）后的路径。
fn path_within(child: &Path, base: &Path) -> bool {
    path_components_match(child, base, cfg!(windows))
}

/// 分量级前缀比较；`case_insensitive` 仅影响 ASCII 大小写（Windows 用，Unix 保留
/// 大小写敏感语义）。两个入参都应是 canonical（或已折叠词法）后的路径。
fn path_components_match(child: &Path, base: &Path, case_insensitive: bool) -> bool {
    let canon = |p: &Path| -> Vec<String> {
        p.components()
            .map(|c| {
                let s = c.as_os_str().to_string_lossy();
                if case_insensitive {
                    s.to_ascii_lowercase()
                } else {
                    s.into_owned()
                }
            })
            .collect()
    };
    let base_c = canon(base);
    let child_c = canon(child);
    base_c.len() <= child_c.len() && base_c.iter().zip(child_c.iter()).all(|(b, c)| b == c)
}

/// 只读允许族中「命令名只读、但某些参数会产生副作用」的拦截。
///
/// 只读模式承诺「只允许不产生副作用的命令族」，但以下命令在 argv 直执时可由
/// 参数自行写文件或派生任意子进程，必须在参数层拒绝：
/// - `find -exec/-execdir/-ok/-okdir`（执行任意程序，等同绕过命令白名单）、
///   `-delete`、`-fprint/-fprint0/-fprintf/-fls`（写文件）；
/// - `sort -o/--output`、`--compress-program`（写文件 / 执行外部程序）；
/// - `tree -o`、`date -s/--set`（写文件 / 改系统时间）；
/// - `uniq INPUT OUTPUT`（第二个位置参数是输出文件）。
fn short_flag_cluster_contains(arg: &str, flag: char) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    !rest.starts_with('-') && rest.chars().any(|c| c == flag)
}

/// GNU getopt_long / git parse-options 支持唯一长选项前缀缩写（`--out=x` → `--output=x`）。
fn long_option_matches_prefix(arg: &str, long: &str) -> bool {
    let Some(body) = arg.strip_prefix("--") else {
        return false;
    };
    if body.starts_with('-') {
        return false;
    }
    let name = body.split('=').next().unwrap_or("");
    !name.is_empty() && long.starts_with(name)
}

fn is_git_unsafe_readonly_arg(a: &str) -> bool {
    if a == "-c" || (a.starts_with("-c") && !a.starts_with("--") && a.len() > 2) {
        return true;
    }
    if short_flag_cluster_contains(a, 'o') {
        return true;
    }
    long_option_matches_prefix(a, "output")
        || long_option_matches_prefix(a, "no-index")
        || long_option_matches_prefix(a, "ext-diff")
        || long_option_matches_prefix(a, "textconv")
        || long_option_matches_prefix(a, "paginate")
        || long_option_matches_prefix(a, "exec-path")
        || long_option_matches_prefix(a, "git-dir")
        || long_option_matches_prefix(a, "work-tree")
        || long_option_matches_prefix(a, "config-env")
}

fn readonly_args_unsafe(tokens: &[String]) -> Option<&'static str> {
    let base = command_basename(&tokens[0]);
    let args = &tokens[1..];
    // P0-4：任何独立出现或带 `=` 的 `--output`（`git diff --output=/tmp/x`、
    // `sort --output=/tmp/x`）都会写文件，只读模式一律拒绝。
    if args
        .iter()
        .any(|a| a == "--output" || a.starts_with("--output="))
    {
        return Some("命令参数 --output 写出文件");
    }
    match base.as_str() {
        "find" => args
            .iter()
            .find(|a| {
                matches!(
                    a.as_str(),
                    "-delete" | "-exec" | "-execdir" | "-ok" | "-okdir"
                ) || a.starts_with("-fprint")
                    || a.starts_with("-fls")
            })
            .map(|_| "find 的写/执行类谓词（-exec/-delete/-fprint 等）"),
        "sort" => args
            .iter()
            .find(|a| {
                short_flag_cluster_contains(a, 'o')
                    || long_option_matches_prefix(a, "output")
                    || long_option_matches_prefix(a, "compress-program")
            })
            .map(|_| "sort 写出文件或执行外部程序"),
        "tree" => args
            .iter()
            .find(|a| {
                short_flag_cluster_contains(a, 'o') || long_option_matches_prefix(a, "output")
            })
            .map(|_| "tree 写出文件"),
        "date" => args
            .iter()
            .find(|a| short_flag_cluster_contains(a, 's') || long_option_matches_prefix(a, "set"))
            .map(|_| "date 修改系统时间"),
        "git" => args
            .iter()
            .find(|a| is_git_unsafe_readonly_arg(a))
            .map(|_| "git 只读模式禁止的参数（写出/外部 diff/分页器/配置注入/仓库重定向）"),
        "fd" => args
            .iter()
            .find(|a| {
                short_flag_cluster_contains(a, 'x')
                    || short_flag_cluster_contains(a, 'X')
                    || a.as_str() == "--exec"
                    || a.starts_with("--exec=")
                    || a.as_str() == "--exec-batch"
                    || a.starts_with("--exec-batch=")
            })
            .map(|_| "fd 的 -x/-X/--exec 执行子命令参数"),
        "uniq" => {
            let mut positional = 0usize;
            let mut skip_next = false;
            for a in args {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                if matches!(
                    a.as_str(),
                    "-f" | "-s" | "-w" | "--skip-fields" | "--skip-chars" | "--check-chars"
                ) {
                    skip_next = true;
                    continue;
                }
                if a.starts_with('-') && a != "-" {
                    continue;
                }
                positional += 1;
            }
            if positional >= 2 {
                Some("uniq 第二个位置参数是输出文件")
            } else {
                None
            }
        }
        _ => None,
    }
}

/// 把命令串切成 argv 词元（支持单/双引号与反斜杠转义）。
///
/// 拒绝（[`SandboxError::ShellSyntax`]）：
/// - 顶层 shell 操作符：`;` `|` `&`（含 `&&` `||`）`<` `>` `(` `)` 反引号、换行；
/// - 未闭合引号、NUL；
/// - Windows：词元内含 cmd.exe 特殊字符 `%` `!` `^` `"`（这些在 `cmd /C` 重拼时
///   无法安全嵌入，一律拒绝而不是尝试转义）。
pub fn tokenize_command(command: &str) -> Result<Vec<String>, SandboxError> {
    let reject = |reason: &str| -> Result<Vec<String>, SandboxError> {
        Err(SandboxError::ShellSyntax {
            command: command.to_string(),
            reason: reason.to_string(),
        })
    };
    if command.contains('\0') {
        return reject("命令含 NUL 字节");
    }
    let windows = cfg!(windows);
    let bytes: Vec<char> = command.chars().collect();
    let mut tokens: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut has_token = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let ch = bytes[i];
        match ch {
            ' ' | '\t' => {
                if has_token {
                    tokens.push(std::mem::take(&mut current));
                    has_token = false;
                }
                i += 1;
            }
            '\n' | '\r' => return reject("命令含换行（不支持多行/复合语句）"),
            ';' | '|' | '&' | '<' | '>' | '(' | ')' | '`' => {
                return reject("命令含 shell 操作符或重定向");
            }
            '$' if i + 1 < bytes.len() && bytes[i + 1] == '(' => {
                return reject("命令含命令替换 $()");
            }
            '\'' => {
                // 单引号：内部一律字面量。
                i += 1;
                has_token = true;
                let mut closed = false;
                while i < bytes.len() {
                    if bytes[i] == '\'' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    current.push(bytes[i]);
                    i += 1;
                }
                if !closed {
                    return reject("单引号未闭合");
                }
            }
            '"' => {
                // 双引号：Unix 下 `\` 可转义 `"`；Windows 下 `\"` 同样按转义处理。
                i += 1;
                has_token = true;
                let mut closed = false;
                while i < bytes.len() {
                    let c = bytes[i];
                    if c == '\\' && i + 1 < bytes.len() && bytes[i + 1] == '"' {
                        current.push('"');
                        i += 2;
                        continue;
                    }
                    if c == '"' {
                        closed = true;
                        i += 1;
                        break;
                    }
                    if c == '\n' || c == '\r' {
                        return reject("引号内含换行");
                    }
                    current.push(c);
                    i += 1;
                }
                if !closed {
                    return reject("双引号未闭合");
                }
            }
            '\\' if !windows => {
                // Unix 顶层反斜杠：转义下一个字符（引号已被上面分支处理）。
                has_token = true;
                i += 1;
                if i < bytes.len() {
                    current.push(bytes[i]);
                    i += 1;
                } else {
                    return reject("命令以反斜杠结尾");
                }
            }
            _ => {
                has_token = true;
                current.push(ch);
                i += 1;
            }
        }
    }
    if has_token {
        tokens.push(current);
    }
    if tokens.is_empty() {
        return reject("命令为空（至少要有可执行程序名）");
    }
    if windows {
        for t in &tokens {
            if t.contains(['%', '!', '^', '"', '\n', '\r']) {
                return reject("Windows 下命令词元含 cmd 特殊字符（% ! ^ \" 换行）");
            }
        }
    }
    if tokens.iter().any(|t| t.contains('\n') || t.contains('\r')) {
        return reject("命令含换行");
    }
    Ok(tokens)
}

/// 白/黑名单条目按**词元序列前缀**匹配（本轮返修：路径与大小写区分）。
///
/// - **裸程序名条目**（`echo`）：仅当 argv[0] 也是裸名（不含 `/` 或 `\`）时，
///   与其程序名比较（Windows 大小写不敏感并剥 `.exe`；Unix 大小写敏感、不剥后缀）
///   —— 任意路径下的同名可执行文件**不得**凭 basename 命中裸条目；
/// - **带路径条目**（`C:\tools\mytool.exe x` / `/opt/tools/mytool x`）：argv[0]
///   必须同为带路径词元，按**分量级**比较（Windows 大小写不敏感、Unix 敏感）；
/// - 其余词元（参数）一律字面相等。
fn tokens_match_prefix(tokens: &[String], entry: &str) -> bool {
    let windows = cfg!(windows);
    let entry = entry.trim();
    if entry.is_empty() {
        return false;
    }
    let mut parts = entry.split_whitespace();
    let first = parts.next().unwrap_or("");
    let entry_path_qualified = first.contains('/') || first.contains('\\');
    let token_path_qualified = tokens[0].contains('/') || tokens[0].contains('\\');
    if entry_path_qualified != token_path_qualified {
        return false;
    }
    if entry_path_qualified {
        // 带路径条目：分量级比较（不用 basename，避免同名伪造）。
        let (token_case, entry_case) = if windows {
            (tokens[0].to_ascii_lowercase(), first.to_ascii_lowercase())
        } else {
            (tokens[0].clone(), first.to_string())
        };
        if !path_components_match(Path::new(&token_case), Path::new(&entry_case), windows) {
            return false;
        }
    } else {
        // 裸条目 vs 裸词元：程序名比较（Windows 剥 `.exe`）。
        #[cfg(windows)]
        let matches = windows_program_name(&tokens[0]) == windows_program_name(first);
        #[cfg(not(windows))]
        let matches = tokens[0] == first;
        if !matches {
            return false;
        }
    }
    for (idx, want) in parts.enumerate() {
        match tokens.get(idx + 1) {
            Some(got) if got == want => {}
            _ => return false,
        }
    }
    true
}

/// Windows 裸词元的程序名：ASCII 小写并剥一次 `.exe` 后缀。
#[cfg(windows)]
fn windows_program_name(token: &str) -> String {
    let lower = token.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// 取命令的基础名（去掉路径与参数）。
pub fn command_basename(command: &str) -> String {
    let first = command.split_whitespace().next().unwrap_or("");
    // 处理 Windows 路径分隔符与可执行文件后缀（先统一小写，再剥一次后缀，
    // 混合大小写如 `.Exe` 也能正确剥离）。
    let lowered = first
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(first)
        .to_lowercase();
    strip_executable_suffix(&lowered)
}

/// 命令是否属于「写操作类」。
pub fn is_write_command(base: &str) -> bool {
    matches!(
        base,
        "rm" | "rmdir"
            | "del"
            | "erase"
            | "mv"
            | "cp"
            | "mkdir"
            | "touch"
            | "dd"
            | "mkfs"
            | "format"
            | "truncate"
            | "install"
            | "ln"
            | "chmod"
            | "chown"
            | "setfacl"
            | "tee"
    ) || base == ">"
        || base == ">>"
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 跨平台构造绝对路径（Windows 带盘符，Unix 从根开始）。
    fn abs(parts: &[&str]) -> PathBuf {
        let mut p = PathBuf::new();
        if cfg!(windows) {
            p.push(r"C:\");
        } else {
            p.push("/");
        }
        for seg in parts {
            p.push(seg);
        }
        p
    }

    fn policy() -> SandboxPolicy {
        SandboxPolicy {
            allowed_dirs: vec![
                AllowedDir {
                    path: abs(&["home", "u", "projects"]),
                    mode: DirMode::ReadOnly,
                },
                AllowedDir {
                    path: abs(&["home", "u", "work"]),
                    mode: DirMode::ReadWrite,
                },
            ],
            command_filter: CommandFilter::default(),
            allow_clipboard: false,
            ..Default::default()
        }
    }

    #[test]
    fn path_inside_allowed_dir_is_ok() {
        let p = policy();
        assert!(p
            .check_path(&abs(&["home", "u", "projects", "a.txt"]), false)
            .is_ok());
        assert!(p
            .check_path(&abs(&["home", "u", "work", "b.txt"]), true)
            .is_ok());
    }

    #[test]
    fn path_outside_allowed_dir_is_rejected() {
        let p = policy();
        let err = p.check_path(&abs(&["etc", "passwd"]), false).unwrap_err();
        assert!(matches!(err, SandboxError::PathNotAllowed { .. }));
    }

    #[test]
    fn directory_traversal_is_blocked() {
        let p = policy();
        // 穿越出授权目录 → 必须是 PathTraversal（更具体）。
        let err = p
            .check_path(
                &abs(&["home", "u", "projects", "..", "..", "etc", "shadow"]),
                false,
            )
            .unwrap_err();
        assert!(matches!(err, SandboxError::PathTraversal { .. }));
        // 穿越后又回到授权目录内 → 规范化后允许（不越界）。
        assert!(p
            .check_path(
                &abs(&["home", "u", "projects", "..", "projects", "x"]),
                false
            )
            .is_ok());
    }

    #[test]
    fn sibling_prefix_is_not_treated_as_inside() {
        // 防 `/data/secret` 被 `/data` 授权目录意外放行（字符串前缀会误判）。
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: abs(&["data"]),
                mode: DirMode::ReadWrite,
            }],
            ..Default::default()
        };
        assert!(p.check_path(&abs(&["data", "x"]), true).is_ok());
        assert!(p.check_path(&abs(&["database", "y"]), true).is_err());
    }

    #[test]
    fn read_only_dir_rejects_write() {
        let p = policy();
        let err = p
            .check_path(&abs(&["home", "u", "projects", "a.txt"]), true)
            .unwrap_err();
        assert!(matches!(err, SandboxError::WriteNotAllowed { .. }));
    }

    #[test]
    fn dangerous_commands_are_blocked_even_if_allow_listed() {
        let mut p = policy();
        // 即使用户显式白名单，黑名单仍优先。
        p.command_filter.allow_list = vec!["rm".into(), "ls".into()];
        let err = p.check_command("rm -rf /").unwrap_err();
        assert!(matches!(err, SandboxError::DangerousCommand { .. }));
        // 普通读命令在白名单内 → 允许。
        assert!(p.check_command("ls -la").is_ok());
    }

    #[test]
    fn read_only_mode_blocks_unknown_commands() {
        let p = policy();
        // P0-4：文件读取器已移出只读白名单（命令沙箱不约束参数路径，读文件必须走 fs_read）。
        for reader in [
            "cat file.txt",
            "type file.txt",
            "head file.txt",
            "tail file.txt",
            "grep root /etc/passwd",
            "find / -name id_rsa",
            "fd secret",
            "sort file.txt",
            "diff a b",
            "jq . file.json",
            "wc -l /etc/passwd",
        ] {
            assert!(
                p.check_command(reader).is_err(),
                "只读白名单不得放行文件读取器: {reader}"
            );
        }
        assert!(p.check_command("echo ok").is_ok());
        assert!(p.check_command("some-unknown-tool --x").is_err());
    }

    #[test]
    fn write_commands_blocked_in_read_only_mode() {
        let p = policy();
        let err = p.check_command("mv a b").unwrap_err();
        assert!(matches!(err, SandboxError::WriteCommandInReadOnly { .. }));
    }

    #[test]
    fn credential_exfiltration_is_denied_by_default() {
        let p = policy();
        for cmd in ["cat /etc/shadow", "ssh-keygen -f k", "cmdkey /list"] {
            assert!(
                p.check_command(cmd).is_err(),
                "凭据提取类命令必须被拒: {cmd}"
            );
        }
    }

    #[test]
    fn network_and_firewall_changes_are_denied_by_default() {
        let p = policy();
        for cmd in [
            "iptables -A INPUT -j ACCEPT",
            "netsh advfirewall set all off",
        ] {
            assert!(
                p.check_command(cmd).is_err(),
                "网络/防火墙变更必须被拒: {cmd}"
            );
        }
    }

    #[test]
    fn command_basename_handles_paths_and_exe() {
        assert_eq!(command_basename("/bin/ls -la"), "ls");
        assert_eq!(
            command_basename("C:\\Windows\\System32\\cmd.exe /c dir"),
            "cmd"
        );
        assert_eq!(command_basename("rm -rf /"), "rm");
    }

    #[test]
    fn read_only_allowlist_excludes_network_and_environment_dump() {
        let allow = read_only_allow_list();
        for command in ["curl", "wget", "env", "printenv"] {
            assert!(
                !allow.iter().any(|entry| entry == command),
                "{command} 不应只读放行"
            );
            assert!(policy().check_command(command).is_err());
        }
    }

    #[test]
    fn normalize_collapses_parent_components() {
        assert_eq!(
            normalize_path(&abs(&["a", "b", "..", "c", ".", "d"])),
            abs(&["a", "c", "d"])
        );
        // 向上越过根：被截断，不产生 `..`。
        let root = if cfg!(windows) { r"C:\" } else { "/" };
        assert_eq!(
            normalize_path(&Path::new(root).join("..").join("..")),
            PathBuf::from(root)
        );
    }

    /// ISS-P0-04：词法切分与拒绝口径。
    #[test]
    fn tokenize_splits_quotes_and_rejects_operators() {
        assert_eq!(
            tokenize_command("git commit -m 'fix: a b'").unwrap(),
            vec![
                "git".to_string(),
                "commit".to_string(),
                "-m".to_string(),
                "fix: a b".to_string()
            ]
        );
        assert_eq!(
            tokenize_command("echo \"two  words\"").unwrap(),
            vec!["echo".to_string(), "two  words".to_string()]
        );
        for bad in [
            "echo a && rm -rf /",
            "echo a || b",
            "echo a; b",
            "echo a | b",
            "echo a > b",
            "echo $(id)",
            "echo `id`",
            "echo a\nb",
            "echo 'unterminated",
            "echo \"unterminated",
            "",
        ] {
            assert!(
                matches!(tokenize_command(bad), Err(SandboxError::ShellSyntax { .. })),
                "应拒绝: {bad:?}"
            );
        }
    }

    /// ISS-P0-04：白名单按词元前缀匹配，不再字符串前缀误命中。
    #[test]
    fn allow_entry_requires_token_match() {
        let mut p = policy();
        p.command_filter.read_only = false;
        p.command_filter.allow_list = vec!["echo".into(), "git status".into()];
        assert!(p.check_command("echo hi").is_ok());
        assert!(p.check_command("git status --short").is_ok());
        assert!(matches!(
            p.check_command("echo_badprog"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
        assert!(matches!(
            p.check_command("git log"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
        // 只读模式同样走词元匹配。
        let q = policy();
        assert!(q.check_command("echo ok").is_ok());
        assert!(matches!(
            q.check_command("echo_badprog ok"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
    }

    /// 返修回归：任意路径下的同名可执行文件不得凭 basename 命中**裸程序名**
    /// 白名单条目；带路径的 argv[0] 只能被同样带路径的显式条目放行。
    #[test]
    fn path_qualified_token_is_not_matched_by_bare_entry() {
        let mut p = policy();
        p.command_filter.read_only = false;
        p.command_filter.allow_list = vec!["echo".into(), "git status".into()];
        for cmd in [
            "./echo hi",
            "subdir/echo hi",
            "../echo hi",
            "C:\\evil\\echo.exe hi",
        ] {
            assert!(
                matches!(
                    p.check_command(cmd),
                    Err(SandboxError::CommandNotAllowed { .. })
                ),
                "带路径的 argv[0] 不得命中裸条目: {cmd}"
            );
        }
    }

    /// 返修回归：带路径的显式条目按分量级比较放行（Windows 大小写不敏感）。
    #[cfg(windows)]
    #[test]
    fn path_qualified_entry_matches_path_token_case_insensitively() {
        let mut p = policy();
        p.command_filter.read_only = false;
        p.command_filter.allow_list = vec!["C:\\Tools\\MyTool.exe --safe".into()];
        assert!(p.check_command("c:\\tools\\mytool.exe --safe").is_ok());
        // 不同目录 / 不同参数仍然拒绝。
        assert!(matches!(
            p.check_command("c:\\tools\\other.exe --safe"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
        assert!(matches!(
            p.check_command("c:\\tools\\mytool.exe --other"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
    }

    /// 返修回归（Unix）：带路径的显式条目大小写敏感。
    #[cfg(not(windows))]
    #[test]
    fn path_qualified_entry_matches_path_token_case_sensitively() {
        let mut p = policy();
        p.command_filter.read_only = false;
        p.command_filter.allow_list = vec!["/opt/tools/mytool --safe".into()];
        assert!(p.check_command("/opt/tools/mytool --safe").is_ok());
        assert!(matches!(
            p.check_command("/opt/tools/MyTool --safe"),
            Err(SandboxError::CommandNotAllowed { .. })
        ));
    }

    /// 返修回归：大小写语义按操作系统区分 —— Windows 不敏感（含 `.exe` 后缀剥离），
    /// Unix 敏感（不剥后缀）。
    #[test]
    fn bare_entry_case_follows_platform_semantics() {
        let mut p = policy();
        p.command_filter.read_only = false;
        p.command_filter.allow_list = vec!["echo".into()];
        #[cfg(windows)]
        {
            assert!(p.check_command("Echo hi").is_ok());
            assert!(p.check_command("echo.EXE hi").is_ok());
        }
        #[cfg(not(windows))]
        {
            assert!(matches!(
                p.check_command("Echo hi"),
                Err(SandboxError::CommandNotAllowed { .. })
            ));
        }
    }

    /// 返修回归（Unix）：授权目录内的悬空符号链接按「无法解析」保守拒绝，
    /// 不再被当作缺失尾段词法拼接放行。
    #[cfg(unix)]
    #[test]
    fn dangling_symlink_component_is_rejected_conservatively() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let inner = tempfile::tempdir_in(outer.path()).unwrap();
        // 悬空链接：指向尚不存在的目标。
        symlink(
            outer.path().join("missing-target"),
            inner.path().join("dangling"),
        )
        .unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: inner.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            ..Default::default()
        };
        let err = p
            .check_path(&inner.path().join("dangling").join("f.txt"), true)
            .unwrap_err();
        assert!(
            matches!(err, SandboxError::Io(_)),
            "悬空链接分量应保守拒绝: {err:?}"
        );
    }

    /// 返修回归：正常新建文件路径（祖先存在、尾段缺失）仍可读写 ——
    /// 保守化不得伤及「授权目录内新建文件」这一合法用法。
    #[test]
    fn missing_tail_over_existing_ancestor_still_allowed() {
        let outer = tempfile::tempdir().unwrap();
        let inner = tempfile::tempdir_in(outer.path()).unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: inner.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            ..Default::default()
        };
        let target = inner.path().join("newdir").join("f.txt");
        // newdir 尚不存在 → 按最近存在祖先 + 缺失尾段校验，落在授权目录内。
        assert!(p.check_path(&target, true).is_ok());
    }

    #[test]
    fn nested_allowlist_prefers_the_most_specific_entry() {
        let outer = tempfile::tempdir().unwrap();
        let inner = outer.path().join("proj");
        std::fs::create_dir_all(&inner).unwrap();
        // 外层只读 + 内层读写：显式放行的子目录必须能写。
        let p = SandboxPolicy {
            allowed_dirs: vec![
                AllowedDir {
                    path: outer.path().to_path_buf(),
                    mode: DirMode::ReadOnly,
                },
                AllowedDir {
                    path: inner.clone(),
                    mode: DirMode::ReadWrite,
                },
            ],
            ..Default::default()
        };
        assert!(p.check_path(&inner.join("a.txt"), true).is_ok());
        assert!(p.check_path(&outer.path().join("b.txt"), true).is_err());
        // 反过来：更具体的只读子目录必须压过外层读写（不能因为外层先列出就放行）。
        let reverse = SandboxPolicy {
            allowed_dirs: vec![
                AllowedDir {
                    path: inner.clone(),
                    mode: DirMode::ReadOnly,
                },
                AllowedDir {
                    path: outer.path().to_path_buf(),
                    mode: DirMode::ReadWrite,
                },
            ],
            ..Default::default()
        };
        assert!(reverse.check_path(&inner.join("a.txt"), true).is_err());
        assert!(reverse
            .check_path(&outer.path().join("b.txt"), true)
            .is_ok());
    }

    #[test]
    fn read_only_mode_rejects_side_effecting_arguments_of_allowlisted_commands() {
        // P0-4：读文件类命令默认已不在只读白名单；即便用户显式把它们加进白名单，
        // 只读模式下仍必须做参数级副作用拦截。
        let p = SandboxPolicy {
            command_filter: CommandFilter {
                read_only: true,
                allow_list: vec![
                    "find".into(),
                    "sort".into(),
                    "tree".into(),
                    "date".into(),
                    "git diff".into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        for cmd in [
            "find . -delete",
            "find . -name '*.tmp' -exec rm {}",
            "find . -ok rm {}",
            "find . -fprint out.txt",
            "sort -o out.txt in.txt",
            "sort -ro out.txt in.txt",
            "sort --output=out.txt in.txt",
            "sort --compress-program=sh in.txt",
            "tree -o out.txt .",
            "tree -ao out.txt .",
            "date -s 2020-01-01",
            "date -us 2020-01-01",
            "git diff --output=/tmp/leak.patch",
            "git diff --output /tmp/leak.patch",
        ] {
            assert!(p.check_command(cmd).is_err(), "只读模式必须拒绝: {cmd}");
        }
        for cmd in [
            "find . -name '*.rs'",
            "sort -r in.txt",
            "date",
            "tree .",
            "git diff --stat",
        ] {
            assert!(
                p.check_command(cmd).is_ok(),
                "只读模式应允许无副作用用法: {cmd}"
            );
        }
    }

    #[test]
    fn read_only_default_blocks_git_and_explicit_allowlist_blocks_unsafe_variants() {
        let default_ro = SandboxPolicy {
            command_filter: CommandFilter {
                read_only: true,
                ..Default::default()
            },
            ..Default::default()
        };
        for cmd in [
            "git status",
            "git log -1",
            "git diff --stat",
            "git show HEAD",
            "git diff --no-index secret.txt empty.txt",
        ] {
            assert!(
                default_ro.check_command(cmd).is_err(),
                "默认只读必须拒绝: {cmd}"
            );
        }

        let p = SandboxPolicy {
            command_filter: CommandFilter {
                read_only: true,
                allow_list: vec![
                    "sort".into(),
                    "tree".into(),
                    "date".into(),
                    "git".into(),
                    "git diff".into(),
                    "fd".into(),
                    "uniq".into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };
        for cmd in [
            "sort --out=x in.txt",
            "sort --ou x in.txt",
            "tree --o=x .",
            "date --s 2020-01-01",
            "date --se=2020-01-01",
            "git diff --out=x",
            "git diff --no-index a b",
            "git diff --ext-diff",
            "git diff --textconv",
            "git log --paginate",
            "git -c core.pager=sh log",
            "git -ccore.sshCommand=sh fetch",
            "git --config-env=core.pager=X log",
            "git --git-dir=/tmp/other/.git log",
            "git --work-tree=/tmp log",
            "git --exec-path=/tmp log",
            "git diff -o out.patch",
            "fd -x id",
            "fd -ax id",
            "fd -X rm {}",
            "fd --exec id",
            "fd --exec-batch rm",
            "uniq in.txt out.txt",
            "uniq -f 1 in.txt out.txt",
        ] {
            assert!(p.check_command(cmd).is_err(), "显式白名单下仍须拒绝: {cmd}");
        }
        for cmd in [
            "sort -r in.txt",
            "date",
            "git diff --stat",
            "git --no-pager diff --stat",
            "git diff --no-ext-diff --no-textconv",
            "fd pattern .",
            "uniq in.txt",
            "uniq -f 1 in.txt",
        ] {
            assert!(p.check_command(cmd).is_ok(), "安全只读用法应放行: {cmd}");
        }
    }

    #[test]
    fn offline_allowed_dir_does_not_break_valid_dir_and_windows_case_insensitive() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("work");
        std::fs::create_dir_all(&good).unwrap();
        std::fs::write(good.join("a.txt"), "hello").unwrap();
        let missing = dir.path().join("offline-usb");
        let p = SandboxPolicy {
            allowed_dirs: vec![
                AllowedDir {
                    path: good.clone(),
                    mode: DirMode::ReadWrite,
                },
                AllowedDir {
                    path: missing,
                    mode: DirMode::ReadOnly,
                },
            ],
            ..Default::default()
        };
        assert!(p.check_path(&good.join("a.txt"), false).is_ok());
        assert!(p.check_path(&good.join("new.txt"), true).is_ok());

        if cfg!(windows) {
            let raw = good.to_string_lossy().to_uppercase();
            assert!(p
                .check_path(Path::new(&format!("{raw}\\a.txt")), false)
                .is_ok());
        }

        let all_offline = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().join("gone-1"),
                mode: DirMode::ReadOnly,
            }],
            ..Default::default()
        };
        assert!(matches!(
            all_offline.check_path(&good.join("a.txt"), false),
            Err(SandboxError::PathNotAllowed { .. }) | Err(SandboxError::Io(_))
        ));
    }

    /// P0-4：黑名单大小写不敏感 + 剥 `.exe/.bat/.cmd` 后缀，不能靠改名绕过。
    #[test]
    fn deny_list_matches_case_insensitively_and_strips_executable_suffixes() {
        let p = policy();
        for cmd in [
            "RM -rf /",
            "rm.EXE -rf /",
            "Del.Exe /s C:\\data",
            "DEL /q file",
            "FORMAT C:",
            "SUDO reboot",
            "CmdKey /list",
        ] {
            assert!(
                matches!(
                    p.check_command(cmd),
                    Err(SandboxError::DangerousCommand { .. })
                ),
                "改名/大小写变体必须命中黑名单: {cmd}"
            );
        }
        // 大小写不敏感的含空格子串条目。
        assert!(p
            .command_filter
            .match_deny("CAT /etc/shadow", "cat")
            .is_some());
        assert!(p
            .command_filter
            .match_deny("cmdkey /list", "cmdkey")
            .is_some());
    }
}
