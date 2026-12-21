//! 内置跨平台受控工具集（Harmony H1）。
//!
//! 依据：[开发指令](../docs/MobiHop%20远程agent协同模块开发指令.md) §4.2 第 2 条。
//!
//! 这些工具在**守护进程所在设备**上执行，因此**每一个**都必须先过
//! [`SandboxPolicy`](crate::sandbox::SandboxPolicy)：
//! - `fs_read` / `fs_write` / `fs_search` → 受 `allowed_dirs` 约束；
//! - `shell_exec` → 受 `command_filter` 约束；
//! - `clipboard_sync` / `port_tunnel` → 默认**关闭**，需显式启用。
//!
//! **执行纪律**：所有子进程都带**超时**与**输出上限**，避免远端 Agent
//! 用一个命令耗尽本机资源（这也是「Agent 流量属数据面、不得阻塞」纪律的延伸）。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::sandbox::SandboxPolicy;

/// D-3：协作式取消标志（`tools/cancel` 置位后，正在执行的工具尽快收尾并终止子进程树）。
pub type CancelFlag = Arc<AtomicBool>;

/// 工具执行结果。
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolResult {
    /// 是否成功。
    pub ok: bool,
    /// 文本输出（已截断）。
    pub output: String,
    /// 错误信息（失败时）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl ToolResult {
    /// 成功结果。
    pub fn ok(output: impl Into<String>) -> Self {
        Self {
            ok: true,
            output: output.into(),
            error: None,
        }
    }

    /// 失败结果。
    pub fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            output: String::new(),
            error: Some(msg.into()),
        }
    }
}

/// 工具参数（JSON-RPC `params` 的形状）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolArgs {
    /// 目标路径（fs_* / shell_exec 的 cwd）。
    #[serde(default)]
    pub path: Option<String>,
    /// 文件内容（fs_write）。
    #[serde(default)]
    pub content: Option<String>,
    /// 搜索模式（fs_search）。
    #[serde(default)]
    pub pattern: Option<String>,
    /// 命令（shell_exec）。
    #[serde(default)]
    pub command: Option<String>,
    /// 剪贴板文本（clipboard_sync）。
    #[serde(default)]
    pub text: Option<String>,
    /// 读取起始偏移（字节；仅 `fs_read` 使用）。
    ///
    /// D-P1-01：文本文件超过输出上限时，用 `offset` + `limit` 分段读取，
    /// 不必一次吞下整个文件。
    #[serde(default)]
    pub offset: Option<u64>,
    /// 读取字节数上限（仅 `fs_read` 使用；缺省 = 输出上限）。
    #[serde(default)]
    pub limit: Option<u64>,
}

/// 工具执行器（持有沙箱策略）。
#[derive(Clone, Debug)]
pub struct ToolExecutor {
    policy: SandboxPolicy,
    /// 子进程超时。
    command_timeout: Duration,
    /// 输出上限（字节）。
    max_output_bytes: usize,
}

impl ToolExecutor {
    /// 创建执行器。
    pub fn new(policy: SandboxPolicy) -> Self {
        // E-6：限额随策略走（`LiveSandbox::replace` 热更新时一并生效）。
        let command_timeout = policy
            .command_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(30));
        let max_output_bytes = policy.max_output_bytes.unwrap_or(64 * 1024);
        Self {
            policy,
            command_timeout,
            max_output_bytes,
        }
    }

    /// 设置命令超时。
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    /// 策略引用。
    pub fn policy(&self) -> &SandboxPolicy {
        &self.policy
    }

    /// 按工具名分发执行。
    pub fn call(&self, tool: &str, args: &ToolArgs) -> ToolResult {
        self.call_with_cancel(tool, args, None)
    }

    /// D-3：带取消标志的执行（`cancel` 置位时尽快终止）。
    pub fn call_with_cancel(
        &self,
        tool: &str,
        args: &ToolArgs,
        cancel: Option<&CancelFlag>,
    ) -> ToolResult {
        if let Some(flag) = cancel {
            if flag.load(Ordering::Relaxed) {
                return ToolResult::err("调用已被取消");
            }
        }
        match tool {
            "fs_read" => self.fs_read(args),
            "fs_write" => self.fs_write(args),
            "fs_search" => self.fs_search(args),
            "shell_exec" => self.shell_exec_with_cancel(args, cancel),
            "clipboard_sync" => self.clipboard_sync(args),
            "port_tunnel" => self.port_tunnel(args),
            other => ToolResult::err(format!("未知工具: {other}")),
        }
    }

    /// 读文件（受 `allowed_dirs` 约束）。
    ///
    /// D-P1-01 修复：
    /// - **二进制不再直接失败**：旧实现用 `read_to_string`，遇到非 UTF-8 内容
    ///   只能报 `stream did not contain valid UTF-8`；现在按字节读，UTF-8 文本
    ///   原样返回，非 UTF-8 内容转 **base64** 回传并标注总长度。
    /// - **支持范围读**：`offset` / `limit` 可分段读取大文件；单次读取的字节数
    ///   仍受 [`MAX_FS_READ_BYTES`] 硬上限约束。
    ///
    /// 输出契约（供 Agent 续读）：
    /// ```text
    /// [fs_read] offset=0 delivered=1024 total=131198 next_offset=1024 truncated=false encoding=utf8
    /// <内容>
    /// ```
    /// - **首行永远是状态头**（不会被输出上限截掉），Agent 从首行取 `next_offset` 续读。
    /// - `delivered` 是**本次真正交付给调用方的源字节数**，`next_offset = offset + delivered`，
    ///   因此「声明区间 == 交付区间」，不会跳字节。
    /// - `encoding=utf8` 时内容是原文；`encoding=base64` 时内容是 base64（**完整可解码**，
    ///   长度必为 4 的倍数，不会被截断成非法 base64）。
    pub fn fs_read(&self, args: &ToolArgs) -> ToolResult {
        let raw = match args.path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => return ToolResult::err("缺少 path 参数"),
        };
        let path = match self.policy.check_path(&raw, false) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(e.to_string()),
        };
        let total = match std::fs::metadata(&path) {
            Ok(meta) => meta.len(),
            Err(e) => return ToolResult::err(format!("读取失败: {e}")),
        };
        if let Some(limit) = args.limit {
            if limit == 0 {
                return ToolResult::err("limit 必须 ≥ 1");
            }
        }
        let offset = args.offset.unwrap_or(0);
        if offset > total {
            return ToolResult::err(format!("offset {offset} 超出文件长度 {total}（无法读取）"));
        }
        // 预算：首行状态头固定占额度，正文按剩余额度反推读取量，保证不会被截断。
        let body_budget = self
            .max_output_bytes
            .saturating_sub(FS_READ_HEADER_BUDGET)
            .max(1);
        // base64：4 个字符编码 3 个字节，正文额度要反推成源字节数。
        let base64_raw_budget = ((body_budget as u64) / 4) * 3;
        // 文本 / 二进制的分支按**文件整体**判定（探测文件头部），
        // 而不是按本次窗口判定 —— 否则同一文件在不同 offset 会得到不同编码。
        let text_file = file_is_text(&path);
        let raw_budget = if text_file {
            body_budget as u64
        } else {
            base64_raw_budget
        };
        let want = match args.limit {
            Some(limit) => limit.min(raw_budget),
            None => raw_budget,
        }
        .min(MAX_FS_READ_BYTES)
        .min(total.saturating_sub(offset));
        let bytes = match read_window(&path, offset, want as usize) {
            Ok(bytes) => bytes,
            Err(e) => return ToolResult::err(format!("读取失败: {e}")),
        };
        if bytes.is_empty() {
            let header = fs_read_header(offset, 0, total, offset, false, text_file);
            return ToolResult::ok(header);
        }
        // 文本分支：只交付「完整字符」构成的前缀，末尾半个字符留给下一次
        // （下次 offset 落在字符边界上，不会原地打转、也不会丢字节）。
        if text_file {
            match std::str::from_utf8(&bytes) {
                Ok(text) => {
                    let delivered = bytes.len() as u64;
                    let next_offset = offset + delivered;
                    let header = fs_read_header(
                        offset,
                        delivered,
                        total,
                        next_offset,
                        next_offset < total,
                        true,
                    );
                    return ToolResult::ok(format!("{header}\n{text}"));
                }
                Err(err) => {
                    let valid = err.valid_up_to();
                    if valid > 0 {
                        let delivered = valid as u64;
                        let next_offset = offset + delivered;
                        let header = fs_read_header(
                            offset,
                            delivered,
                            total,
                            next_offset,
                            next_offset < total,
                            true,
                        );
                        let text = String::from_utf8_lossy(&bytes[..valid]).to_string();
                        return ToolResult::ok(format!("{header}\n{text}"));
                    }
                    // 首个字节就非法（offset 落在多字节字符中间）：
                    // 退回 base64，保证字节不丢。
                    let capped = &bytes[..bytes.len().min(base64_raw_budget as usize)];
                    let delivered = capped.len() as u64;
                    let next_offset = offset + delivered;
                    let header = fs_read_header(
                        offset,
                        delivered,
                        total,
                        next_offset,
                        next_offset < total,
                        false,
                    );
                    use base64::Engine as _;
                    let encoded = base64::engine::general_purpose::STANDARD.encode(capped);
                    return ToolResult::ok(format!("{header}\n{encoded}"));
                }
            }
        }
        // 二进制分支：base64 长度必为 4 的倍数，可直接解码，不会被截断。
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode(&bytes);
        let delivered = bytes.len() as u64;
        let next_offset = offset + delivered;
        let header = fs_read_header(
            offset,
            delivered,
            total,
            next_offset,
            next_offset < total,
            false,
        );
        ToolResult::ok(format!("{header}\n{encoded}"))
    }

    /// 写文件（要求该目录为 `ReadWrite` 授权）。
    pub fn fs_write(&self, args: &ToolArgs) -> ToolResult {
        let raw = match args.path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => return ToolResult::err("缺少 path 参数"),
        };
        let path = match self.policy.check_path(&raw, true) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(e.to_string()),
        };
        let content = args.content.as_deref().unwrap_or("");
        match std::fs::write(&path, content) {
            Ok(()) => ToolResult::ok(format!("已写入 {} 字节", content.len())),
            Err(e) => ToolResult::err(format!("写入失败: {e}")),
        }
    }

    /// 在授权目录内搜索（受 `allowed_dirs` 约束；只搜授权范围内的文件）。
    pub fn fs_search(&self, args: &ToolArgs) -> ToolResult {
        let pattern = match args.pattern.as_deref() {
            Some(p) => p,
            None => return ToolResult::err("缺少 pattern 参数"),
        };
        let base = match args.path.as_deref() {
            Some(p) => PathBuf::from(p),
            None => match self.policy.allowed_dirs.first() {
                Some(d) => d.path.clone(),
                None => return ToolResult::err("未配置任何授权目录"),
            },
        };
        let base = match self.policy.check_path(&base, false) {
            Ok(p) => p,
            Err(e) => return ToolResult::err(e.to_string()),
        };
        let mut hits = Vec::new();
        collect_matches(&base, pattern, &mut hits, self.max_output_bytes);
        if hits.is_empty() {
            ToolResult::ok("无匹配")
        } else {
            ToolResult::ok(truncate(&hits.join("\n"), self.max_output_bytes))
        }
    }

    /// 执行命令（受 `command_filter` 约束；带超时与输出上限）。
    ///
    /// **与检查同口径**（ISS-P0-04 修复点）：`check_command_argv` 先把命令切成 argv
    /// 词元并拒绝 shell 复合语句/元字符，执行侧 [`run_argv`] **不经 shell** 直接按
    /// argv 启动（Windows 上用 `cmd /D /S /C` 仅为了支持 `dir`/`echo` 等内建命令，
    /// 命令行由已校验词元重新拼接，不透传原文）。
    pub fn shell_exec(&self, args: &ToolArgs) -> ToolResult {
        self.shell_exec_with_cancel(args, None)
    }

    /// D-3：可取消的 `shell_exec`（取消标志置位时终止整棵子进程树）。
    pub fn shell_exec_with_cancel(
        &self,
        args: &ToolArgs,
        cancel: Option<&CancelFlag>,
    ) -> ToolResult {
        let command = match args.command.as_deref() {
            Some(c) => c.trim(),
            None => return ToolResult::err("缺少 command 参数"),
        };
        let argv = match self.policy.check_command_argv(command) {
            Ok(v) => v,
            Err(e) => return ToolResult::err(e.to_string()),
        };
        // 工作目录也必须在授权目录内（避免命令借 cwd 逃逸）。
        let cwd = match args.path.as_deref() {
            Some(p) => match self.policy.check_path(Path::new(p), false) {
                Ok(v) => v,
                Err(e) => return ToolResult::err(e.to_string()),
            },
            None => match self.policy.allowed_dirs.first() {
                Some(d) => match self.policy.check_path(&d.path, false) {
                    Ok(v) => v,
                    Err(e) => return ToolResult::err(e.to_string()),
                },
                None => return ToolResult::err("未配置任何授权目录"),
            },
        };
        match run_argv_cancellable(
            &argv,
            &cwd,
            self.command_timeout,
            self.max_output_bytes,
            cancel,
        ) {
            Ok(out) => ToolResult::ok(out),
            Err(e) => ToolResult::err(e),
        }
    }

    /// 剪贴板同步（默认关闭）。
    ///
    /// ISS-P2-05 修复：不再伪造成功。实际调用系统剪贴板工具
    ///（Windows: `Set-Clipboard`；macOS: `pbcopy`；Linux: `wl-copy`/`xclip`/`xsel`），
    /// 失败时返回真实错误。
    pub fn clipboard_sync(&self, args: &ToolArgs) -> ToolResult {
        self.clipboard_sync_with(args, write_system_clipboard)
    }

    fn clipboard_sync_with(
        &self,
        args: &ToolArgs,
        write: impl FnOnce(&str) -> Result<(), String>,
    ) -> ToolResult {
        if !self.policy.allow_clipboard {
            return ToolResult::err("功能未启用: clipboard_sync（需显式开启 allow_clipboard）");
        }
        let text = match args.text.as_deref() {
            Some(t) => t,
            None => return ToolResult::err("缺少 text 参数（读剪贴板需平台特定实现，未启用）"),
        };
        match write(text) {
            Ok(()) => ToolResult::ok(format!("已写入系统剪贴板 {} 字符", text.chars().count())),
            Err(e) => ToolResult::err(format!("剪贴板写入失败: {e}")),
        }
    }

    /// 端口隧道（默认关闭）。
    pub fn port_tunnel(&self, _args: &ToolArgs) -> ToolResult {
        if !self.policy.allow_port_tunnel {
            return ToolResult::err("功能未启用: port_tunnel（需显式开启 allow_port_tunnel）");
        }
        // 真正的隧道转发属 H2（需要长连接与本地监听）；H1 仅给出明确拒绝而非半成品。
        ToolResult::err("port_tunnel 的实际转发实现属 H2 范围，H1 未启用")
    }
}

/// 截断输出到上限。
fn truncate(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}\n…（已截断，原始 {} 字节）", &text[..end], text.len())
}

/// `fs_read` 单次读取的字节数硬上限（防止一次拉爆内存）。
pub const MAX_FS_READ_BYTES: u64 = 8 * 1024 * 1024;

/// `fs_read` 首行状态头的字节预算（状态头固定占额度，保证不会被输出上限截掉）。
pub const FS_READ_HEADER_BUDGET: usize = 160;

/// `fs_read` 首行状态头。
///
/// 契约（Agent 依赖这行做续读）：
/// - `delivered` = 本次真正交付的源字节数；
/// - `next_offset` = `offset + delivered`（续读时直接用它做下一次 `offset`）；
/// - `truncated` = 文件还有没读完的字节；
/// - `encoding` = `utf8`（正文是原文）或 `base64`（正文是 base64，可直接解码）；
/// - H-8：`large=true` + `transfer_hint=...` 只在**大文件且未读完**时追加，
///   提示「按 next_offset 分页续读，或改用文件传输插件（断点续传）」。
///   追加在状态头**末尾**，不改变正文长度（正文长度必须等于 `delivered`）。
fn fs_read_header(
    offset: u64,
    delivered: u64,
    total: u64,
    next_offset: u64,
    truncated: bool,
    utf8: bool,
) -> String {
    let mut header = format!(
        "[fs_read] offset={offset} delivered={delivered} total={total} next_offset={next_offset} truncated={truncated} encoding={}",
        if utf8 { "utf8" } else { "base64" }
    );
    if truncated && total >= LARGE_FILE_HINT_BYTES {
        header
            .push_str(" large=true transfer_hint=page_by_next_offset_or_use_file_transfer_plugin");
    }
    header
}

/// H-8：超过这个大小且未读完时，在状态头追加「大文件」提示。
pub const LARGE_FILE_HINT_BYTES: u64 = 1024 * 1024;

/// 判断文件是否是「文本文件」（按**文件整体**判定，不按本次窗口）。
///
/// D-P1-01 复审：原先按窗口判定 UTF-8 会让同一个文件在不同 `offset`
/// 得到不同编码（offset 落在多字节字符中间就被误判成二进制）。
/// 这里探测文件头部：必须是合法 UTF-8 且不含 NUL / 控制字符，才算文本。
fn file_is_text(path: &Path) -> bool {
    const PROBE: usize = 8 * 1024;
    let Ok(bytes) = read_window(path, 0, PROBE) else {
        return false;
    };
    if bytes.is_empty() {
        return true;
    }
    // 探测窗口固定为 8 KiB：UTF-8 多字节字符（如中文 3 字节）可能正好被窗口边界
    // 截断，`from_utf8` 会报「末尾序列不完整」。只有「错误发生在窗口末尾且无
    // 非法字节（error_len() == None）」才是截断，此时只检查已完整解码的前缀；
    // 文件本身不足一个窗口时不存在截断，按非法 UTF-8 处理（二进制）。
    let text = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(err) if err.error_len().is_none() && bytes.len() == PROBE => {
            match std::str::from_utf8(&bytes[..err.valid_up_to()]) {
                Ok(prefix) => prefix,
                Err(_) => return false,
            }
        }
        Err(_) => return false,
    };
    !text
        .chars()
        .any(|c| c == '\u{0}' || (c.is_control() && c != '\n' && c != '\r' && c != '\t'))
}

/// 读取文件的字节窗口（`offset` 起、`len` 字节）。
fn read_window(path: &Path, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path)?;
    if offset > 0 {
        file.seek(SeekFrom::Start(offset))?;
    }
    let mut buf = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        match file.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

/// 递归收集匹配文件名（受深度与数量限制，避免大目录拖垮本机）。
///
/// ISS-P1-04 配套：**不跟随符号链接**（`entry.file_type()` 不解析链接），
/// 否则授权目录内的 symlink 会把搜索面扩展到链接目标（可能越界）。
fn collect_matches(dir: &Path, pattern: &str, out: &mut Vec<String>, max_bytes: usize) {
    const MAX_DEPTH: usize = 8;
    const MAX_HITS: usize = 500;
    fn walk(
        dir: &Path,
        pattern: &str,
        out: &mut Vec<String>,
        depth: usize,
        max_bytes: usize,
        bytes: &mut usize,
    ) {
        if depth > MAX_DEPTH || out.len() >= MAX_HITS || *bytes > max_bytes {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            // 上限必须在**每条目**处检查：同一目录下命中过多时旧实现只在递归入口
            // 判断，扁平大目录会把所有命中都塞进 out（且反复 join 全量结果）。
            if out.len() >= MAX_HITS || *bytes > max_bytes {
                return;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if file_type.is_symlink() {
                // 符号链接：不跟随、不列出链接目标内容（只列出命中名字的链接本身）。
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.contains(pattern) {
                    *bytes += path.display().to_string().len() + 1;
                    out.push(path.display().to_string());
                }
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.contains(pattern) {
                *bytes += path.display().to_string().len() + 1;
                out.push(path.display().to_string());
            }
            if file_type.is_dir() {
                walk(&path, pattern, out, depth + 1, max_bytes, bytes);
            }
        }
    }
    let mut bytes = 0usize;
    walk(dir, pattern, out, 0, max_bytes, &mut bytes);
}

/// 执行 argv 词元（跨平台；ISS-P0-04 / ISS-P1-05 修复后的唯一执行入口）。
///
/// - **Unix**：`Command::new(argv[0]).args(argv[1..])` 直接启动，**不存在 shell 层**，
///   任何残留元字符都只是普通参数字符串；
/// - **Windows（本轮返修）**：默认走 `Command::new(argv[0])` **argv 直执**（std 负责按
///   PATH 解析裸名并补 `.exe`，经沙箱校验的词元不经 shell 再解释）；仅当程序名是
///   [`WINDOWS_CMD_BUILTINS`] 中的受限内建命令（`dir` / `echo` / `type`）时，才把
///   **已校验词元**重新拼成命令行交给 `cmd /D /S /C`，以保持内建命令的既有正常用法。
///   `tokenize_command` 已保证词元不含 `% ! ^ "` 与空白以外的危险字符，拼接注入
///   在词元层就被阻断；不透传原始字符串。沙箱侧同时规定：带路径分隔符的 argv[0]
///   只能被显式带路径条目放行，不得凭同名命中裸程序白名单（见 `sandbox::tokens_match_prefix`）。
/// - **超时（ISS-P1-05 + 本轮返修）**：轮询 `try_wait`；超时后先 `taskkill /T /F`
///   （Windows）/ 对**独立进程组**发 `SIGKILL`（Unix，见下）再 `wait` 掉干净 ——
///   不再有“后台挂死的等待线程 + 永久驻留的子进程”。
/// - **输出上限**：读线程只缓存 `max_output_bytes`（超出丢弃但仍排空），不再用
///   `wait_with_output` 整包缓冲（洪泛命令可吃掉任意内存）。
pub fn run_argv(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<String, String> {
    run_argv_cancellable(argv, cwd, timeout, max_output_bytes, None)
}

/// D-3：带取消标志的 [`run_argv`]（标志置位时终止整棵子进程树并返回「已取消」）。
pub fn run_argv_cancellable(
    argv: &[String],
    cwd: &Path,
    timeout: Duration,
    max_output_bytes: usize,
    cancel: Option<&CancelFlag>,
) -> Result<String, String> {
    if argv.is_empty() {
        return Err("argv 为空".into());
    }
    #[cfg(windows)]
    let mut cmd = {
        if WINDOWS_CMD_BUILTINS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&argv[0]))
        {
            // 输入引号已经被分词器移除；交给内建命令前必须检查最终词元，不能依赖原文。
            let line = windows_builtin_line(argv)?;
            let root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .ok_or("无法定位系统命令解释器")?;
            let mut c = std::process::Command::new(root.join("System32").join("cmd.exe"));
            c.arg("/D").arg("/S").arg("/C").arg(line);
            c
        } else {
            // 显式可执行文件：argv 直执，不经 shell（std 按 PATH 解析裸名 + `.exe`）。
            let mut c = std::process::Command::new(&argv[0]);
            c.args(&argv[1..]);
            c
        }
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut c = std::process::Command::new(&argv[0]);
        c.args(&argv[1..]);
        c
    };
    // Unix：子进程放进独立进程组（pgid = 自身 pid），超时可整组回收（含孙进程），
    // 也不随本进程的信号波及（如 Ctrl-C 发给前台组时不会误伤深层的受控子进程）。
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    cmd.env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .envs(
            ["SystemRoot", "WINDIR", "HOME", "TEMP", "TMP"]
                .into_iter()
                .filter_map(|key| std::env::var_os(key).map(|value| (key, value))),
        )
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("启动子进程失败: {e}"))?;
    let out_rx = spawn_capped_reader(child.stdout.take(), max_output_bytes);
    let err_rx = spawn_capped_reader(child.stderr.take(), max_output_bytes);

    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if let Some(flag) = cancel {
                    if flag.load(Ordering::Relaxed) {
                        kill_process_tree(&mut child);
                        let _ = child.wait();
                        let (out, err) = collect_capped(out_rx, err_rx);
                        let partial = format!("{out}{err}");
                        let mut msg = "调用已被取消，子进程已终止".to_string();
                        if !partial.is_empty() {
                            msg.push_str(&format!("；部分输出: {}", truncate(&partial, 2048)));
                        }
                        return Err(msg);
                    }
                }
                if started.elapsed() >= timeout {
                    kill_process_tree(&mut child);
                    let _ = child.wait();
                    let (out, err) = collect_capped(out_rx, err_rx);
                    let mut msg = format!("命令超时（> {}s），子进程已终止", timeout.as_secs());
                    let partial = format!("{out}{err}");
                    if !partial.is_empty() {
                        msg.push_str(&format!("；部分输出: {}", truncate(&partial, 2048)));
                    }
                    return Err(msg);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待子进程失败: {e}"));
            }
        }
    };
    let (mut text, err_text) = collect_capped(out_rx, err_rx);
    if !err_text.is_empty() {
        text.push_str("\n[stderr] ");
        text.push_str(&err_text);
    }
    let mut text = truncate(&text, max_output_bytes);
    if !status.success() {
        text.push_str(&format!(
            "\n[exit] {}",
            status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into())
        ));
    }
    Ok(text)
}

/// Windows 上必须经 `cmd` 解释的**受限内建命令**集合（本轮返修）。
///
/// 仅收录只读、且在 `read_only_allow_list()` 中有对应条目的内建命令；其余内建
/// （`set`、`start`、`copy` 等会产生副作用或扩大能力面）一律不走 shell：裸名直执
/// 会因找不到可执行文件而失败并返回明确错误，属保守拒绝。真实可执行文件
/// （`git.exe`、`ping.exe` 等）无需此集合，直接 argv 启动。
#[cfg(windows)]
const WINDOWS_CMD_BUILTINS: [&str; 3] = ["dir", "echo", "type"];

/// 旧接口兼容：把命令串按沙箱词法规则切分后执行（**不再透传 shell**）。
/// 调用方应先过 `check_command_argv`；此处重新切分仅为签名兼容。
pub fn run_shell(
    command: &str,
    cwd: &Path,
    timeout: Duration,
    max_output_bytes: usize,
) -> Result<String, String> {
    let argv = crate::sandbox::tokenize_command(command).map_err(|e| e.to_string())?;
    run_argv(&argv, cwd, timeout, max_output_bytes)
}

/// Windows：把已校验的词元重新拼成 `cmd /C` 命令行（含空格的词元加引号）。
/// 词元已在 `tokenize_command` 拒绝 `" % ! ^` 等 cmd 特殊字符，这里只需处理空白。
#[cfg(windows)]
fn windows_builtin_line(argv: &[String]) -> Result<String, String> {
    if argv.iter().any(|arg| {
        arg.chars()
            .any(|c| c.is_control() || "\"%!^&|<>()".contains(c))
    }) {
        return Err("Windows 内建命令不接受 shell 特殊字符".into());
    }
    Ok(argv
        .iter()
        .map(|token| {
            if token.is_empty() || token.chars().any(|c| c == ' ' || c == '\t') {
                format!("\"{token}\"")
            } else {
                token.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" "))
}

/// 超时后终止整棵进程树（ISS-P1-05；本轮返修 Unix 进程组隔离）。
///
/// Windows 的 `cmd /C` 只是父进程：子命令（grandchild）需要 `taskkill /T` 才能连坐；
/// 失败时回退到 `Child::kill`（至少杀掉直接子进程）。Unix 侧：子进程 spawn 时已通过
/// `process_group(0)` 进入**独立进程组**（pgid = 自身 pid），这里对整组发 `SIGKILL`
/// （`kill(-pgid)`），覆盖子进程自行派生的孙进程；之后再 `Child::kill` 兕底并回收。
/// 残余边界：子进程若主动 `setsid`/`daemonize` 脱离进程组，组信号不可及（见模块审计
/// 文档 AUD-AGT-02 的边界说明；stdio 管道仍由孙进程持有时读线程等 EOF 后自然回收）。
fn kill_process_tree(child: &mut std::process::Child) {
    #[cfg(windows)]
    {
        let pid = child.id().to_string();
        // 系统目录绝对路径：不依赖 PATH（PATH 里可能混入可写目录/同名程序）。
        let exe = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map(|p| p.join("System32").join("taskkill.exe"))
            .unwrap_or_else(|| PathBuf::from("taskkill"));
        let _ = std::process::Command::new(exe)
            .args(["/PID", &pid, "/T", "/F"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(unix)]
    {
        // process_group(0) 保证 pgid == child pid；组内 SIGKILL 覆盖整棵非守护化进程树。
        let pgid = child.id() as i32;
        if pgid > 0 {
            // SAFETY：libc::kill 仅向进程组发信号；对已退出组返回 ESRCH，无副作用。
            unsafe {
                let _ = libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

/// 启动一个有上限的读取线程：最多缓存 `max_bytes`，超出部分丢弃但仍继续排空，
/// 避免子进程因管道满而永久阻塞。EOF 后通过 `mpsc` 回传已缓存内容。
fn spawn_capped_reader<R>(pipe: Option<R>, max_bytes: usize) -> std::sync::mpsc::Receiver<String>
where
    R: std::io::Read + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(mut reader) = pipe {
        std::thread::spawn(move || {
            let mut kept: Vec<u8> = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if kept.len() < max_bytes {
                            let take = (max_bytes - kept.len()).min(n);
                            kept.extend_from_slice(&buf[..take]);
                        }
                    }
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&kept).into_owned());
        });
    } else {
        let _ = tx.send(String::new());
    }
    rx
}

/// 从两个读取线程收集输出（最多等 5s；正常情况下子进程退出后 EOF 立即到达）。
fn collect_capped(
    out_rx: std::sync::mpsc::Receiver<String>,
    err_rx: std::sync::mpsc::Receiver<String>,
) -> (String, String) {
    let out = out_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    let err = err_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or_default();
    (out, err)
}

/// 把文本写入**系统剪贴板**（ISS-P2-05：真实现，失败给真实错误，绝不伪造成功）。
fn write_system_clipboard(text: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::io::Write;
        let mut child = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$ErrorActionPreference='Stop'; [Console]::InputEncoding=[Text.UTF8Encoding]::new($false); Set-Clipboard -Value ([Console]::In.ReadToEnd())",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("启动 powershell 失败: {e}"))?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| "powershell 没有 stdin".to_string())?;
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("写入剪贴板管道失败: {e}"))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| format!("等待剪贴板写入失败: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        let mut child = std::process::Command::new("pbcopy")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|e| format!("启动 pbcopy 失败: {e}"))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("写入 pbcopy 失败: {e}"))?;
        }
        let status = child.wait().map_err(|e| format!("等待 pbcopy 失败: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err("pbcopy 退出异常".into())
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::io::Write;
        const CANDIDATES: [(&str, &[&str]); 3] = [
            ("wl-copy", &[]),
            ("xclip", &["-selection", "clipboard"]),
            ("xsel", &["--clipboard", "--input"]),
        ];
        let mut last_err = String::from("未找到可用的剪贴板工具（wl-copy/xclip/xsel）");
        for (prog, args) in CANDIDATES {
            let mut child = match std::process::Command::new(prog)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    last_err = format!("启动 {prog} 失败: {e}");
                    continue;
                }
            };
            let write_result = child
                .stdin
                .as_mut()
                .ok_or_else(|| format!("{prog} 没有 stdin"))
                .and_then(|stdin| {
                    stdin
                        .write_all(text.as_bytes())
                        .map_err(|e| format!("写入 {prog} 失败: {e}"))
                });
            if let Err(e) = write_result {
                last_err = e.to_string();
                // 写入失败后不能直接 continue：子进程未回收会变成僵尸进程。
                let _ = child.kill();
                let _ = child.wait();
                continue;
            }
            match child.wait() {
                Ok(status) if status.success() => return Ok(()),
                Ok(_) => last_err = format!("{prog} 退出异常（无显示环境？）"),
                Err(e) => last_err = format!("等待 {prog} 失败: {e}"),
            }
        }
        Err(last_err)
    }
}

/// 仅供隔离桌面上的显式验收使用，产品 API 不提供系统剪贴板读取功能。
#[cfg(all(test, windows))]
fn read_system_clipboard() -> Result<String, String> {
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); [Console]::Write((Get-Clipboard -Raw))"])
        .output()
        .map_err(|e| format!("启动 powershell 失败: {e}"))?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{AllowedDir, CommandFilter, DirMode, SandboxPolicy};

    /// 构造执行器与**保持存活的临时目录**。
    ///
    /// ⚠️ 必须把 `TempDir` 一并返回 —— 它 drop 时会**删除目录**；
    /// 只返回路径会让目录在测试开始前就被删掉（症状：写文件报 os error 3）。
    fn exec() -> (ToolExecutor, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        // 允许读写该临时目录。
        std::fs::create_dir_all(root.join("sub")).unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: root.clone(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["echo".into(), "ls".into()],
                deny_list: vec!["rm".into()],
                allow_write_commands: false,
            },
            allow_clipboard: false,
            allow_port_tunnel: false,
            ..Default::default()
        };
        // 把根目录塞进执行器（测试用）。
        let e = ToolExecutor::new(p);
        (e, dir)
    }

    #[test]
    fn fs_read_and_write_respect_allowlist() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("hello.txt");
        // 诊断：确认规范化结果是目标的**文件系统真实名**（ISS-P1-04 后口径）。
        let checked = e
            .policy()
            .check_path(&f, true)
            .expect("授权目录内的路径应通过");
        assert_eq!(
            checked,
            real_of(&root).join("hello.txt"),
            "规范化结果必须是真实名路径（canonical 祖先 + 原尾段）"
        );

        // 写（授权目录是 ReadWrite）。
        let r = e.fs_write(&ToolArgs {
            path: Some(f.display().to_string()),
            content: Some("hi".into()),
            ..Default::default()
        });
        assert!(
            r.ok,
            "{:?} (root={} file={})",
            r.error,
            root.display(),
            f.display()
        );

        // 读回。
        let r = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        let (header, body) = r.output.split_once('\n').unwrap();
        assert!(header.starts_with("[fs_read] "), "{header}");
        assert_eq!(body, "hi");

        // 越权路径被拒（用**同级**目录，跨平台通用 —— 不能用 /etc/passwd，
        // 它在 Windows 上没有盘符语义、且语义不同）。
        let outside = root.parent().unwrap().join("outside-mobihop-test.txt");
        let r = e.fs_read(&ToolArgs {
            path: Some(outside.display().to_string()),
            ..Default::default()
        });
        assert!(!r.ok);
        let msg = r.error.unwrap();
        assert!(msg.contains("白名单") || msg.contains("穿越"), "{msg}");
    }

    #[test]
    fn fs_write_rejected_in_read_only_dir() {
        let dir = tempfile::tempdir().unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadOnly,
            }],
            ..Default::default()
        };
        let e = ToolExecutor::new(p);
        let r = e.fs_write(&ToolArgs {
            path: Some(dir.path().join("x.txt").display().to_string()),
            content: Some("y".into()),
            ..Default::default()
        });
        assert!(!r.ok);
        assert!(r.error.unwrap().contains("只读"));
    }

    /// D-P1-01：二进制文件不再因非 UTF-8 而整体失败（改为 base64 回传）。
    #[test]
    fn fs_read_returns_base64_for_binary_files() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("payload.bin");
        let bytes: Vec<u8> = (0u16..=255).map(|v| v as u8).collect();
        std::fs::write(&f, &bytes).unwrap();

        let r = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        assert!(
            r.output.starts_with("[fs_read] offset=0 delivered=256 total=256 next_offset=256 truncated=false encoding=base64"),
            "二进制必须标注 base64 与总长度: {}",
            &r.output[..r.output.len().min(120)]
        );
        use base64::Engine as _;
        let payload = r.output.split_once('\n').unwrap().1;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(payload.trim())
            .unwrap();
        assert_eq!(decoded, bytes, "base64 内容必须与原文件字节一致");
    }

    /// D-P1-01：大文件可按 offset/limit 分段读取。
    #[test]
    fn fs_read_supports_offset_and_limit() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("big.txt");
        let text = "0123456789abcdef".repeat(64); // 1024 字节
        std::fs::write(&f, &text).unwrap();

        let first = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            offset: Some(0),
            limit: Some(16),
            ..Default::default()
        });
        assert!(first.ok, "{:?}", first.error);
        let (header, body) = first.output.split_once('\n').unwrap();
        assert_eq!(body, "0123456789abcdef");
        assert!(
            header.contains("delivered=16") && header.contains("next_offset=16"),
            "状态头必须给出交付字节数与续读游标: {header}"
        );

        let second = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            offset: Some(16),
            limit: Some(16),
            ..Default::default()
        });
        assert!(second.ok, "{:?}", second.error);
        let (header, body) = second.output.split_once('\n').unwrap();
        assert_eq!(body, "0123456789abcdef");
        assert!(
            header.contains("offset=16") && header.contains("next_offset=32"),
            "offset 必须生效: {header}"
        );
    }

    /// H-8：大文件且未读完时，状态头必须带 `large=true` 与续读 / 文件传输提示；
    /// 小文件或已读完时不得带（不制造噪音）。
    #[test]
    fn fs_read_large_truncated_file_carries_transfer_hint() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();

        // 小文件（128 KiB，未读完）⇒ 不带提示。
        let small = root.join("small.txt");
        std::fs::write(&small, "0123456789abcdef".repeat(8192)).unwrap();
        let r = e.fs_read(&ToolArgs {
            path: Some(small.display().to_string()),
            ..Default::default()
        });
        let header = r.output.split('\n').next().unwrap().to_string();
        assert!(header.contains("truncated=true"), "{header}");
        assert!(
            !header.contains("large=true"),
            "小文件不得带大文件提示: {header}"
        );

        // 大文件（2 MiB，未读完）⇒ 带提示，且正文长度仍等于 delivered。
        let big = root.join("big.txt");
        std::fs::write(&big, "a".repeat(2 * 1024 * 1024)).unwrap();
        let r = e.fs_read(&ToolArgs {
            path: Some(big.display().to_string()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        let (header, body) = r.output.split_once('\n').unwrap();
        assert!(header.contains("truncated=true"), "{header}");
        assert!(header.contains("large=true"), "{header}");
        assert!(
            header.contains("transfer_hint=page_by_next_offset_or_use_file_transfer_plugin"),
            "{header}"
        );
        let delivered: u64 = header
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("delivered="))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            body.len() as u64,
            delivered,
            "提示必须只在状态头里，正文长度仍等于 delivered"
        );
    }

    /// D-P1-01（复审 P1-1）：默认读超过输出上限的大文本时，
    /// 状态头必须仍然存在（游标不能被截掉），且声明区间 == 交付区间。
    #[test]
    fn fs_read_large_text_keeps_cursor_header() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("large.txt");
        let text = "0123456789abcdef".repeat(8192); // 128 KiB
        std::fs::write(&f, &text).unwrap();

        let r = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        let (header, body) = r.output.split_once('\n').unwrap();
        assert!(
            header.starts_with("[fs_read] "),
            "首行必须永远是状态头: {header}"
        );
        assert!(header.contains("truncated=true"), "{header}");
        let delivered: u64 = header
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("delivered="))
            .unwrap()
            .parse()
            .unwrap();
        let next: u64 = header
            .split_whitespace()
            .find_map(|kv| kv.strip_prefix("next_offset="))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(next, delivered, "next_offset 必须等于 offset + delivered");
        assert_eq!(
            body.len() as u64,
            delivered,
            "交付的正文长度必须等于状态头声明的 delivered"
        );
        // 续读：按 next_offset 反复读，直到 truncated=false，拼接后应覆盖全文。
        let mut collected = body.to_string();
        let mut cursor = next;
        for _ in 0..16 {
            let rest = e.fs_read(&ToolArgs {
                path: Some(f.display().to_string()),
                offset: Some(cursor),
                ..Default::default()
            });
            assert!(rest.ok, "{:?}", rest.error);
            let (rest_header, rest_body) = rest.output.split_once('\n').unwrap();
            assert_eq!(
                rest_header
                    .split_whitespace()
                    .find_map(|kv| kv.strip_prefix("offset="))
                    .unwrap(),
                cursor.to_string(),
                "续读的 offset 必须等于上一次的 next_offset"
            );
            collected.push_str(rest_body);
            let next: u64 = rest_header
                .split_whitespace()
                .find_map(|kv| kv.strip_prefix("next_offset="))
                .unwrap()
                .parse()
                .unwrap();
            cursor = next;
            if !rest_header.contains("truncated=true") {
                break;
            }
        }
        assert_eq!(collected, text, "按 next_offset 续读必须能拼回全文");
    }

    /// D-P1-01（复审 P1-2）：大二进制文件按分段读取时，
    /// 每段 base64 都必须能独立解码（长度是 4 的倍数），拼回后与原文一致。
    #[test]
    fn fs_read_large_binary_segments_decode() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("large.bin");
        let bytes: Vec<u8> = (0..200_000u32).map(|v| (v % 251) as u8).collect();
        std::fs::write(&f, &bytes).unwrap();
        use base64::Engine as _;

        let mut collected: Vec<u8> = Vec::new();
        let mut offset = 0u64;
        for _ in 0..10 {
            let r = e.fs_read(&ToolArgs {
                path: Some(f.display().to_string()),
                offset: Some(offset),
                ..Default::default()
            });
            assert!(r.ok, "{:?}", r.error);
            let (header, body) = r.output.split_once('\n').unwrap();
            assert!(header.contains("encoding=base64"), "{header}");
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(body.trim())
                .expect("base64 段必须可独立解码");
            let delivered: u64 = header
                .split_whitespace()
                .find_map(|kv| kv.strip_prefix("delivered="))
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(decoded.len() as u64, delivered, "{header}");
            collected.extend_from_slice(&decoded);
            offset += delivered;
            if !header.contains("truncated=true") {
                break;
            }
        }
        assert_eq!(collected, bytes, "分段拼接必须与原文件完全一致");
    }

    /// D-P1-01（复审 P3-1）：越界 offset / 零 limit 必须明确报错，
    /// 不能静默返回空串。
    #[test]
    fn fs_read_rejects_invalid_range() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("small.txt");
        std::fs::write(&f, "hello").unwrap();

        let r = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            offset: Some(99),
            ..Default::default()
        });
        assert!(!r.ok, "越界 offset 必须报错");
        assert!(r.error.unwrap().contains("超出文件长度"));

        let r = e.fs_read(&ToolArgs {
            path: Some(f.display().to_string()),
            limit: Some(0),
            ..Default::default()
        });
        assert!(!r.ok, "limit=0 必须报错");
        assert!(r.error.unwrap().contains("limit"));
    }

    #[test]
    fn executor_limits_come_from_policy() {
        // E-6：策略里给了限额就按策略走（否则用缺省 30s / 64 KiB）。
        let policy = SandboxPolicy {
            command_timeout_ms: Some(1_500),
            max_output_bytes: Some(8_192),
            ..Default::default()
        };
        let e = ToolExecutor::new(policy);
        assert_eq!(e.command_timeout, Duration::from_millis(1_500));
        assert_eq!(e.max_output_bytes, 8_192);

        let e = ToolExecutor::new(SandboxPolicy::default());
        assert_eq!(e.command_timeout, Duration::from_secs(30));
        assert_eq!(e.max_output_bytes, 64 * 1024);
    }

    #[test]
    fn shell_exec_blocks_dangerous_command() {
        let (e, _dir) = exec();
        let r = e.shell_exec(&ToolArgs {
            command: Some("rm -rf /".into()),
            ..Default::default()
        });
        assert!(!r.ok);
        assert!(r.error.unwrap().contains("高危"));
    }

    #[test]
    fn shell_exec_runs_allowed_command() {
        let (e, _dir) = exec();
        let r = e.shell_exec(&ToolArgs {
            command: Some("echo hello-from-tool".into()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        assert!(r.output.contains("hello-from-tool"), "{}", r.output);
    }

    /// 把目录解析为真实名（与 sandbox 的 canonical 校验同口径）。
    fn real_of(p: &std::path::Path) -> std::path::PathBuf {
        std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf())
    }

    /// ISS-P0-04 回归：注入型复合命令必须被拒（修复前 `echo 1 && <任意>` 会直接执行）。
    #[test]
    fn shell_exec_rejects_shell_metacharacters() {
        let (e, _dir) = exec();
        for cmd in [
            "echo 1 && echo injected",
            "echo hi || echo injected",
            "echo hi | wc -l",
            "echo one; echo two",
            "echo a > out.txt",
            "cat < out.txt",
            "echo $(whoami)",
            "echo `id`",
            "echo (a)",
            "echo 'unterminated",
            "echo a\nb",
        ] {
            let r = e.shell_exec(&ToolArgs {
                command: Some(cmd.into()),
                ..Default::default()
            });
            assert!(!r.ok, "应拒绝复合语句/元字符: {cmd}");
            let err = r.error.unwrap();
            assert!(
                err.contains("shell") || err.contains("元字符") || err.contains("复合语句"),
                "{cmd} → {err}"
            );
        }
    }

    /// ISS-P0-04 回归：白名单不再按字符串前缀误命中（`echo_badprog` 不是 `echo`）。
    #[test]
    fn shell_exec_rejects_whitelist_prefix_fallthrough() {
        let (e, _dir) = exec();
        let r = e.shell_exec(&ToolArgs {
            command: Some("echo_badprog something".into()),
            ..Default::default()
        });
        assert!(!r.ok, "echo_badprog 不得被 `echo` 白名单前缀命中");
        assert!(r.error.unwrap().contains("白名单"));
    }

    /// 多词白名单条目（`git status`）按词元序列匹配。
    #[test]
    fn shell_exec_matches_multitoken_allow_entry() {
        let dir = tempfile::tempdir().unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["git status".into()],
                deny_list: vec![],
                allow_write_commands: false,
            },
            ..Default::default()
        };
        let e = ToolExecutor::new(p);
        // 不在白名单的写法必须被拒。
        let r = e.shell_exec(&ToolArgs {
            command: Some("git commit -m x".into()),
            ..Default::default()
        });
        assert!(!r.ok);
        assert!(r.error.unwrap().contains("白名单"));
        // `git status` 通过检查（git 不存在时执行失败，但失败原因不是“不在白名单”）。
        let r = e.shell_exec(&ToolArgs {
            command: Some("git status".into()),
            ..Default::default()
        });
        let err = r.error.unwrap_or_default();
        assert!(!err.contains("白名单"), "已通过检查后不应再报白名单: {err}");
    }

    /// ISS-P1-05 回归：超时后命令被终止并在几分钟内返回，不再留下挂死线程/孤儿进程。
    #[test]
    fn run_shell_timeout_terminates_child_and_returns_promptly() {
        let dir = tempfile::tempdir().unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["sleep".into(), "ping".into()],
                deny_list: vec![],
                allow_write_commands: false,
            },
            ..Default::default()
        };
        let e = ToolExecutor::new(p).with_timeout(Duration::from_millis(300));
        #[cfg(windows)]
        let slow = "ping 127.0.0.1 -n 30";
        #[cfg(not(windows))]
        let slow = "sleep 30";
        let start = std::time::Instant::now();
        let r = e.shell_exec(&ToolArgs {
            command: Some(slow.into()),
            ..Default::default()
        });
        let elapsed = start.elapsed();
        assert!(!r.ok, "超时必须报错");
        let err = r.error.unwrap();
        assert!(err.contains("超时") && err.contains("已终止"), "{err}");
        assert!(
            elapsed < Duration::from_secs(10),
            "超时后应在数秒内回收子进程，实际耗时 {elapsed:?}"
        );
    }

    /// 返修回归（Unix）：超时后整个**独立进程组**被回收 —— 孙进程不再残留。
    /// 直接经 `run_argv`（绕过策略；本测试只验证进程组隔离与回收，不带任何载荷）。
    #[cfg(unix)]
    #[test]
    fn timeout_kills_process_group_on_unix() {
        let dir = tempfile::tempdir().unwrap();
        let pidfile = dir.path().join("grandchild.pid");
        // sh 启动一个后台 sleep（孙进程）并记录其 pid，随后 wait 保持前台。
        let script = format!("sleep 30 & echo $! > {}; wait", pidfile.display());
        let argv = vec!["sh".to_string(), "-c".to_string(), script];
        let start = std::time::Instant::now();
        let r = run_argv(&argv, dir.path(), Duration::from_millis(500), 64 * 1024);
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "超时后应在数秒内返回: {:?}",
            start.elapsed()
        );
        assert!(r.is_err(), "超时必须报错");
        assert!(r.err().unwrap().contains("超时"));
        // 孙进程 pid 已被记录；轮询确认它在组 SIGKILL 后消失
        //（若只杀直属 sh，sleep 仍存活，本断言失败）。
        let pid = std::fs::read_to_string(&pidfile)
            .unwrap_or_default()
            .trim()
            .to_string();
        assert!(!pid.is_empty(), "孙进程 pid 未写入（测试自身问题）");
        let proc_entry = std::path::PathBuf::from("/proc").join(&pid);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while proc_entry.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !proc_entry.exists(),
            "孙进程（pid {pid}）应在进程组 SIGKILL 后被回收"
        );
    }

    /// 返修回归（Windows）：非内建的真实可执行文件走 **argv 直执**（不经 shell 重组），
    /// 既有正常用法不回退 —— `cmd` 本身作为可执行文件被直接启动。
    #[cfg(windows)]
    #[test]
    fn shell_exec_direct_spawns_real_executable_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: dir.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            command_filter: CommandFilter {
                read_only: false,
                allow_list: vec!["cmd".into()],
                deny_list: vec![],
                allow_write_commands: false,
            },
            ..Default::default()
        };
        let e = ToolExecutor::new(p);
        let r = e.shell_exec(&ToolArgs {
            command: Some("cmd /C ver".into()),
            ..Default::default()
        });
        assert!(r.ok, "argv 直执真实可执行文件应成功: {:?}", r.error);
        assert!(
            r.output.contains("Microsoft Windows"),
            "应取得 cmd.exe 的直执输出: {}",
            r.output
        );
    }

    /// 常规门禁不读写用户桌面；检查权限、文本和系统写入结果的传播。
    #[test]
    fn clipboard_reports_the_writer_result() {
        let (disabled, _dir) = exec();
        let args = ToolArgs {
            text: Some("甲乙".into()),
            ..Default::default()
        };
        assert!(
            !disabled
                .clipboard_sync_with(&args, |_| panic!("未启用时不调用系统后端"))
                .ok
        );
        let mut policy = disabled.policy().clone();
        policy.allow_clipboard = true;
        let executor = ToolExecutor::new(policy);
        assert!(
            !executor
                .clipboard_sync_with(&ToolArgs::default(), |_| panic!("缺文本时不调用系统后端"))
                .ok
        );
        let mut written = None;
        let ok = executor.clipboard_sync_with(&args, |text| {
            written = Some(text.to_owned());
            Ok(())
        });
        assert_eq!(written.as_deref(), Some("甲乙"));
        assert!(ok.ok && ok.output.contains("2 字符"));
        let failed = executor.clipboard_sync_with(&args, |_| Err("no display".into()));
        assert!(!failed.ok);
        assert!(failed.error.unwrap().contains("no display"));
    }

    /// 手工验收：会覆盖系统剪贴板，仅限隔离的 Windows 桌面。
    #[cfg(windows)]
    #[test]
    #[ignore = "writes the desktop clipboard; run explicitly in a disposable session"]
    fn clipboard_sync_uses_real_system_clipboard() {
        let (mut e, _dir) = exec();
        e = {
            let mut policy = e.policy().clone();
            policy.allow_clipboard = true;
            ToolExecutor::new(policy)
        };
        let text = "MobiHop 剪贴板验收";
        let r = e.clipboard_sync(&ToolArgs {
            text: Some(text.into()),
            ..Default::default()
        });
        assert!(r.ok, "Windows 上应能真实写入: {:?}", r.error);
        assert!(
            read_system_clipboard().is_ok_and(|value| value == text),
            "隔离桌面回读不一致"
        );
    }

    /// ISS-P1-04 回归（Unix）：授权目录内的符号链接不能指向目录外真实文件。
    #[cfg(unix)]
    #[test]
    fn fs_read_write_reject_symlink_escape() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let inner = tempfile::tempdir_in(outer.path()).unwrap();
        let secret = outer.path().join("host-secret.txt");
        std::fs::write(&secret, "TOP-SECRET").unwrap();
        // 授权目录内放一个指向目录外秘密文件的符号链接。
        symlink(&secret, inner.path().join("escape.txt")).unwrap();
        // 再放一个指向目录外**目录**的链接（新文件写入穿越）。
        let outside_dir = outer.path().join("outside-dir");
        std::fs::create_dir_all(&outside_dir).unwrap();
        symlink(&outside_dir, inner.path().join("escdir")).unwrap();

        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: inner.path().to_path_buf(),
                mode: DirMode::ReadWrite,
            }],
            ..Default::default()
        };
        let e = ToolExecutor::new(p);
        let r = e.fs_read(&ToolArgs {
            path: Some(inner.path().join("escape.txt").display().to_string()),
            ..Default::default()
        });
        assert!(!r.ok, "目录内 symlink 指向外部文件必须被拒");
        assert!(r.error.unwrap().contains("穿越"));
        let r = e.fs_write(&ToolArgs {
            path: Some(inner.path().join("escdir/new.txt").display().to_string()),
            content: Some("x".into()),
            ..Default::default()
        });
        assert!(!r.ok, "经由目录 symlink 写外部目录必须被拒");
        assert!(r.error.unwrap().contains("穿越"));
        assert!(
            !outside_dir.join("new.txt").exists(),
            "拒绝后不应在目录外落盘"
        );
    }

    /// ISS-P1-04 回归（Unix）：fs_search 不跟随符号链接，不泄露目录外文件名。
    #[cfg(unix)]
    #[test]
    fn fs_search_does_not_follow_symlinks() {
        use std::os::unix::fs::symlink;
        let outer = tempfile::tempdir().unwrap();
        let inner = tempfile::tempdir_in(outer.path()).unwrap();
        let outside_dir = outer.path().join("outside");
        std::fs::create_dir_all(&outside_dir).unwrap();
        std::fs::write(outside_dir.join("marker-secret.txt"), "x").unwrap();
        symlink(&outside_dir, inner.path().join("linkdir")).unwrap();
        let p = SandboxPolicy {
            allowed_dirs: vec![AllowedDir {
                path: inner.path().to_path_buf(),
                mode: DirMode::ReadOnly,
            }],
            ..Default::default()
        };
        let e = ToolExecutor::new(p);
        let r = e.fs_search(&ToolArgs {
            pattern: Some("marker-secret".into()),
            ..Default::default()
        });
        assert!(r.ok);
        assert!(
            !r.output.contains("marker-secret"),
            "搜索结果不应跟随符号链接探到目录外: {}",
            r.output
        );
    }

    #[test]
    fn clipboard_and_tunnel_disabled_by_default() {
        let (e, _dir) = exec();
        assert!(!e.clipboard_sync(&ToolArgs::default()).ok);
        assert!(!e.port_tunnel(&ToolArgs::default()).ok);
    }

    #[test]
    fn unknown_tool_is_rejected() {
        let (e, _dir) = exec();
        let r = e.call("rm_rf_everything", &ToolArgs::default());
        assert!(!r.ok);
        assert!(r.error.unwrap().contains("未知工具"));
    }

    #[test]
    fn output_is_truncated_at_limit() {
        let long = "x".repeat(1000);
        let t = truncate(&long, 100);
        assert!(t.len() < 300);
        assert!(t.contains("已截断"));
    }

    #[test]
    fn shell_environment_does_not_inherit_arbitrary_secrets() {
        let (executor, _dir) = exec();
        let key = "MHOP_SANDBOX_SECRET_TEST";
        let previous = std::env::var_os(key);
        std::env::set_var(key, "must-not-leak");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut policy = executor.policy().clone();
            #[cfg(windows)]
            policy
                .command_filter
                .allow_list
                .push("cmd.exe /d /c set".into());
            #[cfg(not(windows))]
            policy
                .command_filter
                .allow_list
                .push("/usr/bin/printenv".into());
            let executor = ToolExecutor::new(policy);
            executor.shell_exec(&ToolArgs {
                #[cfg(windows)]
                command: Some("cmd.exe /d /c set MHOP_SANDBOX_SECRET_TEST".into()),
                #[cfg(not(windows))]
                command: Some("/usr/bin/printenv MHOP_SANDBOX_SECRET_TEST".into()),
                ..Default::default()
            })
        }));
        match previous {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
        let result = result.unwrap();
        assert!(result.ok, "{:?}", result.error);
        assert!(!result.output.contains("must-not-leak"));
    }

    #[test]
    fn fs_read_treats_multibyte_text_straddling_probe_boundary_as_utf8() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        let f = root.join("chinese.txt");
        // 每字 3 字节：8 KiB 探测窗口在 8192 = 3*2730 + 2 处截断第 2731 个汉字，
        // 旧实现 from_utf8 整窗失败 → 中文文本被误判为二进制转成 base64。
        let text = "你好世界".repeat(2500);
        assert!(text.len() > 8 * 1024);
        std::fs::write(&f, &text).unwrap();
        let r = e.call(
            "fs_read",
            &ToolArgs {
                path: Some(f.display().to_string()),
                ..Default::default()
            },
        );
        assert!(r.ok, "{:?}", r.error);
        let header = r.output.lines().next().unwrap_or_default();
        assert!(
            header.contains("encoding=utf8"),
            "中文文本应按 utf8 返回: {header}"
        );
        assert!(r.output.contains("你好世界"));
    }

    #[test]
    fn fs_search_enforces_hit_limit_inside_one_directory() {
        let (e, _dir) = exec();
        let root = e.policy().allowed_dirs[0].path.clone();
        for i in 0..700 {
            std::fs::write(root.join(format!("hit-{i:04}.log")), "x").unwrap();
        }
        let r = e.fs_search(&ToolArgs {
            pattern: Some("hit-".into()),
            ..Default::default()
        });
        assert!(r.ok, "{:?}", r.error);
        let count = r.output.lines().filter(|l| !l.trim().is_empty()).count();
        assert!(
            count <= 500,
            "同一扁平目录的命中数也必须受 500 上限约束，实际 {count}"
        );
    }
}
