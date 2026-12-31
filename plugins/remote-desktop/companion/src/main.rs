//! Native Companion 入口：stdin/stdout 逐行 JSON-RPC。
//!
//! 宿主会清空环境变量，只注入 `MHOP_COMPANION=1` 等标识。
//! 手工调试时必须显式设置该变量，避免被误当成普通 CLI 运行。

use std::io::{self, BufRead, Write};

use mrd_companion::Companion;

#[cfg(windows)]
static CRASH_LOG_HANDLE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 把本进程 stderr 重定向到数据目录日志文件（宿主以 null/piped 方式拉起
/// companion 时 eprintln 诊断会丢失，真机排查只能靠此文件：
/// `%LOCALAPPDATA%\MobiHop\remote-desktop\rd-companion.log`，约 4MB 轮转）。
/// 只动 stderr，不碰承担 JSON-RPC 的 stdout。失败静默（保持原 stderr）。
#[cfg(windows)]
fn redirect_stderr_to_log() {
    use std::os::windows::io::AsRawHandle;
    let Some(dir) = mrd_companion::companion_data_dir() else {
        return;
    };
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("rd-companion.log");
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() > 4 * 1024 * 1024 {
            let _ = std::fs::remove_file(dir.join("rd-companion.log.1"));
            let _ = std::fs::rename(&path, dir.join("rd-companion.log.1"));
        }
    }
    let Ok(file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .truncate(false)
        .open(&path)
    else {
        return;
    };
    let handle = windows::Win32::Foundation::HANDLE(file.as_raw_handle());
    CRASH_LOG_HANDLE.store(
        file.as_raw_handle() as usize,
        std::sync::atomic::Ordering::SeqCst,
    );
    unsafe {
        let _ = windows::Win32::System::Console::SetStdHandle(
            windows::Win32::System::Console::STD_ERROR_HANDLE,
            handle,
        );
    }
    // 句柄必须活满进程周期：泄漏 File（不关闭），fd 由 OS 在退出时回收。
    std::mem::forget(file);
}

#[cfg(windows)]
mod crash_filter {
    use core::ffi::c_void;
    use std::sync::atomic::Ordering;

    #[repr(C)]
    struct ExceptionRecord {
        exception_code: u32,
        exception_flags: u32,
        exception_record: *const ExceptionRecord,
        exception_address: *const c_void,
        number_parameters: u32,
    }

    #[repr(C)]
    struct ExceptionPointers {
        exception_record: *const ExceptionRecord,
        context_record: *const c_void,
    }

    type UnhandledExceptionFilter = unsafe extern "system" fn(*const ExceptionPointers) -> i32;

    extern "system" {
        fn SetUnhandledExceptionFilter(
            filter: Option<UnhandledExceptionFilter>,
        ) -> Option<UnhandledExceptionFilter>;
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
        fn GetModuleFileNameW(module: *mut c_void, filename: *mut u16, size: u32) -> u32;
        fn GetCurrentThreadId() -> u32;
        fn WriteFile(
            file: *mut c_void,
            buffer: *const u8,
            bytes_to_write: u32,
            bytes_written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
    }

    struct StackBuf {
        data: [u8; 512],
        len: usize,
    }

    impl StackBuf {
        fn new() -> Self {
            Self {
                data: [0; 512],
                len: 0,
            }
        }
        fn push_bytes(&mut self, bytes: &[u8]) {
            let room = self.data.len().saturating_sub(self.len);
            let n = bytes.len().min(room);
            self.data[self.len..self.len + n].copy_from_slice(&bytes[..n]);
            self.len += n;
        }
        fn push_hex(&mut self, mut val: u64, min_digits: usize) {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut tmp = [0u8; 16];
            let mut i = 0;
            while val > 0 || i < min_digits {
                tmp[i] = HEX[(val & 0xf) as usize];
                val >>= 4;
                i += 1;
            }
            while i > 0 {
                i -= 1;
                self.push_bytes(&tmp[i..i + 1]);
            }
        }
        fn push_dec(&mut self, mut val: u64) {
            let mut tmp = [0u8; 20];
            let mut i = 0;
            if val == 0 {
                self.push_bytes(b"0");
                return;
            }
            while val > 0 {
                tmp[i] = b'0' + (val % 10) as u8;
                val /= 10;
                i += 1;
            }
            while i > 0 {
                i -= 1;
                self.push_bytes(&tmp[i..i + 1]);
            }
        }
    }

    unsafe extern "system" fn filter(info: *const ExceptionPointers) -> i32 {
        let handle = super::CRASH_LOG_HANDLE.load(Ordering::Relaxed) as *mut c_void;
        if handle.is_null() || info.is_null() {
            return 0;
        }
        let rec = (*info).exception_record;
        if rec.is_null() {
            return 0;
        }
        let code = (*rec).exception_code;
        let addr = (*rec).exception_address as usize;
        let tid = GetCurrentThreadId();
        let pid = std::process::id();

        let mut buf = StackBuf::new();
        buf.push_bytes(b"[crash pid=");
        buf.push_dec(pid as u64);
        buf.push_bytes(b" tid=");
        buf.push_dec(tid as u64);
        buf.push_bytes(b"] unhandled SEH exception code=0x");
        buf.push_hex(code as u64, 8);
        buf.push_bytes(b" addr=0x");
        buf.push_hex(addr as u64, 1);

        // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | UNCHANGED_REFCOUNT
        let mut hmod: *mut c_void = core::ptr::null_mut();
        if GetModuleHandleExW(6, addr as *const u16, &mut hmod) != 0 && !hmod.is_null() {
            let mut name_w = [0u16; 260];
            let n = GetModuleFileNameW(hmod, name_w.as_mut_ptr(), name_w.len() as u32) as usize;
            buf.push_bytes(b" mod=");
            let start = name_w[..n]
                .iter()
                .rposition(|&c| c == b'\\' as u16 || c == b'/' as u16)
                .map(|p| p + 1)
                .unwrap_or(0);
            for &ch in &name_w[start..n] {
                let b = if ch < 0x80 { ch as u8 } else { b'?' };
                buf.push_bytes(&[b]);
            }
            buf.push_bytes(b"+0x");
            buf.push_hex(addr.saturating_sub(hmod as usize) as u64, 1);
        }
        buf.push_bytes(b"\r\n");
        let mut written = 0u32;
        let _ = WriteFile(
            handle,
            buf.data.as_ptr(),
            buf.len as u32,
            &mut written,
            core::ptr::null_mut(),
        );
        // EXCEPTION_CONTINUE_SEARCH: 保留系统 WER / CrashDumps 正常生成转储。
        0
    }

    pub fn install() {
        unsafe {
            let _ = SetUnhandledExceptionFilter(Some(filter));
        }
    }
}

fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("unnamed");
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "<non-string panic payload>".to_string()
        };
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        mrd_companion::log_diag(&format!("[panic] thread={name} at {loc}: {payload}"));
    }));
}

fn main() {
    #[cfg(target_os = "macos")]
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some("--macos-viewer") {
            if let Some(sock) = args.next() {
                std::process::exit(mrd_companion::macos::viewer::run_viewer_subprocess(&sock));
            }
            std::process::exit(2);
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut args = std::env::args().skip(1);
        if args.next().as_deref() == Some("--linux-viewer") {
            if let Some(sock) = args.next() {
                std::process::exit(mrd_companion::linux::viewer::run_viewer_subprocess(&sock));
            }
            std::process::exit(2);
        }
    }

    if std::env::var("MHOP_COMPANION").as_deref() != Ok("1") {
        eprintln!("mobihop-rd-host is a MobiHop native companion, not a standalone CLI.");
        eprintln!("Set MHOP_COMPANION=1 and speak line-delimited JSON-RPC on stdin/stdout.");
        std::process::exit(2);
    }

    // RD18：MobiHop 以系统服务（session 0）运行时，Companion 会被拉在 session 0，
    // 而 DXGI 采集在 session 0 不可用（`not_interactive_session`）。先尝试把自己
    // 重新拉进交互会话（stdio JSON-RPC 由父进程原样代理，宿主侧语义不变）。
    // RD18-fix：**跳转失败必须被记住**。继续在 session 0 跑是可以的（这样宿主
    // 还能拿到明确的错误码），但绝不能「静默降级」——`desktop_host_start` 会带
    // `not_interactive_session` 明确失败，并把这里的失败原因带给面板。
    // 成功时本函数**不返回**（父进程被交互会话里的子进程接管）。
    //
    // Wave 5：DPI 感知依赖 user32.dll，必须放在 session 0 判定之后；否则服务进程
    // 在进入重拉逻辑前就会把 user32 提前加载进地址空间。
    #[cfg(windows)]
    {
        let session_zero = mrd_companion::win::session::is_session_zero();
        if session_zero {
            if let Err(e) = mrd_companion::win::session::relaunch_in_interactive_session() {
                mrd_companion::session::record_relaunch_failure(e.clone());
                eprintln!("[rd] 重新拉进交互会话失败，继续在 session 0 运行（采集不可用）：{e}");
            }
        } else {
            // 最早声明进程 DPI 感知：之后 DXGI 显示器矩形 / GetSystemMetrics / 窗口客户区
            // 全部是物理像素，杜绝「一份物理、一份虚拟化逻辑」的混算错位（此前只在
            // 被控启动/列显示器时才声明，主控查看器路径可能整程未声明）。
            mrd_companion::win::dxgi::enable_dpi_awareness();
            // RD21.11：重拉起的子进程显式绑到交互窗口站/桌面（见 attach_to_interactive_desktop）。
            // 失败只留痕不中断：采集仍可借助会话级 duplication 工作，注入路径靠诊断定位。
            if let Err(e) = mrd_companion::win::session::attach_to_interactive_desktop() {
                eprintln!("[rd] 附着到交互窗口站/桌面失败（注入可能落到错误桌面）：{e}");
            }
        }
    }

    // 重拉起回退/附着处理完之后再落日志：存活进程即最终进程，路径不漂。
    #[cfg(windows)]
    redirect_stderr_to_log();
    install_panic_hook();
    #[cfg(windows)]
    crash_filter::install();
    mrd_companion::log_diag(&format!(
        "companion started v{} log={:?}",
        env!("CARGO_PKG_VERSION"),
        mrd_companion::companion_log_path()
    ));

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());
    let mut companion = Companion::new();
    // 绝不在 initialize 握手之前同步执行 maybe_autostart_host()，避免慢机上 DXGI/QUIC 初始化
    // 超过宿主 initialize 超时而被 kill_tree 误杀（在首条 initialize 响应 flush 后立即异步触发）。
    #[cfg(windows)]
    if mrd_companion::win::session::current_process_is_system()
        && !mrd_companion::win::session::is_session_zero()
    {
        // 解锁后空闲平滑交回最小权限用户态进程：5s 巡检一次，未锁屏且零活跃会话持续 15s 则退出，
        // 交由宿主重新拉起 UserSession。
        std::thread::spawn(|| {
            let mut unlocked_idle_secs = 0u32;
            loop {
                std::thread::sleep(std::time::Duration::from_secs(5));
                let cur_sid = mrd_companion::win::dxgi::current_session_id();
                let ready_handback =
                    mrd_companion::win::session::session_ready_for_user_handback(cur_sid);
                let active = mrd_companion::active_session_count();
                if ready_handback && active == 0 {
                    unlocked_idle_secs += 5;
                    if unlocked_idle_secs >= 15 {
                        mrd_companion::log_diag(&format!(
                            "[rd] SYSTEM 代理检测到会话已登录解锁且空闲 15s (session={cur_sid})，退出以交回用户态进程"
                        ));
                        std::process::exit(0);
                    }
                } else {
                    unlocked_idle_secs = 0;
                }
            }
        });
    }

    let mut did_post_init_autostart = false;
    let mut exit_reason = "stdin_eof".to_string();
    let mut lines_handled: u64 = 0;
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                exit_reason = format!("stdin_read_error:{error}");
                eprintln!("stdin read error: {error}");
                break;
            }
        };
        lines_handled += 1;
        if let Some(response) = companion.handle_line(&line) {
            if let Err(error) = writeln!(out, "{response}").and_then(|_| out.flush()) {
                exit_reason = format!("stdout_write_error:{error}");
                break;
            }
        }
        if !did_post_init_autostart && line.contains("\"initialize\"") {
            did_post_init_autostart = true;
            companion.maybe_autostart_host();
        }
    }
    mrd_companion::log_diag(&format!(
        "companion exiting reason={exit_reason} lines={lines_handled}"
    ));
}
