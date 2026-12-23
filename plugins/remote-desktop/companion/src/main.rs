//! Native Companion 入口：stdin/stdout 逐行 JSON-RPC。
//!
//! 宿主会清空环境变量，只注入 `MHOP_COMPANION=1` 等标识。
//! 手工调试时必须显式设置该变量，避免被误当成普通 CLI 运行。

use std::io::{self, BufRead, Write};

use mrd_companion::Companion;

/// 把本进程 stderr 重定向到数据目录日志文件（宿主以 null/piped 方式拉起
/// companion 时 eprintln 诊断会丢失，真机排查只能靠此文件：
/// `%LOCALAPPDATA%\MobiHop\remote-desktop\rd-companion.log`，约 4MB 轮转）。
/// 只动 stderr，不碰承担 JSON-RPC 的 stdout。失败静默（保持原 stderr）。
#[cfg(windows)]
fn redirect_stderr_to_log() {
    use std::os::windows::io::AsRawHandle;
    let base = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("TEMP").map(std::path::PathBuf::from));
    let Some(base) = base else { return };
    let dir = base.join("MobiHop").join("remote-desktop");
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
    unsafe {
        let _ = windows::Win32::System::Console::SetStdHandle(
            windows::Win32::System::Console::STD_ERROR_HANDLE,
            handle,
        );
    }
    // 句柄必须活满进程周期：泄漏 File（不关闭），fd 由 OS 在退出时回收。
    std::mem::forget(file);
}

fn main() {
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
    // 超过宿主 initialize 超时而被 kill_tree 误杀（被控自启由 mhop-rpc 在启用/就绪时异步触发）。

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(error) => {
                eprintln!("stdin read error: {error}");
                break;
            }
        };
        if let Some(response) = companion.handle_line(&line) {
            if writeln!(out, "{response}")
                .and_then(|_| out.flush())
                .is_err()
            {
                break;
            }
        }
    }
}
