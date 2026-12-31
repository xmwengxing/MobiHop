//! WebView 内存优化（仅 Windows / WebView2 生效，其他平台为空实现）。
//!
//! 职责：
//! 1. [`attach`]：在窗口最小化时把 WebView2 `controller` 设为不可见（wry 0.57.2 在
//!    `WM_SIZE(SIZE_MINIMIZED)` 下未调用 `SetIsVisible(false)`），并把
//!    `ICoreWebView2_19::SetMemoryUsageTargetLevel` 切到 `LOW`；恢复时切回可见与 `NORMAL`。
//!    运行期若 WebView2 版本过旧不支持 `ICoreWebView2_19`，仅记录 debug 日志并跳过，
//!    不影响窗口正常使用。
//! 2. [`trim_process_memory`]：在最后一个窗口销毁且宽限期后仍无窗口时整理主进程堆并建议
//!    系统裁剪工作集。**注意**：这主要降低 Working Set 与专用工作集（任务管理器「内存」），
//!    Private Bytes 不一定同步下降。

use tauri::{Runtime, WebviewWindow};

/// 为窗口绑定最小化/恢复时的 WebView2 内存目标切换。
#[cfg(target_os = "windows")]
pub fn attach<R: Runtime>(window: &WebviewWindow<R>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tauri::{Manager, WindowEvent};

    let minimized_state = Arc::new(AtomicBool::new(window.is_minimized().unwrap_or(false)));
    let app_handle = window.app_handle().clone();
    let label = window.label().to_string();

    window.on_window_event(move |event| match event {
        WindowEvent::Resized(_) | WindowEvent::Focused(true) => {
            let Some(w) = app_handle.get_webview_window(&label) else {
                return;
            };
            let is_min = w.is_minimized().unwrap_or(false);
            let prev = minimized_state.swap(is_min, Ordering::SeqCst);
            if prev == is_min {
                return;
            }
            apply_minimized_state(&w, is_min);
        }
        _ => {}
    });
}

/// 非 Windows 平台由系统 WebKit 自行管理内存，此处无操作。
#[cfg(not(target_os = "windows"))]
pub fn attach<R: Runtime>(_window: &WebviewWindow<R>) {}

#[cfg(target_os = "windows")]
fn apply_minimized_state<R: Runtime>(window: &WebviewWindow<R>, minimized: bool) {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
    };
    use windows_core::Interface;

    let label = window.label().to_string();
    let res = window.with_webview(move |webview| {
        let controller = webview.controller();
        unsafe {
            if let Err(err) = controller.SetIsVisible(!minimized) {
                tracing::debug!(window = %label, minimized, error = %err, "WebView2 SetIsVisible failed");
            }
            match controller.CoreWebView2() {
                Ok(core) => match core.cast::<ICoreWebView2_19>() {
                    Ok(v19) => {
                        let level = if minimized {
                            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                        } else {
                            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                        };
                        if let Err(err) = v19.SetMemoryUsageTargetLevel(level) {
                            tracing::debug!(
                                window = %label,
                                minimized,
                                error = %err,
                                "WebView2 SetMemoryUsageTargetLevel failed"
                            );
                        } else {
                            tracing::debug!(
                                window = %label,
                                minimized,
                                "WebView2 memory target level updated"
                            );
                        }
                    }
                    Err(err) => {
                        tracing::debug!(
                            window = %label,
                            error = %err,
                            "WebView2 runtime does not support ICoreWebView2_19; skipped memory target level"
                        );
                    }
                },
                Err(err) => {
                    tracing::debug!(window = %label, error = %err, "WebView2 CoreWebView2 lookup failed");
                }
            }
        }
    });
    if let Err(err) = res {
        tracing::debug!(error = %err, minimized, "with_webview call failed");
    }
}

/// 在无任何打开窗口后整理主进程堆并请求系统裁剪工作集。
///
/// 主要降低 Working Set 与专用工作集（WSPrivate），Private Bytes 不一定下降。
#[cfg(target_os = "windows")]
pub fn trim_process_memory() {
    use windows_sys::Win32::System::Memory::{
        GetProcessHeap, HeapCompact, SetProcessWorkingSetSizeEx,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        let heap = GetProcessHeap();
        if !heap.is_null() {
            let _ = HeapCompact(heap, 0);
        }
        let _ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0);
    }
    tracing::debug!("已执行主进程堆整理与工作集裁剪");
}

/// 非 Windows 平台无操作。
#[cfg(not(target_os = "windows"))]
pub fn trim_process_memory() {}
