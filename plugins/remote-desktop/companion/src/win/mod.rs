//! Windows 平台实现：DXGI 采集 + Media Foundation 编码 + SendInput 输入注入。

pub mod audio;
pub mod device_account;
pub mod display_layout;
pub mod dxgi;
pub(crate) mod gpu;
pub mod input;
pub mod mf;
pub mod mf_dec;
pub mod native_enc;
pub mod privacy;
pub mod session;
pub mod viewer;
pub mod viewer_status;
pub mod viewer_ui;
pub mod virtual_clipboard;
pub mod wgc;

use windows::core::PCSTR;
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

/// Windows 多媒体高精度定时器（默认 1ms）RAII 守卫。
///
/// 动态加载 `winmm.dll` 并配对调用 `timeBeginPeriod` / `timeEndPeriod`，
/// 消除 Windows 默认 15.625ms 系统时钟节拍对 30/60fps 采集节拍造成的量化抖动；
/// 零额外 crate 依赖，流水线退出时自动释放，绝不泄漏全局定时器分辨率。
pub struct HighResTimerGuard {
    period_ms: u32,
    end_fn: unsafe extern "system" fn(u32) -> u32,
    module: HMODULE,
}

// SAFETY: `HMODULE` 与静态 DLL 函数指针可在同进程任意线程释放；`timeEndPeriod` 为线程安全系统 API。
unsafe impl Send for HighResTimerGuard {}

impl HighResTimerGuard {
    /// 申请 `period_ms` 毫秒系统定时器精度；成功返回 RAII 守卫，失败安全降级返回 `None`。
    pub fn acquire(period_ms: u32) -> Option<Self> {
        let period = period_ms.max(1);
        // SAFETY: 静态 NUL 结尾 ASCII 常量，系统内置 `winmm.dll` 只读加载。
        let module = unsafe { LoadLibraryA(PCSTR(c"winmm.dll".as_ptr().cast())) }.ok()?;
        let begin_sym =
            unsafe { GetProcAddress(module, PCSTR(c"timeBeginPeriod".as_ptr().cast())) };
        let end_sym = unsafe { GetProcAddress(module, PCSTR(c"timeEndPeriod".as_ptr().cast())) };
        let (Some(begin_ptr), Some(end_ptr)) = (begin_sym, end_sym) else {
            // SAFETY: `module` 由上方 `LoadLibraryA` 成功获得。
            let _ = unsafe { FreeLibrary(module) };
            return None;
        };
        // SAFETY: `timeBeginPeriod` / `timeEndPeriod` 均为 `extern "system" fn(u32) -> u32`。
        let begin_fn: unsafe extern "system" fn(u32) -> u32 =
            unsafe { std::mem::transmute(begin_ptr) };
        let end_fn: unsafe extern "system" fn(u32) -> u32 = unsafe { std::mem::transmute(end_ptr) };
        // `TIMERR_NOERROR == 0`
        if unsafe { begin_fn(period) } != 0 {
            let _ = unsafe { FreeLibrary(module) };
            return None;
        }
        Some(Self {
            period_ms: period,
            end_fn,
            module,
        })
    }
}

impl Drop for HighResTimerGuard {
    fn drop(&mut self) {
        // SAFETY: 与 `acquire` 中的 `timeBeginPeriod(self.period_ms)` 严格配对，且先释放精度再卸载模块。
        unsafe {
            let _ = (self.end_fn)(self.period_ms);
            let _ = FreeLibrary(self.module);
        }
    }
}

#[cfg(test)]
mod timer_tests {
    use super::HighResTimerGuard;

    #[test]
    fn high_res_timer_guard_acquires_and_drops_cleanly() {
        let guard = HighResTimerGuard::acquire(1);
        assert!(
            guard.is_some(),
            "winmm.dll timeBeginPeriod(1) should succeed on Windows"
        );
        drop(guard);
    }
}
