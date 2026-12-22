//! 被控端防休眠（`prevent_sleep`）：宿主运行期间阻止本机进入睡眠 / 关闭显示器，
//! 避免查看器闲置或最小化一段时间后，被控端按系统电源计划息屏、锁屏——届时桌面采集
//! 切到安全桌面而停帧（查看器保留最后一帧，看起来仍「正常显示」），`SendInput` 也会
//! 被安全桌面 / UIPI 拒绝，表现为画面正常但键鼠完全无法操作。
//!
//! 设计：
//! - 独立守护线程持有平台资源：`SetThreadExecutionState` 是**线程级**状态，必须由同一
//!   线程设置与清除；Linux / macOS 持有一个 `systemd-inhibit` / `caffeinate` 子进程；
//! - 每 15 秒重申请一次：既持续重置显示器空闲计时（防息屏/屏保），也自愈被系统重置的状态；
//! - `set_enabled(false)` 或 `Drop` 立即唤醒并释放资源，宿主停止后不留残留。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// 重申请间隔：小于 Windows 默认 1 分钟屏保/息屏计时，留足余量。
const REFRESH_INTERVAL: Duration = Duration::from_secs(15);

/// 可运行时开关的防休眠守护。`Drop` 时释放平台资源并回收守护线程。
pub struct SleepInhibitor {
    enabled: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SleepInhibitor {
    /// 创建守护线程并按 `enabled` 立即生效（不阻塞调用方）。
    pub fn new(enabled: bool) -> Self {
        let enabled_flag = Arc::new(AtomicBool::new(enabled));
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let e = enabled_flag.clone();
        let s = stop.clone();
        let w = wake.clone();
        let thread = std::thread::Builder::new()
            .name("mrd-keep-awake".into())
            .spawn(move || {
                let mut guard = platform::Guard::new();
                let mut active = false;
                loop {
                    let want = e.load(Ordering::Acquire) && !s.load(Ordering::Acquire);
                    if want {
                        if !active {
                            active = true;
                            let ok = guard.engage();
                            crate::log_diag(&format!(
                                "[rd-power] sleep inhibitor engaged (prevent_sleep=on, ok={ok})"
                            ));
                        } else {
                            let _ = guard.refresh();
                        }
                    } else if active {
                        active = false;
                        guard.release();
                        crate::log_diag("[rd-power] sleep inhibitor released");
                    }
                    if s.load(Ordering::Acquire) {
                        break;
                    }
                    let (lock, cv) = &*w;
                    let mut notified = lock.lock().unwrap_or_else(|err| err.into_inner());
                    if !*notified && !s.load(Ordering::Acquire) {
                        let (next, _) = cv
                            .wait_timeout(notified, REFRESH_INTERVAL)
                            .unwrap_or_else(|err| err.into_inner());
                        notified = next;
                    }
                    *notified = false;
                }
                if active {
                    guard.release();
                }
            })
            .ok();
        Self {
            enabled: enabled_flag,
            stop,
            wake,
            thread,
        }
    }

    /// 运行时开启 / 关闭防休眠（立即生效，不阻塞调用方）。
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
        self.wake_worker();
    }

    /// 当前是否处于开启状态（配置值；平台实际生效以守护线程为准）。
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    fn wake_worker(&self) {
        let (lock, cv) = &*self.wake;
        let mut notified = lock.lock().unwrap_or_else(|err| err.into_inner());
        *notified = true;
        cv.notify_all();
    }
}

impl Drop for SleepInhibitor {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.wake_worker();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[cfg(windows)]
mod platform {
    use windows::Win32::System::Power::{
        SetThreadExecutionState, ES_CONTINUOUS, ES_DISPLAY_REQUIRED, ES_SYSTEM_REQUIRED,
    };

    pub struct Guard;

    impl Guard {
        pub fn new() -> Self {
            Self
        }

        /// `ES_SYSTEM_REQUIRED` 阻止系统睡眠，`ES_DISPLAY_REQUIRED` 重置显示器空闲计时
        /// （阻止息屏 / 屏保 / 由此触发的空闲锁屏）。
        pub fn engage(&mut self) -> bool {
            // 返回值是「上一次的线程执行状态」，首次调用为 0 属正常，不能据此判失败。
            let _ = unsafe {
                SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED | ES_DISPLAY_REQUIRED)
            };
            true
        }

        pub fn refresh(&mut self) -> bool {
            self.engage()
        }

        pub fn release(&mut self) {
            // 清掉本线程的持续执行状态，系统恢复按电源计划休眠。
            let _ = unsafe { SetThreadExecutionState(ES_CONTINUOUS) };
        }
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    /// 用 `systemd-inhibit` 阻塞 idle / sleep 抑制锁；无 systemd-inhibit 时优雅降级为无操作。
    pub struct Guard {
        child: Option<Child>,
    }

    impl Guard {
        pub fn new() -> Self {
            Self { child: None }
        }

        pub fn engage(&mut self) -> bool {
            if let Some(child) = self.child.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    return true;
                }
            }
            self.child = None;
            let mut cmd = Command::new("systemd-inhibit");
            cmd.args([
                "--what=idle:sleep",
                "--who=MobiHop",
                "--why=Remote desktop host active",
                "--mode=block",
                "sleep",
                "infinity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
            // P1-21：父进程异常退出时由内核发送 SIGTERM，避免 systemd-inhibit 孤儿化导致永不休眠。
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                    Ok(())
                });
            }
            match cmd.spawn() {
                Ok(child) => {
                    self.child = Some(child);
                    true
                }
                Err(_) => false,
            }
        }

        pub fn refresh(&mut self) -> bool {
            self.engage()
        }

        pub fn release(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::process::{Child, Command, Stdio};

    /// 用 `caffeinate` 阻止显示器与系统睡眠；失败时优雅降级为无操作。
    pub struct Guard {
        child: Option<Child>,
    }

    impl Guard {
        pub fn new() -> Self {
            Self { child: None }
        }

        pub fn engage(&mut self) -> bool {
            if let Some(child) = self.child.as_mut() {
                if matches!(child.try_wait(), Ok(None)) {
                    return true;
                }
            }
            self.child = None;
            match Command::new("caffeinate")
                .args([
                    "-d",
                    "-i",
                    "-m",
                    "-s",
                    "-w",
                    &std::process::id().to_string(),
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    self.child = Some(child);
                    true
                }
                Err(_) => false,
            }
        }

        pub fn refresh(&mut self) -> bool {
            self.engage()
        }

        pub fn release(&mut self) {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
mod platform {
    pub struct Guard;

    impl Guard {
        pub fn new() -> Self {
            Self
        }

        pub fn engage(&mut self) -> bool {
            false
        }

        pub fn refresh(&mut self) -> bool {
            false
        }

        pub fn release(&mut self) {}
    }
}

#[cfg(test)]
mod tests {
    use super::SleepInhibitor;
    use std::time::Duration;

    #[test]
    fn inhibitor_toggles_and_drops_cleanly() {
        let inhibitor = SleepInhibitor::new(true);
        assert!(inhibitor.is_enabled());
        inhibitor.set_enabled(false);
        assert!(!inhibitor.is_enabled());
        inhibitor.set_enabled(true);
        assert!(inhibitor.is_enabled());
        std::thread::sleep(Duration::from_millis(50));
        drop(inhibitor);
    }

    #[test]
    fn inhibitor_can_start_disabled() {
        let inhibitor = SleepInhibitor::new(false);
        assert!(!inhibitor.is_enabled());
        inhibitor.set_enabled(true);
        assert!(inhibitor.is_enabled());
        drop(inhibitor);
    }
}
