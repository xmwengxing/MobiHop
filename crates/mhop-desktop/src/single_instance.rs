//! 桌面端单实例：重复启动只唤醒已有窗口，不创建第二个托盘图标。

#[cfg(windows)]
mod imp {
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::time::Duration;

    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
        INFINITE,
    };

    const MUTEX_NAME: &str = "Local\\MobiHop.Desktop.SingleInstance";
    const ACTIVATE_EVENT_NAME: &str = "Local\\MobiHop.Desktop.ActivateExisting";

    static EVENT_HANDLE: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// 第一个实例返回 true；已有实例时通知它显示窗口并返回 false。
    pub fn acquire_single_instance() -> bool {
        let mutex_name = wide(MUTEX_NAME);
        let mutex = unsafe { CreateMutexW(std::ptr::null(), 0, mutex_name.as_ptr()) };
        if mutex.is_null() {
            // 无法创建互斥量时不拦截启动，避免因为系统异常让用户完全打不开应用。
            return true;
        }
        let already_exists = unsafe { GetLastError() == ERROR_ALREADY_EXISTS };
        if already_exists {
            let event_name = wide(ACTIVATE_EVENT_NAME);
            for _ in 0..30 {
                let event = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, event_name.as_ptr()) };
                if !event.is_null() {
                    unsafe {
                        SetEvent(event);
                        CloseHandle(event);
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            unsafe { CloseHandle(mutex) };
            return false;
        }
        let event_name = wide(ACTIVATE_EVENT_NAME);
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, event_name.as_ptr()) };
        if !event.is_null() {
            EVENT_HANDLE.store(event, Ordering::SeqCst);
        }
        // mutex 句柄必须保持打开直到进程退出：不调用 CloseHandle。
        true
    }

    /// 在后台等待第二实例的唤醒信号，回调交给主线程聚焦/打开已有窗口。
    pub fn spawn_activation_listener<F>(on_activate: F)
    where
        F: Fn() + Send + 'static,
    {
        std::thread::Builder::new()
            .name("mhop-single-instance".into())
            .spawn(move || {
                let event = EVENT_HANDLE.load(Ordering::SeqCst);
                if event.is_null() {
                    return;
                }
                loop {
                    let waited = unsafe { WaitForSingleObject(event, INFINITE) };
                    if waited == WAIT_OBJECT_0 {
                        on_activate();
                    } else {
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            })
            .ok();
    }
}

#[cfg(windows)]
pub use imp::{acquire_single_instance, spawn_activation_listener};

#[cfg(target_os = "macos")]
mod macos {
    use std::fs::{File, OpenOptions};
    use std::sync::Mutex;

    /// 锁文件句柄必须一直持有到进程退出，否则 flock 会被释放。
    static LOCK_FILE: Mutex<Option<File>> = Mutex::new(None);

    /// 第一个实例返回 true；已有实例时返回 false（调用方记录日志后退出）。
    ///
    /// 用每用户临时目录下的锁文件 + `flock`（`File::try_lock`）。从 Finder 重复
    /// 打开同一 `.app` 时 LaunchServices 本身就会激活已有进程；这里兜住命令行
    /// 直接再启动一份的场景。
    pub fn acquire_single_instance() -> bool {
        let path = std::env::temp_dir().join("dev.mobihop.desktop.lock");
        let file = match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
        {
            Ok(file) => file,
            // 打不开锁文件时不拦截启动，避免因为系统异常让用户完全打不开应用。
            Err(_) => return true,
        };
        #[allow(clippy::incompatible_msrv)]
        match file.try_lock() {
            Ok(()) => {
                *LOCK_FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
                true
            }
            Err(_) => false,
        }
    }

    pub fn spawn_activation_listener<F>(_on_activate: F)
    where
        F: Fn() + Send + 'static,
    {
    }
}

#[cfg(target_os = "macos")]
pub use macos::{acquire_single_instance, spawn_activation_listener};

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{File, OpenOptions};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::Duration;

    /// 锁文件句柄必须一直持有到进程退出，否则 flock 会被释放。
    static LOCK_FILE: Mutex<Option<File>> = Mutex::new(None);

    const LOCK_NAME: &str = "mobihop-desktop.lock";
    const SOCKET_NAME: &str = "mobihop-desktop.sock";
    const SHOW_MESSAGE: &str = "show";

    fn runtime_dir() -> PathBuf {
        std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute())
            .unwrap_or_else(std::env::temp_dir)
    }

    fn lock_path(dir: &Path) -> PathBuf {
        dir.join(LOCK_NAME)
    }

    fn socket_path(dir: &Path) -> PathBuf {
        dir.join(SOCKET_NAME)
    }

    fn notify_existing(dir: &Path) {
        for _ in 0..30 {
            if let Ok(mut stream) = UnixStream::connect(socket_path(dir)) {
                let _ = stream.write_all(format!("{SHOW_MESSAGE}\n").as_bytes());
                let _ = stream.flush();
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn acquire_in(dir: &Path) -> bool {
        let file = match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path(dir))
        {
            Ok(file) => file,
            // 打不开锁文件时不拦截启动，避免因为系统异常让用户完全打不开应用。
            Err(_) => return true,
        };
        #[allow(clippy::incompatible_msrv)]
        match file.try_lock() {
            Ok(()) => {
                *LOCK_FILE.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
                true
            }
            Err(_) => {
                notify_existing(dir);
                false
            }
        }
    }

    /// 第一个实例返回 true；已有实例时通知它显示窗口并返回 false。
    pub fn acquire_single_instance() -> bool {
        acquire_in(&runtime_dir())
    }

    fn spawn_listener_in<F>(dir: &Path, on_activate: F)
    where
        F: Fn() + Send + 'static,
    {
        let path = socket_path(dir);
        let _ = std::fs::remove_file(&path);
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(_) => return,
        };
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        std::thread::Builder::new()
            .name("mhop-single-instance".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { break };
                    let mut line = String::new();
                    let _ = BufReader::new(&mut stream).read_line(&mut line);
                    if is_show_message(&line) {
                        on_activate();
                    }
                }
            })
            .ok();
    }

    fn is_show_message(line: &str) -> bool {
        line.trim() == SHOW_MESSAGE
    }

    /// 在后台等待第二实例的唤醒信号，回调交给主线程聚焦/打开已有窗口。
    pub fn spawn_activation_listener<F>(on_activate: F)
    where
        F: Fn() + Send + 'static,
    {
        spawn_listener_in(&runtime_dir(), on_activate);
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn show_message_parsing() {
            assert!(is_show_message("show\n"));
            assert!(is_show_message(" show \r\n"));
            assert!(!is_show_message(""));
            assert!(!is_show_message("quit\n"));
        }

        #[test]
        fn second_instance_is_rejected_and_wakes_first() {
            let dir = std::env::temp_dir().join(format!("mhop-si-test-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            spawn_listener_in(&dir, move || {
                let _ = tx.send(());
            });
            assert!(acquire_in(&dir), "第一个实例应成功");
            assert!(!acquire_in(&dir), "第二个实例应被拦截");
            rx.recv_timeout(Duration::from_secs(3))
                .expect("已有实例应收到唤醒消息");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::{acquire_single_instance, spawn_activation_listener};

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn acquire_single_instance() -> bool {
    true
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
pub fn spawn_activation_listener<F>(_on_activate: F)
where
    F: Fn() + Send + 'static,
{
}
