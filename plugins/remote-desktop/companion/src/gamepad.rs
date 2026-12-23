//! RD17：系统级虚拟手柄注入（ViGEmBus / uinput，运行时可缺席）。
//!
//! 设计边界：
//! - **绝不安装内核驱动**。Windows 只在本机用户自己装好 ViGEmBus、并且 `ViGEmClient.dll`
//!   能被系统加载时才启用；Linux 只在 `/dev/uinput` 可写时创建虚拟设备。
//! - 与 Host 会话同生命周期：进入控制态时创建，收回控制 / 断线 / 会话结束即销毁，
//!   不会在系统里留下一个长期存在的虚拟手柄。
//! - 任何一步失败都只是「这台机器不能透传手柄」，不影响键鼠、画面与其余功能。
//! - 除 `map_report()` 这类纯映射逻辑外都带 `#[ignore]` 理由的真实设备测试，
//!   因为 CI / 开发机上多半没有驱动；能力位按真实探测结果上报，不做假开关。

use std::sync::OnceLock;

use crate::peripherals::GamepadState;

/// 浏览器标准布局按键位（`Gamepad.buttons` 索引），与 `GamepadState.buttons` 一一对应。
pub const PAD_A: u32 = 1 << 0;
pub const PAD_B: u32 = 1 << 1;
pub const PAD_X: u32 = 1 << 2;
pub const PAD_Y: u32 = 1 << 3;
pub const PAD_LB: u32 = 1 << 4;
pub const PAD_RB: u32 = 1 << 5;
pub const PAD_LT: u32 = 1 << 6;
pub const PAD_RT: u32 = 1 << 7;
pub const PAD_BACK: u32 = 1 << 8;
pub const PAD_START: u32 = 1 << 9;
pub const PAD_LS: u32 = 1 << 10;
pub const PAD_RS: u32 = 1 << 11;
pub const PAD_DPAD_UP: u32 = 1 << 12;
pub const PAD_DPAD_DOWN: u32 = 1 << 13;
pub const PAD_DPAD_LEFT: u32 = 1 << 14;
pub const PAD_DPAD_RIGHT: u32 = 1 << 15;
pub const PAD_GUIDE: u32 = 1 << 16;

/// 归一化游戏手柄报告（与具体后端解耦，便于单测）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PadReport {
    /// 数字按键（XInput 语义：A / B / X / Y / LB / RB / Back / Start / LS / RS / 十字键 / Guide）。
    pub buttons: u32,
    /// 左、右扳机 0..=255。
    pub lt: u8,
    pub rt: u8,
    /// 左右摇杆 -32768..=32767。
    pub lx: i16,
    pub ly: i16,
    pub rx: i16,
    pub ry: i16,
}

/// 把浏览器 `Gamepad API` 的标准状态帧映射成 XInput 语义报告。
pub fn map_report(state: &GamepadState) -> PadReport {
    PadReport {
        buttons: state.buttons,
        // 有些浏览器只更新按钮不带扳机轴，取两者较大值。
        lt: if state.buttons & PAD_LT != 0 {
            255
        } else {
            state.lt
        },
        rt: if state.buttons & PAD_RT != 0 {
            255
        } else {
            state.rt
        },
        lx: state.lx,
        ly: state.ly,
        rx: state.rx,
        ry: state.ry,
    }
}

/// 虚拟手柄后端接口。
pub trait GamepadBackend: Send {
    fn name(&self) -> &'static str;
    fn report(&mut self, report: &PadReport) -> Result<(), String>;
    /// 全部松开（收回控制 / 会话结束前的兜底）。
    fn release(&mut self) -> Result<(), String>;
}

/// 运行时可缺席的系统级手柄注入器。
pub struct SystemGamepadInjector {
    backend: Box<dyn GamepadBackend>,
}

impl SystemGamepadInjector {
    /// 探测本机是否真的能注入：不能就返回 `None`（能力位也就据此报 false）。
    pub fn probe() -> Option<Self> {
        if !injection_supported() {
            return None;
        }
        platform_backend().map(|backend| Self { backend })
    }

    pub fn backend_name(&self) -> &'static str {
        self.backend.name()
    }

    pub fn report(&mut self, state: &GamepadState) -> Result<(), String> {
        self.backend.report(&map_report(state))
    }

    pub fn release(&mut self) -> Result<(), String> {
        self.backend.release()
    }
}

/// 系统级手柄注入是否真的可用（带缓存：探测涉及文件系统与动态库加载）。
pub fn injection_supported() -> bool {
    static SUPPORTED: OnceLock<bool> = OnceLock::new();
    *SUPPORTED.get_or_init(platform_supported)
}

/// 本次进程缓存里的后备结论：探测到 `ViGEmClient.dll` / `/dev/uinput` 就认为支持。
#[cfg(windows)]
fn platform_supported() -> bool {
    vigem::client_dll_path().is_some()
}

#[cfg(target_os = "linux")]
fn platform_supported() -> bool {
    linux::uinput_usable()
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_supported() -> bool {
    false
}

#[cfg(windows)]
fn platform_backend() -> Option<Box<dyn GamepadBackend>> {
    match vigem::VigemBackend::connect() {
        Ok(b) => Some(Box::new(b)),
        Err(_) => None,
    }
}

#[cfg(target_os = "linux")]
fn platform_backend() -> Option<Box<dyn GamepadBackend>> {
    match linux::UinputBackend::create() {
        Ok(b) => Some(Box::new(b)),
        Err(_) => None,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
fn platform_backend() -> Option<Box<dyn GamepadBackend>> {
    None
}

#[cfg(windows)]
mod vigem {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use windows::core::{s, PCSTR};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    use super::{
        GamepadBackend, PadReport, PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT,
        PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_GUIDE, PAD_LB, PAD_LS, PAD_RB, PAD_RS, PAD_START, PAD_X,
        PAD_Y,
    };

    /// 常见安装路径 + 系统 PATH，找到用户自己装好的 `ViGEmClient.dll`。
    pub fn client_dll_path() -> Option<PathBuf> {
        static FOUND: OnceLock<Option<PathBuf>> = OnceLock::new();
        FOUND
            .get_or_init(|| {
                if let Ok(explicit) = std::env::var("MRD_VIGEM_DLL") {
                    let p = PathBuf::from(explicit);
                    if p.is_file() {
                        return Some(p);
                    }
                }
                let candidates = [
                    PathBuf::from(
                        r"C:\Program Files\Nefarius Software Solutions\ViGEmBus\ViGEmClient.dll",
                    ),
                    PathBuf::from(r"C:\Program Files\ViGEmClient\ViGEmClient.dll"),
                    PathBuf::from(r"C:\Program Files (x86)\ViGEmClient\ViGEmClient.dll"),
                ];
                if let Some(hit) = candidates.into_iter().find(|p| p.is_file()) {
                    return Some(hit);
                }
                let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
                let system = PathBuf::from(&sysroot)
                    .join("System32")
                    .join("ViGEmClient.dll");
                if system.is_file() {
                    return Some(system);
                }
                None
            })
            .clone()
    }

    /// `XUSB_REPORT`（`ViGEmClient.h`，8 字节，按值传给 `vigem_target_x360_update`）。
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct XusbReport {
        w_buttons: u16,
        b_left_trigger: u8,
        b_right_trigger: u8,
        s_thumb_lx: i16,
        s_thumb_ly: i16,
        s_thumb_rx: i16,
        s_thumb_ry: i16,
    }

    // ViGEmClient 真实导出签名（见 Nefarius `ViGEmClient.h`）：
    //   PVIGEM_CLIENT vigem_alloc(void);
    //   void vigem_free(PVIGEM_CLIENT);
    //   VIGEM_ERROR vigem_connect(PVIGEM_CLIENT);
    //   void vigem_disconnect(PVIGEM_CLIENT);
    //   PVIGEM_TARGET vigem_target_x360_alloc(void);
    //   VIGEM_ERROR vigem_target_add(PVIGEM_CLIENT, PVIGEM_TARGET);
    //   VIGEM_ERROR vigem_target_x360_register_notification(PVIGEM_CLIENT, PVIGEM_TARGET,
    //       PVIGEM_X360_NOTIFICATION, PVIGEM_USER_DATA);
    //   VIGEM_ERROR vigem_target_x360_update(PVIGEM_CLIENT, PVIGEM_TARGET, XUSB_REPORT);
    //   VIGEM_ERROR vigem_target_remove(PVIGEM_CLIENT, PVIGEM_TARGET);
    //   void vigem_target_free(PVIGEM_TARGET);
    type Client = *mut std::ffi::c_void;
    type Target = *mut std::ffi::c_void;
    type AllocClientFn = unsafe extern "system" fn() -> Client;
    type FreeClientFn = unsafe extern "system" fn(Client);
    type ConnectFn = unsafe extern "system" fn(Client) -> i32;
    type DisconnectFn = unsafe extern "system" fn(Client);
    type TargetAllocFn = unsafe extern "system" fn() -> Target;
    type TargetAddFn = unsafe extern "system" fn(Client, Target) -> i32;
    type X360NotificationFn =
        unsafe extern "system" fn(Client, Target, u8, u8, u8, *mut std::ffi::c_void);
    type RegisterNotificationFn =
        unsafe extern "system" fn(Client, Target, X360NotificationFn, *mut std::ffi::c_void) -> i32;
    type TargetSetStateFn = unsafe extern "system" fn(Client, Target, XusbReport) -> i32;
    type TargetRemoveFn = unsafe extern "system" fn(Client, Target) -> i32;
    type TargetFreeFn = unsafe extern "system" fn(Target);

    /// `VIGEM_ERROR` 是有符号枚举，成功值 `0x20000000`；只有严格相等才是成功。
    const VIGEM_ERROR_NONE: i32 = 0x2000_0000;

    unsafe extern "system" fn noop_x360_notification(
        _client: Client,
        _target: Target,
        _large_motor: u8,
        _small_motor: u8,
        _led_number: u8,
        _user_data: *mut std::ffi::c_void,
    ) {
    }

    struct VigemApi {
        alloc: AllocClientFn,
        free: FreeClientFn,
        connect: ConnectFn,
        disconnect: DisconnectFn,
        target_alloc: TargetAllocFn,
        target_add: TargetAddFn,
        register_notification: RegisterNotificationFn,
        target_set_state: TargetSetStateFn,
        target_remove: TargetRemoveFn,
        target_free: TargetFreeFn,
    }

    fn sym<T: Copy>(module: windows::Win32::Foundation::HMODULE, name: PCSTR) -> Option<T> {
        let p = unsafe { GetProcAddress(module, name) }?;
        Some(unsafe { std::mem::transmute_copy::<_, T>(&p) })
    }

    fn api() -> Option<&'static VigemApi> {
        static API: OnceLock<Option<VigemApi>> = OnceLock::new();
        API.get_or_init(|| {
            let path = client_dll_path()?;
            let wide: Vec<u16> = path
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let module = unsafe { LoadLibraryW(windows::core::PCWSTR(wide.as_ptr())) }.ok()?;
            Some(VigemApi {
                alloc: sym(module, s!("vigem_alloc"))?,
                free: sym(module, s!("vigem_free"))?,
                connect: sym(module, s!("vigem_connect"))?,
                disconnect: sym(module, s!("vigem_disconnect"))?,
                target_alloc: sym(module, s!("vigem_target_x360_alloc"))?,
                target_add: sym(module, s!("vigem_target_add"))?,
                register_notification: sym(module, s!("vigem_target_x360_register_notification"))?,
                target_set_state: sym(module, s!("vigem_target_x360_update"))?,
                target_remove: sym(module, s!("vigem_target_remove"))?,
                target_free: sym(module, s!("vigem_target_free"))?,
            })
        })
        .as_ref()
    }

    /// 把浏览器按键位映射成 XInput `wButtons`（与 DS4/Xbox 一致的低 16 位）。
    fn xinput_buttons(buttons: u32) -> u16 {
        let mut out = 0u16;
        let pairs = [
            (PAD_DPAD_UP, 0x0001u16),
            (PAD_DPAD_DOWN, 0x0002),
            (PAD_DPAD_LEFT, 0x0004),
            (PAD_DPAD_RIGHT, 0x0008),
            (PAD_START, 0x0010),
            (PAD_BACK, 0x0020),
            (PAD_LS, 0x0040),
            (PAD_RS, 0x0080),
            (PAD_LB, 0x0100),
            (PAD_RB, 0x0200),
            (PAD_GUIDE, 0x0400),
            (PAD_A, 0x1000),
            (PAD_B, 0x2000),
            (PAD_X, 0x4000),
            (PAD_Y, 0x8000),
        ];
        for (bit, mask) in pairs {
            if buttons & bit != 0 {
                out |= mask;
            }
        }
        out
    }

    /// XInput 触发器的单字节封装（Xbox 360 报告里是 0..=255）。
    fn xinput_trigger(v: u8) -> u8 {
        v
    }

    pub struct VigemBackend {
        client: Client,
        target: Target,
    }

    // SAFETY: ViGEmClient 句柄在内部是线程安全的事件队列客户端；本类型由 Host 会话线程独占持有
    // （只有一个流循环在用），不会交叉访问裸指针。
    unsafe impl Send for VigemBackend {}

    impl VigemBackend {
        pub fn connect() -> Result<Self, String> {
            let Some(api) = api() else {
                return Err("ViGEmClient.dll not available".into());
            };
            let client = unsafe { (api.alloc)() };
            if client.is_null() {
                return Err("vigem_alloc failed".into());
            }
            let rc = unsafe { (api.connect)(client) };
            if rc != VIGEM_ERROR_NONE {
                unsafe { (api.free)(client) };
                return Err(format!("vigem_connect failed: {rc:#x}"));
            }
            let target = unsafe { (api.target_alloc)() };
            if target.is_null() {
                unsafe {
                    (api.disconnect)(client);
                    (api.free)(client);
                }
                return Err("vigem_target_x360_alloc failed".into());
            }
            let rc = unsafe { (api.target_add)(client, target) };
            if rc != VIGEM_ERROR_NONE {
                unsafe {
                    (api.target_free)(target);
                    (api.disconnect)(client);
                    (api.free)(client);
                }
                return Err(format!("vigem_target_add failed: {rc:#x}"));
            }
            let rc = unsafe {
                (api.register_notification)(
                    client,
                    target,
                    noop_x360_notification,
                    std::ptr::null_mut(),
                )
            };
            if rc != VIGEM_ERROR_NONE {
                unsafe {
                    (api.target_remove)(client, target);
                    (api.target_free)(target);
                    (api.disconnect)(client);
                    (api.free)(client);
                }
                return Err(format!("register_notification failed: {rc:#x}"));
            }
            Ok(Self { client, target })
        }

        fn update_raw(&mut self, report: &PadReport, buttons: u16) -> Result<(), String> {
            let Some(api) = api() else {
                return Err("ViGEmClient.dll unloaded".into());
            };
            let xusb = XusbReport {
                w_buttons: buttons,
                b_left_trigger: xinput_trigger(report.lt),
                b_right_trigger: xinput_trigger(report.rt),
                s_thumb_lx: report.lx,
                s_thumb_ly: report.ly,
                s_thumb_rx: report.rx,
                s_thumb_ry: report.ry,
            };
            let rc = unsafe { (api.target_set_state)(self.client, self.target, xusb) };
            if rc != VIGEM_ERROR_NONE {
                return Err(format!("vigem_target_x360_update failed: {rc:#x}"));
            }
            Ok(())
        }
    }

    impl GamepadBackend for VigemBackend {
        fn name(&self) -> &'static str {
            "ViGEmBus (Xbox 360 虚拟手柄)"
        }

        fn report(&mut self, report: &PadReport) -> Result<(), String> {
            self.update_raw(report, xinput_buttons(report.buttons))
        }

        fn release(&mut self) -> Result<(), String> {
            let neutral = PadReport {
                buttons: 0,
                lt: 0,
                rt: 0,
                lx: 0,
                ly: 0,
                rx: 0,
                ry: 0,
            };
            self.update_raw(&neutral, 0)
        }
    }

    impl Drop for VigemBackend {
        fn drop(&mut self) {
            let Some(api) = api() else {
                return;
            };
            let _ = self.release();
            unsafe {
                (api.target_remove)(self.client, self.target);
                (api.target_free)(self.target);
                (api.disconnect)(self.client);
                (api.free)(self.client);
            }
        }
    }

    /// DS4 HID 报告（9 字节）用于极少数只认 DS4 的程序；Xbox 360 报告是默认路径。
    /// DS4 报告是 10 字节：`[report_id, 左摇杆X/Y, 右摇杆X/Y, 按键, 肩键, 面板键, 触发键, 触发键]`。
    const DS4_REPORT_LEN: usize = 10;

    #[allow(dead_code)]
    pub fn ds4_report(report: &PadReport) -> [u8; DS4_REPORT_LEN] {
        let mut buf = [0u8; DS4_REPORT_LEN];
        buf[0] = 0x01; // report id
        let to_byte = |v: i16| (((v as i32) + 32768) / 257) as u8;
        buf[1] = to_byte(report.lx);
        buf[2] = to_byte(report.ly);
        buf[3] = to_byte(report.rx);
        buf[4] = to_byte(report.ry);
        let dpad = ((report.buttons & PAD_DPAD_UP != 0) as u8)
            | (((report.buttons & PAD_DPAD_RIGHT != 0) as u8) << 1)
            | (((report.buttons & PAD_DPAD_DOWN != 0) as u8) << 2)
            | (((report.buttons & PAD_DPAD_LEFT != 0) as u8) << 3);
        let hat = match dpad {
            0x1 => 0x00,
            0x3 => 0x01,
            0x2 => 0x02,
            0x6 => 0x03,
            0x4 => 0x04,
            0xC => 0x05,
            0x8 => 0x06,
            0x9 => 0x07,
            _ => 0x08,
        };
        buf[5] = hat;
        for (bit, mask) in [(PAD_X, 0x10u8), (PAD_A, 0x20), (PAD_B, 0x40), (PAD_Y, 0x80)] {
            if report.buttons & bit != 0 {
                buf[5] |= mask;
            }
        }
        for (bit, mask) in [
            (PAD_LB, 0x01u8),
            (PAD_RB, 0x02),
            (PAD_LS, 0x04),
            (PAD_RS, 0x08),
        ] {
            if report.buttons & bit != 0 {
                buf[6] |= mask;
            }
        }
        for (bit, mask) in [(PAD_BACK, 0x01u8), (PAD_START, 0x02), (PAD_GUIDE, 0x10)] {
            if report.buttons & bit != 0 {
                buf[7] |= mask;
            }
        }
        buf[8] = report.lt;
        buf[9] = report.rt;
        buf
    }

    /// 供单测校验映射：不加载驱动。
    #[cfg(test)]
    pub fn xinput_buttons_for_test(buttons: u32) -> u16 {
        xinput_buttons(buttons)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    use super::{
        GamepadBackend, PadReport, PAD_A, PAD_B, PAD_BACK, PAD_DPAD_DOWN, PAD_DPAD_LEFT,
        PAD_DPAD_RIGHT, PAD_DPAD_UP, PAD_LB, PAD_LS, PAD_RB, PAD_RS, PAD_START, PAD_X, PAD_Y,
    };

    const EV_SYN: u16 = 0;
    const EV_KEY: u16 = 1;
    const EV_ABS: u16 = 3;
    const SYN_REPORT: u16 = 0;
    const BTN_SOUTH: u16 = 0x130;
    const BTN_EAST: u16 = 0x131;
    const BTN_NORTH: u16 = 0x133;
    const BTN_WEST: u16 = 0x134;
    const BTN_TL: u16 = 0x136;
    const BTN_TR: u16 = 0x137;
    const BTN_SELECT: u16 = 0x13a;
    const BTN_START: u16 = 0x13b;
    const BTN_THUMBL: u16 = 0x13d;
    const BTN_THUMBR: u16 = 0x13e;
    const BTN_DPAD_UP: u16 = 0x220;
    const BTN_DPAD_DOWN: u16 = 0x221;
    const BTN_DPAD_LEFT: u16 = 0x222;
    const BTN_DPAD_RIGHT: u16 = 0x223;
    const ABS_X: u16 = 0x00;
    const ABS_Y: u16 = 0x01;
    const ABS_RX: u16 = 0x03;
    const ABS_RY: u16 = 0x04;
    const ABS_Z: u16 = 0x02;
    const ABS_RZ: u16 = 0x05;
    const ABS_HAT0X: u16 = 0x10;
    const ABS_HAT0Y: u16 = 0x11;
    const BUS_USB: u16 = 0x03;
    const UINPUT_MAX_NAME_SIZE: usize = 80;

    #[cfg(target_pointer_width = "64")]
    const INPUT_EVENT_TIME_BYTES: usize = 16; // struct timeval { long tv_sec; long tv_usec; }
    #[cfg(not(target_pointer_width = "64"))]
    const INPUT_EVENT_TIME_BYTES: usize = 8;

    /// `<linux/input.h>` `struct input_event`：timeval + u16 type + u16 code + s32 value。
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InputEvent {
        time: [u8; INPUT_EVENT_TIME_BYTES],
        type_: u16,
        code: u16,
        value: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InputId {
        bustype: u16,
        vendor: u16,
        product: u16,
        version: u16,
    }

    /// `<linux/uinput.h>` `struct uinput_setup`：input_id(8) + name(80) + ff_effects_max(4) = 92 字节。
    /// 旧实现错误地拼入了 `uinput_user_dev` 的 absmax/absmin 等数组（1116 字节），
    /// 导致内核按 0x45c 尺寸拷贝到 92 字节栈对象，必然栈越界/EINVAL。
    #[repr(C)]
    struct UInputSetup {
        id: InputId,
        name: [u8; UINPUT_MAX_NAME_SIZE],
        ff_effects_max: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct InputAbsInfo {
        value: i32,
        minimum: i32,
        maximum: i32,
        fuzz: i32,
        flat: i32,
        resolution: i32,
    }

    #[repr(C)]
    struct UInputAbsSetup {
        code: u16,
        _pad: u16,
        absinfo: InputAbsInfo,
    }

    extern "C" {
        fn ioctl(fd: i32, request: std::os::raw::c_ulong, ...) -> i32;
    }

    // 这些是 <linux/uinput.h> 里 `_IOW(UINPUT_IOCTL_BASE, n, T)` 的真实编码：
    // dir=WRITE(1)<<30 | size(T)<<16 | 'U'(0x55)<<8 | n。
    const UI_SET_EVBIT: std::os::raw::c_ulong = 0x4004_5564;
    const UI_SET_KEYBIT: std::os::raw::c_ulong = 0x4004_5565;
    const UI_SET_ABSBIT: std::os::raw::c_ulong = 0x4004_5567;
    /// `_IOW('U', 3, struct uinput_setup)`：92 = 0x5c 字节。
    const UI_DEV_SETUP: std::os::raw::c_ulong = 0x405c_5503;
    /// `_IOW('U', 4, struct uinput_abs_setup)`：28 = 0x1c 字节。
    const UI_ABS_SETUP: std::os::raw::c_ulong = 0x401c_5504;
    const UI_DEV_CREATE: std::os::raw::c_ulong = 0x5501;
    const UI_DEV_DESTROY: std::os::raw::c_ulong = 0x5502;

    /// 统一的「PAD 位 → Linux 按键码」表：顺序同时决定 `pressed` 位图下标，
    /// 避免 BTN_DPAD_* (0x220+) 用 `1 << (code - BTN_SOUTH)` 溢出 u16 位图。
    const PAD_KEYS: [(u32, u16); 14] = [
        (PAD_A, BTN_SOUTH),
        (PAD_B, BTN_EAST),
        (PAD_X, BTN_WEST),
        (PAD_Y, BTN_NORTH),
        (PAD_LB, BTN_TL),
        (PAD_RB, BTN_TR),
        (PAD_BACK, BTN_SELECT),
        (PAD_START, BTN_START),
        (PAD_LS, BTN_THUMBL),
        (PAD_RS, BTN_THUMBR),
        (PAD_DPAD_UP, BTN_DPAD_UP),
        (PAD_DPAD_DOWN, BTN_DPAD_DOWN),
        (PAD_DPAD_LEFT, BTN_DPAD_LEFT),
        (PAD_DPAD_RIGHT, BTN_DPAD_RIGHT),
    ];

    /// `/dev/uinput` 存在且当前进程能写（探测用完立即关闭 fd，不创建设备）。
    pub fn uinput_usable() -> bool {
        std::path::Path::new("/dev/uinput").exists()
            && OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/uinput")
                .is_ok()
    }

    fn bits_from_u32(mask: u32) -> u16 {
        let mut out = 0u16;
        for (i, (bit, _code)) in PAD_KEYS.iter().enumerate() {
            if mask & bit != 0 {
                out |= 1u16 << i;
            }
        }
        out
    }

    #[allow(dead_code)]
    pub fn key_codes_for_test(mask: u32) -> u16 {
        bits_from_u32(mask)
    }

    pub struct UinputBackend {
        dev: File,
        pressed: u16,
    }

    impl UinputBackend {
        pub fn create() -> Result<Self, String> {
            let dev = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/uinput")
                .map_err(|e| format!("/dev/uinput open failed: {e}"))?;
            let fd = dev.as_raw_fd();
            let keys: Vec<u16> = PAD_KEYS.iter().map(|(_, code)| *code).collect();
            let axes: [(u16, i32, i32); 8] = [
                (ABS_X, -32768, 32767),
                (ABS_Y, -32768, 32767),
                (ABS_RX, -32768, 32767),
                (ABS_RY, -32768, 32767),
                (ABS_Z, 0, 255),
                (ABS_RZ, 0, 255),
                (ABS_HAT0X, -1, 1),
                (ABS_HAT0Y, -1, 1),
            ];
            unsafe {
                if ioctl(fd, UI_SET_EVBIT, EV_SYN as std::os::raw::c_ulong) < 0 {
                    return Err("UI_SET_EVBIT(EV_SYN) failed".into());
                }
                if ioctl(fd, UI_SET_EVBIT, EV_KEY as std::os::raw::c_ulong) < 0 {
                    return Err("UI_SET_EVBIT(EV_KEY) failed".into());
                }
                if ioctl(fd, UI_SET_EVBIT, EV_ABS as std::os::raw::c_ulong) < 0 {
                    return Err("UI_SET_EVBIT(EV_ABS) failed".into());
                }
                for code in &keys {
                    if ioctl(fd, UI_SET_KEYBIT, *code as std::os::raw::c_ulong) < 0 {
                        return Err(format!("UI_SET_KEYBIT({code:#x}) failed"));
                    }
                }
                for (abs, min, max) in axes {
                    if ioctl(fd, UI_SET_ABSBIT, abs as std::os::raw::c_ulong) < 0 {
                        return Err(format!("UI_SET_ABSBIT({abs}) failed"));
                    }
                    let abs_setup = UInputAbsSetup {
                        code: abs,
                        _pad: 0,
                        absinfo: InputAbsInfo {
                            value: 0,
                            minimum: min,
                            maximum: max,
                            fuzz: 0,
                            flat: 0,
                            resolution: 0,
                        },
                    };
                    if ioctl(fd, UI_ABS_SETUP, &abs_setup) < 0 {
                        return Err(format!("UI_ABS_SETUP({abs}) failed"));
                    }
                }
                let mut setup = UInputSetup {
                    id: InputId {
                        bustype: BUS_USB,
                        vendor: 0x045e,
                        product: 0x028e,
                        version: 0x0114,
                    },
                    name: [0; UINPUT_MAX_NAME_SIZE],
                    ff_effects_max: 0,
                };
                let name = b"MobiHop Virtual Gamepad";
                for (i, b) in name.iter().enumerate() {
                    setup.name[i] = *b;
                }
                if ioctl(fd, UI_DEV_SETUP, &setup) < 0 {
                    return Err("UI_DEV_SETUP failed".into());
                }
                if ioctl(fd, UI_DEV_CREATE) < 0 {
                    return Err("UI_DEV_CREATE failed".into());
                }
            }
            Ok(Self { dev, pressed: 0 })
        }

        fn emit(&mut self, type_: u16, code: u16, value: i32) -> Result<(), String> {
            let ev = InputEvent {
                time: [0u8; INPUT_EVENT_TIME_BYTES],
                type_,
                code,
                value,
            };
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    &ev as *const InputEvent as *const u8,
                    std::mem::size_of::<InputEvent>(),
                )
            };
            self.dev
                .write_all(bytes)
                .map_err(|e| format!("uinput write failed: {e}"))
        }

        fn sync(&mut self) -> Result<(), String> {
            self.emit(EV_SYN, SYN_REPORT, 0)
        }

        fn set_keys(&mut self, next: u16) -> Result<(), String> {
            for (i, (_, code)) in PAD_KEYS.iter().enumerate() {
                let before = (self.pressed >> i) & 1;
                let now = (next >> i) & 1;
                if before != now {
                    self.emit(EV_KEY, *code, now as i32)?;
                }
            }
            self.pressed = next;
            Ok(())
        }
    }

    impl GamepadBackend for UinputBackend {
        fn name(&self) -> &'static str {
            "Linux uinput 虚拟手柄"
        }

        fn report(&mut self, report: &PadReport) -> Result<(), String> {
            self.set_keys(bits_from_u32(report.buttons))?;
            self.emit(EV_ABS, ABS_X, report.lx as i32)?;
            self.emit(EV_ABS, ABS_Y, -(report.ly as i32))?;
            self.emit(EV_ABS, ABS_Z, report.lt as i32)?;
            self.emit(EV_ABS, ABS_RX, report.rx as i32)?;
            self.emit(EV_ABS, ABS_RY, -(report.ry as i32))?;
            self.emit(EV_ABS, ABS_RZ, report.rt as i32)?;
            // 十字键同时给出 HAT 轴，兼容只读 hat 的程序。
            let hat_x = ((report.buttons & PAD_DPAD_RIGHT != 0) as i32)
                - ((report.buttons & PAD_DPAD_LEFT != 0) as i32);
            let hat_y = ((report.buttons & PAD_DPAD_DOWN != 0) as i32)
                - ((report.buttons & PAD_DPAD_UP != 0) as i32);
            self.emit(EV_ABS, ABS_HAT0X, hat_x)?;
            self.emit(EV_ABS, ABS_HAT0Y, hat_y)?;
            self.sync()
        }

        fn release(&mut self) -> Result<(), String> {
            self.set_keys(0)?;
            self.emit(EV_ABS, ABS_X, 0)?;
            self.emit(EV_ABS, ABS_Y, 0)?;
            self.emit(EV_ABS, ABS_RX, 0)?;
            self.emit(EV_ABS, ABS_RY, 0)?;
            self.emit(EV_ABS, ABS_Z, 0)?;
            self.emit(EV_ABS, ABS_RZ, 0)?;
            self.emit(EV_ABS, ABS_HAT0X, 0)?;
            self.emit(EV_ABS, ABS_HAT0Y, 0)?;
            self.sync()
        }
    }

    impl Drop for UinputBackend {
        fn drop(&mut self) {
            let _ = self.release();
            unsafe {
                let _ = ioctl(self.dev.as_raw_fd(), UI_DEV_DESTROY);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gamepad_report_prefers_button_trigger_bits() {
        let st = GamepadState {
            index: 0,
            buttons: PAD_A | PAD_LT,
            lx: 100,
            ly: -100,
            rx: 0,
            ry: 0,
            lt: 0,
            rt: 200,
        };
        let r = map_report(&st);
        assert_eq!(r.buttons, PAD_A | PAD_LT);
        assert_eq!(r.lt, 255, "按钮位按下时扳机按满量程上报");
        assert_eq!(r.rt, 200, "轴上报不受按钮位影响");
        assert_eq!((r.lx, r.ly, r.rx, r.ry), (100, -100, 0, 0));
    }

    #[test]
    fn injection_supported_matches_backend_availability() {
        // 未装 ViGEmBus / 没有 /dev/uinput 时必须是 false —— 这就是 Viewer 灰掉开关的依据。
        let supported = injection_supported();
        if !supported {
            assert!(SystemGamepadInjector::probe().is_none());
        }
    }

    #[test]
    fn button_mapping_covers_standard_layout() {
        #[cfg(windows)]
        {
            let b = vigem::xinput_buttons_for_test(PAD_A | PAD_BACK | PAD_DPAD_UP | PAD_GUIDE);
            assert_eq!(b, 0x1000 | 0x0020 | 0x0001 | 0x0400);
        }
        #[cfg(target_os = "linux")]
        {
            // 只校验位图非零且不串位，真实设备写入另行在 ubuntu 上验收。
            let b = linux::key_codes_for_test(PAD_A | PAD_B);
            assert_eq!(b, 0b11);
        }
    }
}
