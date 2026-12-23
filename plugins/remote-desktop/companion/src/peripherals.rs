//! RD12 外设与虚拟屏运行时探测 + 游戏手柄透传协议（零内核驱动捆绑）。
//!
//! 原则：
//! - 绝不私自安装内核驱动（ViGEmBus / Virtual Display Driver）；
//! - 仅做只读环境探测，并在 Viewer 菜单向用户展示真实状态与外部驱动引导。

use serde::{Deserialize, Serialize};

use crate::session::DisplayDescriptor;

/// Phase 4：Viewer 设备方向传感器帧（DSU/Cemuhook 体感转发）。
///
/// 单位：`gyro` 为 rad/s，`accel` 为 m/s²（含重力，浏览器 `accelerationIncludingGravity` 同单位）。
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct MotionSample {
    #[serde(default)]
    pub gyro: [f32; 3],
    #[serde(default)]
    pub accel: [f32; 3],
}

impl MotionSample {
    pub fn neutral() -> Self {
        Self::default()
    }
}

fn clamp_finite(value: f32, limit: f32) -> f32 {
    if value.is_finite() {
        value.clamp(-limit, limit)
    } else {
        0.0
    }
}

/// 对远端传入的运动采样做有限性与范围钳制，避免 NaN/Inf/异常值污染 DSU 输出。
pub fn sanitize_motion_sample(sample: MotionSample) -> MotionSample {
    const GYRO_LIMIT: f32 = 40.0; // rad/s
    const ACCEL_LIMIT: f32 = 200.0; // m/s²
    MotionSample {
        gyro: [
            clamp_finite(sample.gyro[0], GYRO_LIMIT),
            clamp_finite(sample.gyro[1], GYRO_LIMIT),
            clamp_finite(sample.gyro[2], GYRO_LIMIT),
        ],
        accel: [
            clamp_finite(sample.accel[0], ACCEL_LIMIT),
            clamp_finite(sample.accel[1], ACCEL_LIMIT),
            clamp_finite(sample.accel[2], ACCEL_LIMIT),
        ],
    }
}

/// 标准手柄布局只用低 17 位；高位保留会被后端/DSU 当成未知按键。
pub fn sanitize_gamepad_state(mut state: GamepadState) -> GamepadState {
    state.buttons &= 0x1_FFFF;
    state
}

/// 浏览器 `Gamepad API` 标准化状态帧（60Hz 变化驱动发送）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GamepadState {
    pub index: u8,
    /// 标准 16 按键位掩码（A/B/X/Y/LB/RB/LT/RT/Back/Start/LS/RS/DPad）。
    pub buttons: u32,
    /// 左摇杆 X/Y（-32768..=32767）。
    pub lx: i16,
    pub ly: i16,
    /// 右摇杆 X/Y（-32768..=32767）。
    pub rx: i16,
    pub ry: i16,
    /// 左右扳机（0..=255）。
    pub lt: u8,
    pub rt: u8,
}

/// Host 侧可选外设与虚拟屏只读探测结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPeripheralCapabilities {
    pub virtual_display_detected: bool,
    pub gamepad_driver_detected: bool,
    pub gamepad_driver_name: Option<String>,
    /// 系统级虚拟手柄注入是否真的可用（协议 `GamepadInput` 帧的真实后端）。
    ///
    /// RD17 起按真实探测结果上报：Windows 需要用户自己装好 ViGEmBus 且 `ViGEmClient.dll`
    /// 能被加载，Linux 需要 `/dev/uinput` 可写；不满足时返回 false，Viewer 据此禁用开关，
    /// 避免出现「勾选后后端丢弃」的假开关。
    pub gamepad_injection_supported: bool,
    pub remote_agent_hint: String,
    /// Phase 4：本机是否检测到 ZakoDisplay（或同类 IddCx VDD 适配器）及其控制能力。
    #[serde(default)]
    pub zako_display_detected: bool,
    #[serde(default)]
    pub zako_display_mode_control_ready: bool,
    #[serde(default)]
    pub zako_physical_blackout_supported: bool,
    #[serde(default)]
    pub zako_direct_capture_supported: bool,
    /// Phase 4：usbip-win2 与虚拟 USB 麦克风端点的只读探测结果。
    #[serde(default)]
    pub usbip_win2_detected: bool,
    #[serde(default)]
    pub usbip_microphone_supported: bool,
    #[serde(default)]
    pub usbip_microphone_name: Option<String>,
    /// Phase 4：DSU/Cemuhook 体感与手柄直连服务状态（默认关闭，按需开启）。
    #[serde(default)]
    pub dsu_enabled: bool,
    #[serde(default)]
    pub dsu_port: Option<u16>,
}

impl HostPeripheralCapabilities {
    /// 将 Host 运行参数中的 DSU 状态写入能力快照（供 Viewer 显示开关/端口）。
    pub fn with_dsu(mut self, enabled: bool, port: Option<u16>) -> Self {
        self.dsu_enabled = enabled;
        self.dsu_port = if enabled { port } else { None };
        self
    }
}

/// 判定显示设备名或显卡适配器描述是否属于常见虚拟显示器（VDD/IDD）驱动。
pub fn is_virtual_display_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "virtual",
        "idd",
        "vdd",
        "parsec",
        "dummy",
        "gameviewer",
        "oray",
        "sunlogin",
        "todesk",
        "headless",
        "amyuni",
    ]
    .iter()
    .any(|kw| n.contains(kw))
}

/// 只读探测当前宿主机是否已安装虚拟显示器与虚拟手柄驱动。
pub fn probe_host_capabilities(displays: &[DisplayDescriptor]) -> HostPeripheralCapabilities {
    let adapters = probe_system_display_adapters();
    probe_host_capabilities_with_adapters(displays, &adapters)
}

/// 可测试的核心判定：合并 DXGI/OS 显示器列表与系统显卡/显示适配器友好名称进行只读识别。
pub fn probe_host_capabilities_with_adapters(
    displays: &[DisplayDescriptor],
    adapter_descriptions: &[String],
) -> HostPeripheralCapabilities {
    let virtual_display_detected = displays.iter().any(|d| is_virtual_display_name(&d.name))
        || adapter_descriptions
            .iter()
            .any(|desc| is_virtual_display_name(desc));

    let (gamepad_driver_detected, gamepad_driver_name) = probe_gamepad_driver();
    let interop = crate::interop::probe_interop();

    HostPeripheralCapabilities {
        virtual_display_detected,
        gamepad_driver_detected,
        gamepad_driver_name,
        gamepad_injection_supported: crate::gamepad::injection_supported(),
        remote_agent_hint: "可在 MobiHop 控制台「智能体协同 / 远程智能体」打开远端终端".into(),
        zako_display_detected: interop.zako_display.detected,
        zako_display_mode_control_ready: interop.zako_display.detected,
        zako_physical_blackout_supported: interop.zako_display.detected,
        zako_direct_capture_supported: false,
        usbip_win2_detected: interop.usbip.detected,
        usbip_microphone_supported: interop.usbip.microphone_supported,
        usbip_microphone_name: interop.usbip.microphone_name,
        dsu_enabled: false,
        dsu_port: None,
    }
}

pub(crate) fn probe_system_display_adapters() -> Vec<String> {
    #[cfg(windows)]
    {
        use windows::Win32::Graphics::Gdi::{EnumDisplayDevicesW, DISPLAY_DEVICEW};

        let mut out = Vec::new();
        for index in 0..64u32 {
            let mut dev = DISPLAY_DEVICEW {
                cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
                ..Default::default()
            };
            // SAFETY: `dev.cb` 已按结构体字节大小初始化，`lpdevice` 为空表示枚举本机所有显示适配器。
            let ok = unsafe { EnumDisplayDevicesW(None, index, &mut dev, 0).as_bool() };
            if !ok {
                break;
            }
            let end = dev
                .DeviceString
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dev.DeviceString.len());
            let desc = String::from_utf16_lossy(&dev.DeviceString[..end])
                .trim()
                .to_string();
            if !desc.is_empty() && !out.contains(&desc) {
                out.push(desc);
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        Vec::new()
    }
}

fn probe_gamepad_driver() -> (bool, Option<String>) {
    #[cfg(windows)]
    {
        let sysroot = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let vigem = std::path::PathBuf::from(&sysroot)
            .join("System32")
            .join("drivers")
            .join("ViGEmBus.sys");
        if vigem.exists() {
            return (true, Some("ViGEmBus".into()));
        }
        (false, None)
    }
    #[cfg(target_os = "linux")]
    {
        if std::path::Path::new("/dev/uinput").exists() {
            return (true, Some("/dev/uinput".into()));
        }
        (false, None)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        (false, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gamepad_state_roundtrips_json() {
        let st = GamepadState {
            index: 0,
            buttons: 0b1011,
            lx: -12000,
            ly: 32000,
            rx: 0,
            ry: -500,
            lt: 128,
            rt: 255,
        };
        let s = serde_json::to_string(&st).unwrap();
        let back: GamepadState = serde_json::from_str(&s).unwrap();
        assert_eq!(back, st);
    }

    #[test]
    fn virtual_display_probe_detects_known_virtual_names_and_windows_adapters() {
        let caps = probe_host_capabilities_with_adapters(
            &[DisplayDescriptor {
                index: 1,
                name: "MttVDD Virtual Display".into(),
                width: 1920,
                height: 1080,
                primary: false,
                hdr: false,
            }],
            &[],
        );
        assert!(caps.virtual_display_detected);

        let phys_only = probe_host_capabilities_with_adapters(
            &[DisplayDescriptor {
                index: 0,
                name: r"\\.\DISPLAY1".into(),
                width: 2560,
                height: 1440,
                primary: true,
                hdr: false,
            }],
            &["NVIDIA GeForce RTX 2070 SUPER".into()],
        );
        assert!(!phys_only.virtual_display_detected);
        // RD17：驱动探测与「注入是否可用」是两件事——只装了驱动不等于能注入，
        // 能力位必须与真实后端探测一致（装没装 ViGEmBus、/dev/uinput 能不能写）。
        assert_eq!(
            phys_only.gamepad_injection_supported,
            crate::gamepad::injection_supported()
        );
        let wire = serde_json::to_value(&phys_only).expect("serialize caps");
        assert_eq!(
            wire["gamepad_injection_supported"],
            crate::gamepad::injection_supported()
        );

        // Windows DXGI 设备名通常仅为 \\.\DISPLAY2，需借助系统适配器友好名识别常见 VDD/IDD 驱动。
        for adapter in [
            "GameViewer Virtual Display Adapter",
            "OrayIddDriver Device",
            "Parsec Virtual Display Adapter",
            "IddSampleDriver Device HDR",
        ] {
            let detected = probe_host_capabilities_with_adapters(
                &[DisplayDescriptor {
                    index: 0,
                    name: r"\\.\DISPLAY1".into(),
                    width: 1920,
                    height: 1080,
                    primary: true,
                    hdr: false,
                }],
                &["NVIDIA GeForce RTX 2070 SUPER".into(), adapter.into()],
            );
            assert!(
                detected.virtual_display_detected,
                "adapter {adapter} must be recognized as virtual display"
            );
        }
    }
}
