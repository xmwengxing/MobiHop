//! Phase 4：DSU / Cemuhook 协议本地 UDP 服务器（模拟器直连，对系统层零驱动依赖）。
//!
//! 协议版本 1001，默认仅监听 `127.0.0.1:26760`；Host 显式开启 `dsu_enabled` 时才启动。
//!
//! 报文布局（与 Cemuhook DSU 公开实现一致）：
//! - 20 字节头部：magic `DSUS`（服务端）/`DSUC`（客户端）、u16 版本 1001、
//!   u16 长度（事件类型 + 负载，不含前 16 字节）、u32 CRC32（覆盖整包且 CRC 字段置 0）、
//!   u32 客户端会话 id（原样回显）、u32 事件类型；
//! - `0x100000` 版本应答：24 字节（u16 版本 1001 + 2 字节对齐填充）；
//! - `0x100001` 端口信息：32 字节/槽位（12 字节 SharedResponse）；
//! - `0x100002` 数据订阅与推送：100 字节（SharedResponse + 按键/摇杆 + 64 位时间戳 + 六轴浮点）。
//!
//! 本模块只搬运 Viewer 经加密控制面上报的 `MotionSample` / `GamepadState`，不监听
//! 非回环地址、不落盘、不向系统注入设备。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use crate::peripherals::{
    sanitize_gamepad_state, sanitize_motion_sample, GamepadState, HostPeripheralCapabilities,
    MotionSample,
};

pub const DSU_PROTOCOL_VERSION: u16 = 1001;
pub const DSU_DEFAULT_PORT: u16 = 26760;
pub const DSU_EVENT_VERSION: u32 = 0x0010_0000;
pub const DSU_EVENT_PORTS: u32 = 0x0010_0001;
pub const DSU_EVENT_DATA: u32 = 0x0010_0002;
pub const DSU_HEADER_LEN: usize = 20;
pub const DSU_VERSION_PACKET_LEN: usize = 24;
pub const DSU_PORT_PACKET_LEN: usize = 32;
pub const DSU_DATA_PACKET_LEN: usize = 100;
const SUBSCRIBER_TIMEOUT: Duration = Duration::from_secs(10);
const SEND_INTERVAL: Duration = Duration::from_millis(10);
/// Wave 4：限制同时订阅的模拟器客户端数量，防止回环上伪造大量源地址耗尽内存/带宽。
const MAX_SUBSCRIBERS: usize = 16;
/// 标准重力加速度（m/s²）：DSU 加速度字段以 g 为单位。
const STANDARD_GRAVITY: f32 = 9.80665;
/// 稳定的 locally-administered 虚拟设备 MAC（DSU SharedResponse mac 字段）。
const DSU_DEVICE_MAC: [u8; 6] = [0x02, 0x4D, 0x48, 0x00, 0x00, 0x01];
/// 电量字节（5/5 满电）。
const DSU_BATTERY_FULL: u8 = 0x05;
/// WSAECONNRESET：Windows 对端端口关闭后回环 UDP recv 会返回该错误，应忽略继续收包。
const WSAECONNRESET: i32 = 10054;

fn crc32_ieee(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for part in parts {
        for &byte in *part {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
    }
    !crc
}

pub fn crc32(packet: &[u8]) -> u32 {
    if packet.len() < 12 {
        return crc32_ieee(&[packet]);
    }
    crc32_ieee(&[&packet[..8], &[0, 0, 0, 0], &packet[12..]])
}

fn seal_crc(mut packet: Vec<u8>) -> Vec<u8> {
    packet[8..12].fill(0);
    let crc = crc32_ieee(&[&packet]);
    packet[8..12].copy_from_slice(&crc.to_le_bytes());
    packet
}

/// 校验 DSU 报文头部 magic 与 CRC32（CRC 字段按 0 参与计算）。
pub fn packet_crc_valid(packet: &[u8]) -> bool {
    if packet.len() < DSU_HEADER_LEN {
        return false;
    }
    let stored = u32::from_le_bytes([packet[8], packet[9], packet[10], packet[11]]);
    crc32(packet) == stored
}

fn read_u32(packet: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = packet.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn write_header(packet: &mut [u8], magic: &[u8; 4], length: u16, client_id: u32, event_type: u32) {
    packet[..4].copy_from_slice(magic);
    packet[4..6].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    packet[6..8].copy_from_slice(&length.to_le_bytes());
    packet[8..12].fill(0);
    packet[12..16].copy_from_slice(&client_id.to_le_bytes());
    packet[16..20].copy_from_slice(&event_type.to_le_bytes());
}

fn parse_client_header(packet: &[u8]) -> Option<(u32, u32)> {
    if packet.len() < DSU_HEADER_LEN || &packet[..4] != b"DSUC" {
        return None;
    }
    let version = u16::from_le_bytes([packet[4], packet[5]]);
    if version != DSU_PROTOCOL_VERSION {
        return None;
    }
    // Wave 4：按 Cemuhook 规范先校验头部 length 与整包 CRC32，再解析会话 id / 事件类型。
    // length 表示前 16 字节之后的剩余长度（至少包含 4 字节事件类型）。
    let length = u16::from_le_bytes([packet[6], packet[7]]) as usize;
    if length < 4 {
        return None;
    }
    let effective = 16usize.checked_add(length)?;
    if effective > packet.len() {
        return None;
    }
    if !packet_crc_valid(&packet[..effective]) {
        return None;
    }
    let client_id = read_u32(packet, 12)?;
    let event_type = read_u32(packet, 16)?;
    Some((client_id, event_type))
}

/// 构建 `0x100000` 版本应答（24 字节，含 2 字节对齐填充，CRC 覆盖整包）。
pub fn build_version_response(client_id: u32) -> Vec<u8> {
    let mut packet = vec![0u8; DSU_VERSION_PACKET_LEN];
    // 16 字节基础头之后的长度：4 字节事件类型 + 2 字节版本 + 2 字节对齐填充 = 8。
    write_header(&mut packet, b"DSUS", 8, client_id, DSU_EVENT_VERSION);
    packet[20..22].copy_from_slice(&DSU_PROTOCOL_VERSION.to_le_bytes());
    seal_crc(packet)
}

fn build_port_response(client_id: u32, slot: u8) -> Vec<u8> {
    let mut packet = vec![0u8; DSU_PORT_PACKET_LEN];
    write_header(&mut packet, b"DSUS", 16, client_id, DSU_EVENT_PORTS);
    let connected = slot == 0;
    packet[20] = slot;
    packet[21] = if connected { 2 } else { 0 }; // slotState: 2 = connected
    packet[22] = if connected { 2 } else { 0 }; // deviceModel: 2 = full gyro (DS4)
    packet[23] = if connected { 1 } else { 0 }; // connection: 1 = USB
                                                // mac1/mac2/battery 保持 0；info 应答 connected 字段为 0（按协议仅作参考）
    seal_crc(packet)
}

/// 解析 `0x100001` 端口信息请求并返回每个槽位对应的应答包。
pub fn build_ports_responses(packet: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (client_id, event_type) = parse_client_header(packet)?;
    if event_type != DSU_EVENT_PORTS {
        return None;
    }
    let count = packet
        .get(20..24)
        .map(|b| i32::from_le_bytes(b.try_into().unwrap_or([0; 4])))
        .unwrap_or(1)
        .clamp(1, 4) as usize;
    let mut slots = Vec::with_capacity(count);
    for i in 0..count {
        let slot = packet.get(24 + i).copied().unwrap_or(i as u8);
        slots.push(slot);
    }
    Some(
        slots
            .into_iter()
            .map(|slot| build_port_response(client_id, slot))
            .collect(),
    )
}

/// 解析 `0x100002` 数据订阅请求的客户端会话 id；任何合法 data 请求都视为订阅/保活。
pub fn parse_data_subscription(packet: &[u8]) -> Option<u32> {
    let (client_id, event_type) = parse_client_header(packet)?;
    if event_type != DSU_EVENT_DATA {
        return None;
    }
    // 订阅负载（mask/slot/mac）当前用于识别所有槽位请求，无需额外过滤。
    Some(client_id)
}

/// 根据最新运动/手柄快照构建 100 字节数据推送包。
pub fn build_data_packet(
    client_id: u32,
    packet_number: u32,
    elapsed_us: u64,
    motion: &MotionSample,
    gamepad: &GamepadState,
) -> Vec<u8> {
    let mut packet = vec![0u8; DSU_DATA_PACKET_LEN];
    write_header(&mut packet, b"DSUS", 84, client_id, DSU_EVENT_DATA);
    // SharedResponse（offset 20..32）：槽位 0，已连接 DS4；Wave 4 补齐稳定 MAC、电量与 connected。
    packet[20] = 0;
    packet[21] = 2;
    packet[22] = 2;
    packet[23] = 1;
    packet[24..30].copy_from_slice(&DSU_DEVICE_MAC);
    packet[30] = DSU_BATTERY_FULL;
    packet[31] = 1; // connected = 1（数据包）
    packet[32..36].copy_from_slice(&packet_number.to_le_bytes());
    let b = gamepad.buttons;
    let pressed = |idx: u32| (b & (1 << idx)) != 0;
    // 按 Cemuhook 规范修正 Buttons1/Buttons2 位映射（原实现整体错位）。
    let mut buttons1 = 0u8;
    for (src, mask) in [
        (14, 0x80u8), // D-Pad Left
        (13, 0x40),   // D-Pad Down
        (15, 0x20),   // D-Pad Right
        (12, 0x10),   // D-Pad Up
        (9, 0x08),    // Start / Options
        (11, 0x04),   // R3
        (10, 0x02),   // L3
        (8, 0x01),    // Back / Share
    ] {
        if pressed(src) {
            buttons1 |= mask;
        }
    }
    let mut buttons2 = 0u8;
    for (src, mask) in [
        (3, 0x80u8), // Y / Triangle
        (1, 0x40),   // B / Circle
        (0, 0x20),   // A / Cross
        (2, 0x10),   // X / Square
        (5, 0x08),   // R1
        (4, 0x04),   // L1
    ] {
        if pressed(src) {
            buttons2 |= mask;
        }
    }
    if pressed(7) || gamepad.rt > 0 {
        buttons2 |= 0x02; // R2
    }
    if pressed(6) || gamepad.lt > 0 {
        buttons2 |= 0x01; // L2
    }
    packet[36] = buttons1;
    packet[37] = buttons2;
    packet[38] = u8::from(pressed(16)); // PS / Guide
    packet[39] = 0; // touch button
    let axis = |v: i16| -> u8 { (((v as i32) + 32768).clamp(0, 65535) >> 8) as u8 };
    packet[40] = axis(gamepad.lx);
    // Cemuhook 规范：左右摇杆 Y 轴向下为 0、向上为 255，需对常规 +Y 向上值取反。
    packet[41] = 255 - axis(gamepad.ly);
    packet[42] = axis(gamepad.rx);
    packet[43] = 255 - axis(gamepad.ry);
    // 模拟键字节（offset 44..56）：方向/面键/肩键为 0 或 255，L2/R2 透传模拟量。
    packet[44] = if pressed(14) { 255 } else { 0 }; // Dpad Left
    packet[45] = if pressed(13) { 255 } else { 0 }; // Dpad Down
    packet[46] = if pressed(15) { 255 } else { 0 }; // Dpad Right
    packet[47] = if pressed(12) { 255 } else { 0 }; // Dpad Up
    packet[48] = if pressed(3) { 255 } else { 0 }; // Y
    packet[49] = if pressed(1) { 255 } else { 0 }; // B
    packet[50] = if pressed(0) { 255 } else { 0 }; // A
    packet[51] = if pressed(2) { 255 } else { 0 }; // X
    packet[52] = if pressed(5) { 255 } else { 0 }; // R1
    packet[53] = if pressed(4) { 255 } else { 0 }; // L1
    packet[54] = gamepad.rt; // R2
    packet[55] = gamepad.lt; // L2
                             // touch[3]（offset 56..68）保持 0。
    let ts = elapsed_us;
    packet[68..72].copy_from_slice(&(ts as u32).to_le_bytes());
    packet[72..76].copy_from_slice(&((ts >> 32) as u32).to_le_bytes());
    // Wave 4：加速度单位为 g、角速度单位为 deg/s（原实现直接写 m/s² 与 rad/s）。
    let accel_g = [
        motion.accel[0] / STANDARD_GRAVITY,
        motion.accel[1] / STANDARD_GRAVITY,
        motion.accel[2] / STANDARD_GRAVITY,
    ];
    let gyro_deg = [
        motion.gyro[0].to_degrees(),
        motion.gyro[1].to_degrees(),
        motion.gyro[2].to_degrees(),
    ];
    for (offset, value) in [
        (76, accel_g[0]),
        (80, accel_g[1]),
        (84, accel_g[2]),
        (88, gyro_deg[0]),
        (92, gyro_deg[1]),
        (96, gyro_deg[2]),
    ] {
        packet[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    seal_crc(packet)
}

#[derive(Debug, Clone, Copy, Default)]
struct DsuSnapshot {
    motion: MotionSample,
    gamepad: GamepadState,
}

/// DSU 共享状态：Host 会话把远端 `MotionInput` / `GamepadInput` 写入这里，UDP 发送循环读取。
#[derive(Clone, Default)]
pub struct DsuState {
    inner: Arc<Mutex<DsuSnapshot>>,
}

impl DsuState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_motion(&self, sample: MotionSample) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.motion = sanitize_motion_sample(sample);
        }
    }

    pub fn set_gamepad(&self, state: GamepadState) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.gamepad = sanitize_gamepad_state(state);
        }
    }

    pub fn snapshot(&self) -> (MotionSample, GamepadState) {
        match self.inner.lock() {
            Ok(guard) => (guard.motion, guard.gamepad),
            Err(_) => (MotionSample::neutral(), GamepadState::default()),
        }
    }

    /// Wave 4：撤权 / ReleaseAll / 会话结束时复位快照，避免 DSU 继续推送残留输入。
    pub fn reset(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard = DsuSnapshot::default();
    }
}

/// DSU UDP 服务句柄；`stop()` 或 Drop 后停止后台任务并释放端口。
pub struct DsuServerHandle {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}

impl DsuServerHandle {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl Drop for DsuServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Subscriber {
    id: u32,
    last_seen: Instant,
}

/// 在给定地址启动 DSU UDP 服务（默认调用 `127.0.0.1:26760`）。
pub async fn start_dsu_server(
    bind: SocketAddr,
    state: DsuState,
) -> Result<DsuServerHandle, String> {
    if !bind.ip().is_loopback() {
        return Err("DSU server must bind to a loopback address (127.0.0.1 / ::1)".into());
    }
    let socket = UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("bind DSU UDP {bind} failed: {e}"))?;
    let addr = socket
        .local_addr()
        .map_err(|e| format!("DSU local_addr failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_task = stop.clone();
    let task = tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        let mut subscribers: HashMap<SocketAddr, Subscriber> = HashMap::new();
        let mut packet_number: u32 = 0;
        let started = Instant::now();
        let mut tick = tokio::time::interval(SEND_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if stop_task.load(Ordering::Acquire) {
                break;
            }
            tokio::select! {
                _ = tick.tick() => {
                    let now = Instant::now();
                    subscribers.retain(|_, sub| now.duration_since(sub.last_seen) <= SUBSCRIBER_TIMEOUT);
                    if subscribers.is_empty() {
                        continue;
                    }
                    packet_number = packet_number.wrapping_add(1);
                    let (motion, gamepad) = state.snapshot();
                    let elapsed_us = started.elapsed().as_micros() as u64;
                    for (&peer, sub) in &subscribers {
                        let packet = build_data_packet(sub.id, packet_number, elapsed_us, &motion, &gamepad);
                        let _ = socket.send_to(&packet, peer).await;
                    }
                }
                received = socket.recv_from(&mut buf) => {
                    let (len, peer) = match received {
                        Ok(v) => v,
                        // Windows 上对端端口关闭会触发 WSAECONNRESET（ICMP port unreachable），
                        // 忽略该瞬时错误继续服务其它模拟器，而不是让整个 DSU 任务退出。
                        Err(e) if e.raw_os_error() == Some(WSAECONNRESET) => continue,
                        Err(_) => break,
                    };
                    let packet = &buf[..len];
                    let Some((client_id, event_type)) = parse_client_header(packet) else { continue };
                    match event_type {
                        DSU_EVENT_VERSION => {
                            let response = build_version_response(client_id);
                            let _ = socket.send_to(&response, peer).await;
                        }
                        DSU_EVENT_PORTS => {
                            if let Some(responses) = build_ports_responses(packet) {
                                for response in responses {
                                    let _ = socket.send_to(&response, peer).await;
                                }
                            }
                        }
                        DSU_EVENT_DATA => {
                            let now = Instant::now();
                            if let Some(existing) = subscribers.get_mut(&peer) {
                                existing.id = client_id;
                                existing.last_seen = now;
                            } else {
                                // 先清理超时订阅者，再在未达上限时接纳新订阅者。
                                subscribers.retain(|_, sub| {
                                    now.duration_since(sub.last_seen) <= SUBSCRIBER_TIMEOUT
                                });
                                if subscribers.len() < MAX_SUBSCRIBERS {
                                    subscribers.insert(
                                        peer,
                                        Subscriber {
                                            id: client_id,
                                            last_seen: now,
                                        },
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    });
    Ok(DsuServerHandle {
        addr,
        stop,
        task: Some(task),
    })
}

/// 供 Host 能力快照填写的 DSU 位（默认关闭；开启时附带监听的端口）。
pub fn apply_capabilities(
    caps: HostPeripheralCapabilities,
    enabled: bool,
    port: Option<u16>,
) -> HostPeripheralCapabilities {
    caps.with_dsu(enabled, port)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Wave 4：请求样本必须符合 Cemuhook 头部规范（length 为前 16 字节后的剩余长度）并带有效 CRC32。
    fn sample_data_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        write_header(&mut p, b"DSUC", 12, client_id, DSU_EVENT_DATA);
        p[20] = 0; // all controllers
        p[21] = 0;
        seal_crc(p)
    }

    fn sample_version_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        write_header(&mut p, b"DSUC", 4, client_id, DSU_EVENT_VERSION);
        seal_crc(p)
    }

    fn sample_ports_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        write_header(&mut p, b"DSUC", 12, client_id, DSU_EVENT_PORTS);
        p[20..24].copy_from_slice(&4i32.to_le_bytes());
        p[24..28].copy_from_slice(&[0, 1, 2, 3]);
        seal_crc(p)
    }

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() <= 1e-3 * b.abs().max(1.0)
    }

    #[test]
    fn crc32_matches_known_vector_and_roundtrips_sealed_packets() {
        assert_eq!(crc32_ieee(&[b"123456789"]), 0xCBF4_3926);
        let v = build_version_response(0x1122_3344);
        assert_eq!(v.len(), DSU_VERSION_PACKET_LEN);
        assert!(packet_crc_valid(&v));
        assert_eq!(read_u32(&v, 12), Some(0x1122_3344));
        assert_eq!(u16::from_le_bytes([v[4], v[5]]), DSU_PROTOCOL_VERSION);
        assert_eq!(u16::from_le_bytes([v[6], v[7]]), 8);
        assert_eq!(read_u32(&v, 16), Some(DSU_EVENT_VERSION));
        assert_eq!(u16::from_le_bytes([v[20], v[21]]), DSU_PROTOCOL_VERSION);

        let mut bad = v.clone();
        bad[20] ^= 0xFF;
        assert!(!packet_crc_valid(&bad));
    }

    #[test]
    fn client_requests_require_valid_length_and_crc() {
        let data = sample_data_request(1);
        assert_eq!(parse_data_subscription(&data), Some(1));

        // 坏 CRC 必须被忽略。
        let mut bad_crc = data.clone();
        bad_crc[20] ^= 0x55;
        assert_eq!(parse_data_subscription(&bad_crc), None);

        // length 小于事件类型长度（4）或超出实际包长都必须拒绝。
        let mut too_short = data.clone();
        too_short[6..8].copy_from_slice(&3u16.to_le_bytes());
        let too_short = seal_crc(too_short);
        assert_eq!(parse_data_subscription(&too_short), None);

        let mut truncated = data.clone();
        truncated[6..8].copy_from_slice(&13u16.to_le_bytes());
        assert_eq!(parse_data_subscription(&truncated), None);

        // 版本/端口请求也必须带正确 length 与 CRC 才能被解析。
        assert!(parse_client_header(&sample_version_request(2)).is_some());
        assert!(parse_client_header(&sample_ports_request(3)).is_some());
    }

    #[test]
    fn ports_request_returns_one_response_per_requested_slot() {
        let req = sample_ports_request(7);
        let responses = build_ports_responses(&req).unwrap();
        assert_eq!(responses.len(), 4);
        for (idx, response) in responses.iter().enumerate() {
            assert_eq!(response.len(), DSU_PORT_PACKET_LEN);
            assert!(packet_crc_valid(response));
            assert_eq!(response[20], idx as u8);
            if idx == 0 {
                assert_eq!(response[21], 2);
                assert_eq!(response[22], 2);
                assert_eq!(response[23], 1);
            } else {
                assert_eq!(response[21], 0);
                assert_eq!(response[22], 0);
            }
        }
    }

    #[test]
    fn data_packet_encodes_motion_buttons_sticks_and_timestamp() {
        let motion = MotionSample {
            gyro: [0.5, -1.25, 2.0],
            accel: [0.0, 9.8, -1.0],
        };
        let gamepad = GamepadState {
            index: 0,
            buttons: (1 << 0)
                | (1 << 1)
                | (1 << 2)
                | (1 << 3)
                | (1 << 4)
                | (1 << 5)
                | (1 << 12)
                | (1 << 13)
                | (1 << 14)
                | (1 << 15),
            lx: -32768,
            ly: 32767,
            rx: 0,
            ry: 0,
            lt: 64,
            rt: 200,
        };
        let packet = build_data_packet(9, 42, 0x1_0000_0022, &motion, &gamepad);
        assert_eq!(packet.len(), DSU_DATA_PACKET_LEN);
        assert!(packet_crc_valid(&packet));
        assert_eq!(u16::from_le_bytes([packet[6], packet[7]]), 84);
        assert_eq!(read_u32(&packet, 12), Some(9));
        assert_eq!(read_u32(&packet, 16), Some(DSU_EVENT_DATA));
        // SharedResponse：稳定 MAC、满电、connected。
        assert_eq!(&packet[24..30], &DSU_DEVICE_MAC);
        assert_eq!(packet[30], DSU_BATTERY_FULL);
        assert_eq!(packet[31], 1);
        assert_eq!(read_u32(&packet, 32), Some(42));
        // Buttons1：D-Pad Left/Down/Right/Up 位于高 4 位。
        assert_eq!(packet[36], 0xF0, "dpad bits");
        // Buttons2：Y/B/A/X + R1/L1 + R2/L2（lt/rt > 0 时置位）。
        assert_eq!(packet[37], 0xFF, "face/shoulder/trigger bits");
        assert_eq!(packet[38], 0, "PS not pressed");
        // 摇杆：lx=-32768→0；ly=32767 反转为 0；rx=0→128；ry=0 反转为 127。
        assert_eq!(packet[40], 0);
        assert_eq!(packet[41], 0);
        assert_eq!(packet[42], 128);
        assert_eq!(packet[43], 127);
        // 模拟键字节（Cemuhook 线序）：Dpad L/D/R/U、Y/B/A/X、R1、L1，再是 R2/L2 模拟量。
        for (off, byte) in packet[44..54].iter().enumerate() {
            assert_eq!(*byte, 255, "analog button byte {}", 44 + off);
        }
        assert_eq!(packet[54], 200, "R2 analog");
        assert_eq!(packet[55], 64, "L2 analog");
        let f = |off: usize| f32::from_le_bytes(packet[off..off + 4].try_into().unwrap());
        // 运动单位：加速度 g、角速度 deg/s。
        assert!(approx(f(76), motion.accel[0] / STANDARD_GRAVITY));
        assert!(approx(f(80), motion.accel[1] / STANDARD_GRAVITY));
        assert!(approx(f(84), motion.accel[2] / STANDARD_GRAVITY));
        assert!(approx(f(88), motion.gyro[0].to_degrees()));
        assert!(approx(f(92), motion.gyro[1].to_degrees()));
        assert!(approx(f(96), motion.gyro[2].to_degrees()));
        assert_eq!(read_u32(&packet, 68), Some(0x22));
        assert_eq!(read_u32(&packet, 72), Some(1));
    }

    #[test]
    fn state_reset_clears_gamepad_and_motion() {
        let state = DsuState::new();
        state.set_motion(MotionSample {
            gyro: [1.0, 2.0, 3.0],
            accel: [4.0, 5.0, 6.0],
        });
        state.set_gamepad(GamepadState {
            index: 0,
            buttons: 1 << 0,
            lx: 1234,
            ..Default::default()
        });
        state.reset();
        let (motion, gamepad) = state.snapshot();
        assert_eq!(motion.gyro, [0.0, 0.0, 0.0]);
        assert_eq!(motion.accel, [0.0, 0.0, 0.0]);
        assert_eq!(gamepad.buttons, 0);
        assert_eq!(gamepad.lx, 0);
        assert_eq!(gamepad.index, 0);
    }

    #[test]
    fn state_sanitizes_non_finite_motion_and_high_button_bits() {
        let state = DsuState::new();
        state.set_motion(MotionSample {
            gyro: [f32::NAN, 1000.0, -1000.0],
            accel: [f32::INFINITY, -500.0, 1.0],
        });
        state.set_gamepad(GamepadState {
            index: 0,
            buttons: u32::MAX,
            ..Default::default()
        });
        let (motion, gamepad) = state.snapshot();
        assert_eq!(motion.gyro[0], 0.0);
        assert_eq!(motion.gyro[1], 40.0);
        assert_eq!(motion.gyro[2], -40.0);
        assert_eq!(motion.accel[0], 0.0);
        assert_eq!(motion.accel[1], -200.0);
        assert_eq!(gamepad.buttons, 0x1_FFFF);
    }

    #[tokio::test]
    async fn udp_server_answers_version_ports_and_streams_subscribed_data() {
        let state = DsuState::new();
        state.set_motion(MotionSample {
            gyro: [1.0, 2.0, 3.0],
            accel: [4.0, 5.0, 6.0],
        });
        state.set_gamepad(GamepadState {
            index: 0,
            buttons: 1 << 0,
            ..Default::default()
        });
        let mut server = start_dsu_server("127.0.0.1:0".parse().unwrap(), state)
            .await
            .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(server.addr).await.unwrap();
        let mut buf = [0u8; 512];

        // 版本请求
        client
            .send(&sample_version_request(0xAABB_CCDD))
            .await
            .unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
            .await
            .expect("version timeout")
            .unwrap();
        assert!(packet_crc_valid(&buf[..n]));
        assert_eq!(read_u32(&buf[..n], 12), Some(0xAABB_CCDD));
        assert_eq!(read_u32(&buf[..n], 16), Some(DSU_EVENT_VERSION));

        // 端口信息请求（4 个槽位应答）
        client.send(&sample_ports_request(11)).await.unwrap();
        let mut port_count = 0;
        while port_count < 4 {
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .expect("ports timeout")
                .unwrap();
            assert!(packet_crc_valid(&buf[..n]));
            assert_eq!(read_u32(&buf[..n], 16), Some(DSU_EVENT_PORTS));
            port_count += 1;
        }

        // 数据订阅：随后周期收到 100 字节数据推送，携带预置运动与按键
        client
            .send(&sample_data_request(0x5566_7788))
            .await
            .unwrap();
        let mut got_data = false;
        for _ in 0..10 {
            let n = tokio::time::timeout(Duration::from_secs(2), client.recv(&mut buf))
                .await
                .expect("data timeout")
                .unwrap();
            if read_u32(&buf[..n], 16) == Some(DSU_EVENT_DATA) {
                assert_eq!(n, DSU_DATA_PACKET_LEN);
                assert!(packet_crc_valid(&buf[..n]));
                assert_eq!(read_u32(&buf[..n], 12), Some(0x5566_7788));
                let f = |off: usize| f32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
                assert!(approx(f(88), 1.0f32.to_degrees()));
                assert!(approx(f(92), 2.0f32.to_degrees()));
                assert!(approx(f(96), 3.0f32.to_degrees()));
                assert!(approx(f(76), 4.0 / STANDARD_GRAVITY));
                // Buttons2 的 A/Cross 位（bit5）。
                assert_eq!(buf[37] & 0x20, 0x20, "cross button bit");
                got_data = true;
                break;
            }
        }
        assert!(got_data, "DSU server did not stream subscribed data");

        server.stop();
    }

    #[tokio::test]
    async fn udp_server_rejects_non_loopback_bind() {
        let err = start_dsu_server("0.0.0.0:26760".parse().unwrap(), DsuState::new())
            .await
            .err()
            .expect("non-loopback bind must fail");
        assert!(err.contains("loopback"), "unexpected error: {err}");
    }
}
