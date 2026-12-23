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
    let client_id = read_u32(packet, 12)?;
    let event_type = read_u32(packet, 16)?;
    Some((client_id, event_type))
}

/// 构建 `0x100000` 版本应答（24 字节，含 2 字节对齐填充，CRC 覆盖整包）。
pub fn build_version_response(client_id: u32) -> Vec<u8> {
    let mut packet = vec![0u8; DSU_VERSION_PACKET_LEN];
    write_header(&mut packet, b"DSUS", 6, client_id, DSU_EVENT_VERSION);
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
    // SharedResponse（offset 20..32）：槽位 0，已连接 DS4。
    packet[20] = 0;
    packet[21] = 2;
    packet[22] = 2;
    packet[23] = 1;
    packet[31] = 1; // connected = 1（数据包）
    packet[32..36].copy_from_slice(&packet_number.to_le_bytes());
    let b = gamepad.buttons;
    let pressed = |idx: u32| (b & (1 << idx)) != 0;
    let mut buttons1 = 0u8;
    for (src, dst) in [
        (12, 0),
        (13, 1),
        (14, 2),
        (15, 3),
        (2, 4),
        (0, 5),
        (1, 6),
        (3, 7),
    ] {
        if pressed(src) {
            buttons1 |= 1 << dst;
        }
    }
    let mut buttons2 = 0u8;
    for (src, dst) in [(4, 0), (5, 1), (8, 4), (9, 5), (10, 6), (11, 7)] {
        if pressed(src) {
            buttons2 |= 1 << dst;
        }
    }
    if pressed(6) || gamepad.lt > 0 {
        buttons2 |= 1 << 2;
    }
    if pressed(7) || gamepad.rt > 0 {
        buttons2 |= 1 << 3;
    }
    packet[36] = buttons1;
    packet[37] = buttons2;
    packet[38] = u8::from(pressed(16));
    packet[39] = 0;
    let axis = |v: i16| -> u8 { (((v as i32) + 32768).clamp(0, 65535) >> 8) as u8 };
    packet[40] = axis(gamepad.lx);
    packet[41] = axis(gamepad.ly);
    packet[42] = axis(gamepad.rx);
    packet[43] = axis(gamepad.ry);
    // 独立方向/面键/肩键字节保持与位掩码一致，兼容只读其中一种表示的客户端。
    packet[44] = if pressed(15) { 255 } else { 0 };
    packet[45] = if pressed(14) { 255 } else { 0 };
    packet[46] = if pressed(13) { 255 } else { 0 };
    packet[47] = if pressed(12) { 255 } else { 0 };
    packet[48] = if pressed(3) { 255 } else { 0 };
    packet[49] = if pressed(1) { 255 } else { 0 };
    packet[50] = if pressed(0) { 255 } else { 0 };
    packet[51] = if pressed(2) { 255 } else { 0 };
    packet[52] = if pressed(5) { 255 } else { 0 };
    packet[53] = if pressed(4) { 255 } else { 0 };
    packet[54] = gamepad.rt;
    packet[55] = gamepad.lt;
    // touch[3]（offset 56..68）保持 0。
    let ts = elapsed_us;
    packet[68..72].copy_from_slice(&(ts as u32).to_le_bytes());
    packet[72..76].copy_from_slice(&((ts >> 32) as u32).to_le_bytes());
    let accel = motion.accel;
    let gyro = motion.gyro;
    for (offset, value) in [
        (76, accel[0]),
        (80, accel[1]),
        (84, accel[2]),
        (88, gyro[0]),
        (92, gyro[1]),
        (96, gyro[2]),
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
                    let Ok((len, peer)) = received else { break };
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
                            subscribers.insert(peer, Subscriber { id: client_id, last_seen: now });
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

    fn sample_data_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        write_header(&mut p, b"DSUC", 8, client_id, DSU_EVENT_DATA);
        p[20] = 0; // all controllers
        p[21] = 0;
        p
    }

    fn sample_version_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        write_header(&mut p, b"DSUC", 0, client_id, DSU_EVENT_VERSION);
        p
    }

    fn sample_ports_request(client_id: u32) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        write_header(&mut p, b"DSUC", 8, client_id, DSU_EVENT_PORTS);
        p[20..24].copy_from_slice(&4i32.to_le_bytes());
        p[24..28].copy_from_slice(&[0, 1, 2, 3]);
        p
    }

    #[test]
    fn crc32_matches_known_vector_and_roundtrips_sealed_packets() {
        assert_eq!(crc32_ieee(&[b"123456789"]), 0xCBF4_3926);
        let v = build_version_response(0x1122_3344);
        assert_eq!(v.len(), DSU_VERSION_PACKET_LEN);
        assert!(packet_crc_valid(&v));
        assert_eq!(read_u32(&v, 12), Some(0x1122_3344));
        assert_eq!(u16::from_le_bytes([v[4], v[5]]), DSU_PROTOCOL_VERSION);
        assert_eq!(u16::from_le_bytes([v[6], v[7]]), 6);
        assert_eq!(read_u32(&v, 16), Some(DSU_EVENT_VERSION));
        assert_eq!(u16::from_le_bytes([v[20], v[21]]), DSU_PROTOCOL_VERSION);

        let mut bad = v.clone();
        bad[20] ^= 0xFF;
        assert!(!packet_crc_valid(&bad));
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
        assert_eq!(read_u32(&packet, 32), Some(42));
        assert_eq!(packet[36] & 0x0F, 0x0F, "dpad bits");
        assert_eq!(packet[36] & 0xF0, 0xF0, "square/cross/circle/triangle bits");
        assert_eq!(packet[37] & 0x03, 0x03, "L1/R1 bits");
        assert_eq!(packet[37] & 0x0C, 0x0C, "L2/R2 bits");
        assert_eq!(packet[40], 0);
        assert_eq!(packet[41], 255);
        let f = |off: usize| f32::from_le_bytes(packet[off..off + 4].try_into().unwrap());
        assert_eq!(f(76), motion.accel[0]);
        assert_eq!(f(80), motion.accel[1]);
        assert_eq!(f(84), motion.accel[2]);
        assert_eq!(f(88), motion.gyro[0]);
        assert_eq!(f(92), motion.gyro[1]);
        assert_eq!(f(96), motion.gyro[2]);
        assert_eq!(read_u32(&packet, 68), Some(0x22));
        assert_eq!(read_u32(&packet, 72), Some(1));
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
                assert_eq!(f(88), 1.0);
                assert_eq!(f(92), 2.0);
                assert_eq!(f(96), 3.0);
                assert_eq!(f(76), 4.0);
                assert_eq!(buf[36] & 0x20, 0x20, "cross button bit");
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
