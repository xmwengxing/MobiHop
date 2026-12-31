//! macOS 原生查看器（独立 `--macos-viewer <unix-sock>` 子进程 + AppKit + VideoToolbox + Metal CAMetalLayer）。
//!
//! 架构：
//! - 父进程（headless companion）保留全部网络/传输/剪贴板/文件/AudioQueue 职责，零 AppKit 耦合；
//! - 子进程独占 Thread 0 运行 `NSApplication` 主循环，与后台 IPC 线程、VideoToolbox 独立渲染线程协作；
//! - 本地 Unix Domain Socket（权限 `0600`）承载二进制视频/光标帧与 JSON 控制/遥测信令。

use std::collections::VecDeque;
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::mpsc::Sender;

use crate::input::{InputEvent, MouseButton};
use crate::native_viewer_shared::NativeViewerMetrics;
use crate::session::{ControlMsg, SystemActionKind};
use crate::transport::WireVideoFrame;
use crate::video::{CursorShapeUpdate, PixelFormat, VideoCodec};

const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
const MAX_INFLIGHT_FRAMES: usize = 16;

// IPC frame tags
const TAG_VIDEO_FRAME: u8 = 1;
const TAG_CURSOR_SHAPE: u8 = 2;
const TAG_STATE_SNAPSHOT: u8 = 3;
const TAG_STOP: u8 = 4;

const TAG_READY: u8 = 10;
const TAG_INPUT_EVENTS: u8 = 11;
const TAG_CONTROL_ACTION: u8 = 12;
const TAG_TELEMETRY: u8 = 13;
const TAG_WINDOW_CLOSED: u8 = 14;

/// macOS `CGEventFlags` 修饰键位掩码。
const NSEVENT_MOD_SHIFT: u64 = 1 << 17;
const NSEVENT_MOD_CONTROL: u64 = 1 << 18;
const NSEVENT_MOD_OPTION: u64 = 1 << 19;
const NSEVENT_MOD_COMMAND: u64 = 1 << 20;

/// macOS 虚拟键码 (`kVK_*`) → DOM `KeyboardEvent.code`（与 `macos/input.rs::dom_code_to_vk` 互逆）。
pub fn macos_vk_to_dom_code(vk: u16) -> Option<&'static str> {
    Some(match vk {
        0x00 => "KeyA",
        0x0B => "KeyB",
        0x08 => "KeyC",
        0x02 => "KeyD",
        0x0E => "KeyE",
        0x03 => "KeyF",
        0x05 => "KeyG",
        0x04 => "KeyH",
        0x22 => "KeyI",
        0x26 => "KeyJ",
        0x28 => "KeyK",
        0x25 => "KeyL",
        0x2E => "KeyM",
        0x2D => "KeyN",
        0x1F => "KeyO",
        0x23 => "KeyP",
        0x0C => "KeyQ",
        0x0F => "KeyR",
        0x01 => "KeyS",
        0x11 => "KeyT",
        0x20 => "KeyU",
        0x09 => "KeyV",
        0x0D => "KeyW",
        0x07 => "KeyX",
        0x10 => "KeyY",
        0x06 => "KeyZ",
        0x1D => "Digit0",
        0x12 => "Digit1",
        0x13 => "Digit2",
        0x14 => "Digit3",
        0x15 => "Digit4",
        0x17 => "Digit5",
        0x16 => "Digit6",
        0x1A => "Digit7",
        0x1C => "Digit8",
        0x19 => "Digit9",
        0x24 => "Enter",
        0x4C => "NumpadEnter",
        0x30 => "Tab",
        0x31 => "Space",
        0x33 => "Backspace",
        0x35 => "Escape",
        0x37 => "MetaLeft",
        0x36 => "MetaRight",
        0x38 => "ShiftLeft",
        0x39 => "CapsLock",
        0x3A => "AltLeft",
        0x3B => "ControlLeft",
        0x3C => "ShiftRight",
        0x3D => "AltRight",
        0x3E => "ControlRight",
        0x7B => "ArrowLeft",
        0x7C => "ArrowRight",
        0x7D => "ArrowDown",
        0x7E => "ArrowUp",
        0x75 => "Delete",
        0x73 => "Home",
        0x77 => "End",
        0x74 => "PageUp",
        0x79 => "PageDown",
        0x7A => "F1",
        0x78 => "F2",
        0x63 => "F3",
        0x76 => "F4",
        0x60 => "F5",
        0x61 => "F6",
        0x62 => "F7",
        0x64 => "F8",
        0x65 => "F9",
        0x6D => "F10",
        0x67 => "F11",
        0x6F => "F12",
        0x1B => "Minus",
        0x18 => "Equal",
        0x21 => "BracketLeft",
        0x1E => "BracketRight",
        0x2A => "Backslash",
        0x29 => "Semicolon",
        0x27 => "Quote",
        0x32 => "Backquote",
        0x2B => "Comma",
        0x2F => "Period",
        0x2C => "Slash",
        _ => return None,
    })
}

/// 跨平台键码映射：`swap_cmd_ctrl` 开启时将左右 `Meta(Cmd)` 映射为 `Control`，对齐 Windows 快捷键直觉。
pub fn map_viewer_dom_code(vk: u16, swap_cmd_ctrl: bool) -> Option<&'static str> {
    let code = macos_vk_to_dom_code(vk)?;
    if swap_cmd_ctrl {
        match code {
            "MetaLeft" => return Some("ControlLeft"),
            "MetaRight" => return Some("ControlRight"),
            _ => {}
        }
    }
    Some(code)
}

// ---------------------------------------------------------------------------
// Unix Socket Binary/JSON IPC Framing
// ---------------------------------------------------------------------------

pub fn ipc_write_frame(w: &mut impl Write, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let body_len = payload
        .len()
        .checked_add(1)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    if body_len > MAX_IPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "ipc frame exceeds max size",
        ));
    }
    w.write_all(&(body_len as u32).to_le_bytes())?;
    w.write_all(&[tag])?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    w.flush()
}

pub fn ipc_read_frame(r: &mut impl Read) -> std::io::Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let body_len = u32::from_le_bytes(len_buf) as usize;
    if body_len == 0 || body_len > MAX_IPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid ipc frame length {body_len}"),
        ));
    }
    let mut tag_buf = [0u8; 1];
    r.read_exact(&mut tag_buf)?;
    let mut payload = vec![0u8; body_len - 1];
    if !payload.is_empty() {
        r.read_exact(&mut payload)?;
    }
    Ok((tag_buf[0], payload))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcVideoPacket {
    pub codec: VideoCodec,
    pub pixel_format: PixelFormat,
    pub hdr_active: bool,
    pub keyframe: bool,
    pub color_space: u8, // 0=bt709, 1=bt2020_pq, 2=bt2020_hlg
    pub width: u32,
    pub height: u32,
    pub pts_us: i64,
    pub frame_id: u32,
    pub data: Vec<u8>,
}

const VIDEO_HDR_LEN: usize = 25;

pub fn encode_video_packet(p: &IpcVideoPacket) -> Vec<u8> {
    let mut out = Vec::with_capacity(VIDEO_HDR_LEN + p.data.len());
    out.push(match p.codec {
        VideoCodec::H264 => 0,
        VideoCodec::Hevc => 1,
        VideoCodec::Av1 => 2,
    });
    out.push(match p.pixel_format {
        PixelFormat::Nv12 => 0,
        PixelFormat::Yuv444 => 1,
        PixelFormat::P010 => 2,
    });
    out.push(u8::from(p.hdr_active));
    out.push(u8::from(p.keyframe));
    out.push(p.color_space);
    out.extend_from_slice(&p.width.to_le_bytes());
    out.extend_from_slice(&p.height.to_le_bytes());
    out.extend_from_slice(&p.pts_us.to_le_bytes());
    out.extend_from_slice(&p.frame_id.to_le_bytes());
    out.extend_from_slice(&p.data);
    out
}

pub fn decode_video_packet(buf: &[u8]) -> Option<IpcVideoPacket> {
    if buf.len() < VIDEO_HDR_LEN {
        return None;
    }
    let codec = match buf[0] {
        1 => VideoCodec::Hevc,
        2 => VideoCodec::Av1,
        _ => VideoCodec::H264,
    };
    let pixel_format = match buf[1] {
        1 => PixelFormat::Yuv444,
        2 => PixelFormat::P010,
        _ => PixelFormat::Nv12,
    };
    let hdr_active = buf[2] != 0;
    let keyframe = buf[3] != 0;
    let color_space = buf[4];
    let width = u32::from_le_bytes(buf[5..9].try_into().ok()?);
    let height = u32::from_le_bytes(buf[9..13].try_into().ok()?);
    let pts_us = i64::from_le_bytes(buf[13..21].try_into().ok()?);
    let frame_id = u32::from_le_bytes(buf[21..25].try_into().ok()?);
    Some(IpcVideoPacket {
        codec,
        pixel_format,
        hdr_active,
        keyframe,
        color_space,
        width,
        height,
        pts_us,
        frame_id,
        data: buf[VIDEO_HDR_LEN..].to_vec(),
    })
}

pub fn encode_cursor_packet(c: &CursorShapeUpdate) -> Vec<u8> {
    let rgba = c.rgba.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(29 + rgba.len());
    out.push(u8::from(c.visible));
    out.extend_from_slice(&c.width.to_le_bytes());
    out.extend_from_slice(&c.height.to_le_bytes());
    out.extend_from_slice(&c.hotspot_x.to_le_bytes());
    out.extend_from_slice(&c.hotspot_y.to_le_bytes());
    out.extend_from_slice(&c.shape_hash.to_le_bytes());
    out.extend_from_slice(&(rgba.len() as u32).to_le_bytes());
    out.extend_from_slice(rgba);
    out
}

pub fn decode_cursor_packet(buf: &[u8]) -> Option<CursorShapeUpdate> {
    if buf.len() < 29 {
        return None;
    }
    let visible = buf[0] != 0;
    let width = u32::from_le_bytes(buf[1..5].try_into().ok()?);
    let height = u32::from_le_bytes(buf[5..9].try_into().ok()?);
    let hotspot_x = i32::from_le_bytes(buf[9..13].try_into().ok()?);
    let hotspot_y = i32::from_le_bytes(buf[13..17].try_into().ok()?);
    let shape_hash = u64::from_le_bytes(buf[17..25].try_into().ok()?);
    let rgba_len = u32::from_le_bytes(buf[25..29].try_into().ok()?) as usize;
    if buf.len() < 29 + rgba_len {
        return None;
    }
    let rgba = if rgba_len > 0 {
        Some(buf[29..29 + rgba_len].to_vec())
    } else {
        None
    };
    Some(CursorShapeUpdate {
        visible,
        width,
        height,
        hotspot_x,
        hotspot_y,
        shape_hash,
        rgba,
    })
}

fn color_space_code(s: &str) -> u8 {
    let lower = s.to_ascii_lowercase();
    if lower.contains("hlg") {
        2
    } else if lower.contains("2020") || lower.contains("pq") || lower.contains("2084") {
        1
    } else {
        0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReadyMsg {
    ok: bool,
    error: Option<String>,
    local_hdr: bool,
    max_edr: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TelemetryMsg {
    rendered_fps: Option<u32>,
    decode_queue: Option<u32>,
    dropped_by_backpressure: u64,
    decode_p95_ms: Option<f64>,
    present_wait_p95_ms: Option<f64>,
    hdr_presenting: bool,
}

// ---------------------------------------------------------------------------
// Parent-side Handle
// ---------------------------------------------------------------------------

pub struct MacNativeViewerLaunch {
    pub title: String,
    pub codec: VideoCodec,
    pub width: u32,
    pub height: u32,
    pub ctrl_tx: Sender<ControlMsg>,
    pub stop: Arc<AtomicBool>,
    pub host_dead: Arc<AtomicBool>,
    pub metrics: Arc<NativeViewerMetrics>,
    pub pixel_format: String,
    pub color_space: String,
    pub hdr_active: bool,
    pub host_opus_audio: bool,
    pub yuv444_decode_supported: bool,
    pub p010_decode_supported: bool,
}

enum OutboundMsg {
    Video(Vec<u8>),
    Cursor(Vec<u8>),
    State(Vec<u8>),
    Stop,
}

pub struct NativeViewerHandle {
    out_tx: std::sync::mpsc::SyncSender<OutboundMsg>,
    codec: VideoCodec,
    width: u32,
    height: u32,
    metrics: Arc<NativeViewerMetrics>,
    stop: Arc<AtomicBool>,
    sock_path: PathBuf,
    child: Mutex<Option<Child>>,
}

impl NativeViewerHandle {
    pub fn push_frame(&self, frame: WireVideoFrame) {
        let pfmt_str = self
            .metrics
            .pixel_format
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let pixel_format = match pfmt_str.as_str() {
            "yuv444" => PixelFormat::Yuv444,
            "p010" => PixelFormat::P010,
            _ => PixelFormat::Nv12,
        };
        let cs_str = self
            .metrics
            .stream_color_space
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default();
        let hdr_active = self.metrics.stream_hdr_active.load(Ordering::Acquire);
        let pkt = IpcVideoPacket {
            codec: self.codec,
            pixel_format,
            hdr_active,
            keyframe: frame.keyframe,
            color_space: color_space_code(&cs_str),
            width: self.width,
            height: self.height,
            pts_us: (frame.frame_id as i64) * 16_666,
            frame_id: frame.frame_id,
            data: frame.data,
        };
        let bytes = encode_video_packet(&pkt);
        if self.out_tx.try_send(OutboundMsg::Video(bytes)).is_err() {
            self.metrics
                .dropped_by_backpressure
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn push_cursor_shape(&self, update: CursorShapeUpdate) {
        let bytes = encode_cursor_packet(&update);
        let _ = self.out_tx.try_send(OutboundMsg::Cursor(bytes));
    }

    pub fn notify_stop(&self) {
        let _ = self.out_tx.try_send(OutboundMsg::Stop);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut ch) = guard.take() {
                for _ in 0..20 {
                    if let Ok(Some(_)) = ch.try_wait() {
                        let _ = std::fs::remove_file(&self.sock_path);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                let _ = ch.kill();
                let _ = ch.wait();
            }
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

impl Drop for NativeViewerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.notify_stop();
    }
}

fn build_state_snapshot(title: &str, codec: VideoCodec, m: &NativeViewerMetrics) -> Value {
    let displays: Vec<Value> = m
        .displays
        .lock()
        .unwrap()
        .iter()
        .map(|(idx, w, h)| json!({ "index": idx, "width": w, "height": h }))
        .collect();
    let files: Vec<Value> = m
        .file_list
        .lock()
        .unwrap()
        .1
        .iter()
        .map(|(n, s)| json!({ "name": n, "size": s }))
        .collect();
    let shared_dirs: Vec<Value> = m
        .shared_dirs
        .lock()
        .unwrap()
        .iter()
        .map(|d| {
            let entries: Vec<Value> = d
                .entries
                .iter()
                .map(|e| json!({ "rel_path": e.rel_path, "is_dir": e.is_dir, "size": e.size }))
                .collect();
            json!({ "name": d.name, "entries": entries })
        })
        .collect();
    json!({
        "title": title,
        "allow_control": m.allow_control.load(Ordering::Relaxed),
        "codec": codec.as_str(),
        "pixel_format": m.pixel_format.lock().unwrap().clone(),
        "preset": m.preset.lock().unwrap().clone(),
        "resolution_mode": m.resolution_mode.lock().unwrap().clone(),
        "displays": displays,
        "active_display": *m.active_display.lock().unwrap(),
        "remote_display_hdr": m.remote_display_hdr.load(Ordering::Acquire),
        "stream_hdr_active": m.stream_hdr_active.load(Ordering::Acquire),
        "stream_color_space": m.stream_color_space.lock().unwrap().clone(),
        "target_fps": *m.target_fps.lock().unwrap(),
        "bitrate_bps": *m.bitrate_bps.lock().unwrap(),
        "transport": m.transport.lock().unwrap().clone(),
        "rtt_ms": *m.rtt_ms.lock().unwrap(),
        "audio_muted": m.audio_control.is_muted(),
        "audio_volume": m.audio_control.volume(),
        "audio_state_text": m.audio_state_text.lock().unwrap().clone(),
        "mic_state_text": m.mic_state_text.lock().unwrap().clone(),
        "file_list": files,
        "shared_dirs": shared_dirs,
        "action_hint": m.action_hint.lock().unwrap().clone(),
        "yuv444_decode_supported": m.yuv444_decode_supported.load(Ordering::Acquire),
        "p010_decode_supported": m.p010_decode_supported.load(Ordering::Acquire),
    })
}

fn handle_control_action(
    val: &Value,
    ctrl_tx: &Sender<ControlMsg>,
    metrics: &Arc<NativeViewerMetrics>,
    stop: &Arc<AtomicBool>,
) {
    let t = val.get("type").and_then(Value::as_str).unwrap_or("");
    match t {
        "switch_display" => {
            if let Some(idx) = val.get("index").and_then(Value::as_u64) {
                let _ = ctrl_tx.try_send(ControlMsg::SwitchDisplay { index: idx as u32 });
            }
        }
        "follow_resolution" => {
            let mode = val.get("mode").and_then(Value::as_str).unwrap_or("");
            *metrics.resolution_mode.lock().unwrap() = Some(mode.to_string());
            let (w, h) = if mode == "local" {
                crate::macos::screen::list_displays()
                    .ok()
                    .and_then(|ds| ds.into_iter().find(|d| d.primary))
                    .map(|d| (d.width, d.height))
                    .unwrap_or((1920, 1080))
            } else {
                let active = *metrics.active_display.lock().unwrap();
                metrics
                    .displays
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|(i, _, _)| Some(*i) == active)
                    .map(|(_, w, h)| (*w, *h))
                    .unwrap_or((1920, 1080))
            };
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: Some(w),
                max_height: Some(h),
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "resolution" => {
            *metrics.resolution_mode.lock().unwrap() = None;
            let max_width = val
                .get("max_width")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let max_height = val
                .get("max_height")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width,
                max_height,
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "fps" => {
            let max_fps = val.get("fps").and_then(Value::as_u64).map(|v| v as u32);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps,
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "bitrate" => {
            let bps = val
                .get("bitrate_bps")
                .and_then(Value::as_u64)
                .map(|v| v as u32);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: bps,
                abr_enabled: Some(false),
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "abr" => {
            let enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: Some(enabled),
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "chroma444" => {
            let on = val.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let cur_bps = (*metrics.bitrate_bps.lock().unwrap()).unwrap_or(8_000_000);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: Some(if on { cur_bps.max(16_000_000) } else { cur_bps }),
                abr_enabled: Some(true),
                encoder_preference: None,
                pixel_format: Some(if on { "yuv444" } else { "nv12" }.into()),
            });
        }
        "hdr10" => {
            let on = val.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: Some(true),
                encoder_preference: None,
                pixel_format: Some(if on { "p010" } else { "nv12" }.into()),
            });
        }
        "keyframe" => {
            let _ = ctrl_tx.try_send(ControlMsg::RequestKeyframe);
        }
        "release_all" => {
            let _ = ctrl_tx.try_send(ControlMsg::ReleaseAll);
        }
        "combo" => {
            if let Some(arr) = val.get("codes").and_then(Value::as_array) {
                let codes: Vec<String> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect();
                let mut events = Vec::with_capacity(codes.len() * 2);
                for c in &codes {
                    events.push(InputEvent::Key {
                        code: c.clone(),
                        down: true,
                    });
                }
                for c in codes.iter().rev() {
                    events.push(InputEvent::Key {
                        code: c.clone(),
                        down: false,
                    });
                }
                let _ = ctrl_tx.try_send(ControlMsg::Input { events });
            }
        }
        "audio_enable" => {
            let enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            let _ = ctrl_tx.try_send(ControlMsg::AudioControl {
                enabled,
                mute_host: false,
            });
        }
        "audio_mute" => {
            let muted = val.get("muted").and_then(Value::as_bool).unwrap_or(false);
            metrics.audio_control.set_muted(muted);
        }
        "audio_volume" => {
            if let Some(vol) = val.get("volume").and_then(Value::as_u64) {
                metrics.audio_control.set_volume(vol as u32);
            }
        }
        "host_mute" => {
            let mute_host = val.get("muted").and_then(Value::as_bool).unwrap_or(false);
            let _ = ctrl_tx.try_send(ControlMsg::AudioControl {
                enabled: true,
                mute_host,
            });
        }
        "mic_toggle" => {
            let enabled = val.get("enabled").and_then(Value::as_bool).unwrap_or(false);
            let _ = ctrl_tx.try_send(ControlMsg::MicControl {
                enabled,
                output_device: None,
            });
        }
        "clipboard_paste" => {
            let meta = val.get("meta").and_then(Value::as_bool).unwrap_or(false);
            metrics.clipboard_paste_meta.store(meta, Ordering::Release);
            metrics.clipboard_paste_seq.fetch_add(1, Ordering::Release);
        }
        "clipboard_rescan" => {
            metrics.clipboard_rescan_seq.fetch_add(1, Ordering::Release);
        }
        "clipboard_pull" => {
            metrics.clipboard_pull_seq.fetch_add(1, Ordering::Release);
        }
        "clipboard_push" => {
            if let Ok(text) = crate::clipboard::read_system_text() {
                if !text.is_empty() {
                    let sha256 = crate::clipboard::text_sha256(&text);
                    let _ = ctrl_tx.try_send(ControlMsg::ClipboardSync { text, sha256 });
                    *metrics.action_hint.lock().unwrap() = "已推送本机剪贴板文本".into();
                }
            }
        }
        "file_list" => {
            let _ = ctrl_tx.try_send(ControlMsg::FileListRequest);
        }
        "file_download" => {
            if let Some(name) = val.get("name").and_then(Value::as_str) {
                let tid = format!("macdl-{}", crate::session::now_epoch_ms());
                metrics
                    .download_requests
                    .lock()
                    .unwrap()
                    .push((tid.clone(), name.to_string()));
                let _ = ctrl_tx.try_send(ControlMsg::FileDownloadRequest {
                    transfer_id: tid,
                    name: name.to_string(),
                });
            }
        }
        "shared_refresh" => {
            let _ = ctrl_tx.try_send(ControlMsg::SharedDirListRequest);
        }
        "shared_download" => {
            if let Some(rel_path) = val.get("rel_path").and_then(Value::as_str) {
                let dir_id = metrics
                    .shared_dirs
                    .lock()
                    .unwrap()
                    .iter()
                    .find(|d| d.entries.iter().any(|e| e.rel_path == rel_path))
                    .map(|d| d.id.clone())
                    .unwrap_or_default();
                let tid = format!("macsh-{}", crate::session::now_epoch_ms());
                metrics
                    .shared_dir_download_requests
                    .lock()
                    .unwrap()
                    .push((tid.clone(), rel_path.to_string()));
                let _ = ctrl_tx.try_send(ControlMsg::SharedDirDownloadRequest {
                    transfer_id: tid,
                    dir_id,
                    rel_path: rel_path.to_string(),
                });
            }
        }
        "upload_files" => {
            if let Some(arr) = val.get("paths").and_then(Value::as_array) {
                let paths: Vec<PathBuf> = arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(PathBuf::from)
                    .collect();
                let tx = ctrl_tx.clone();
                let stop_u = stop.clone();
                let m = metrics.clone();
                std::thread::spawn(move || {
                    for p in paths {
                        if stop_u.load(Ordering::Relaxed) {
                            break;
                        }
                        if let Err(e) = upload_file_sync(&tx, &p, &m) {
                            *m.action_hint.lock().unwrap() = format!("上传失败：{e}");
                        }
                    }
                });
            }
        }
        "privacy" => {
            let mode_str = val.get("mode").and_then(Value::as_str).unwrap_or("off");
            let privacy_screen = mode_str != "off";
            let privacy_mode = match mode_str {
                "cover" => crate::privacy::PrivacyScreenMode::Screensaver,
                "off" => crate::privacy::PrivacyScreenMode::Off,
                _ => crate::privacy::PrivacyScreenMode::DisplayOff,
            };
            let _ = ctrl_tx.try_send(ControlMsg::PrivacyControl {
                privacy_screen,
                privacy_mode: Some(privacy_mode),
                lock_local_input: false,
            });
        }
        "system_lock" => {
            let _ = ctrl_tx.try_send(ControlMsg::SystemAction {
                action: SystemActionKind::Lock,
            });
        }
        "system_power" => {
            let action = match val.get("action").and_then(Value::as_str) {
                Some("shutdown") => SystemActionKind::Shutdown,
                _ => SystemActionKind::Restart,
            };
            let _ = ctrl_tx.try_send(ControlMsg::SystemAction { action });
        }
        "hint" => {
            if let Some(msg) = val.get("message").and_then(Value::as_str) {
                *metrics.action_hint.lock().unwrap() = msg.to_string();
            }
        }
        _ => {}
    }
}

fn upload_file_sync(
    ctrl_tx: &Sender<ControlMsg>,
    path: &Path,
    metrics: &NativeViewerMetrics,
) -> Result<(), String> {
    use base64::Engine;
    use sha2::Digest;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid filename".to_string())?
        .to_string();
    let mut file = std::fs::File::open(path).map_err(|e| format!("open {name}: {e}"))?;
    let total = file
        .metadata()
        .map_err(|e| format!("stat {name}: {e}"))?
        .len();
    if total > crate::file_transfer::MAX_FILE_BYTES {
        return Err("file exceeds maximum upload limit".into());
    }
    let tid = format!("macup-{}-{}", crate::session::now_epoch_ms(), name.len());
    *metrics.action_hint.lock().unwrap() = format!("正在上传：{name} …");
    ctrl_tx
        .blocking_send(ControlMsg::FileUploadBegin {
            transfer_id: tid.clone(),
            name: name.clone(),
            total_bytes: total,
            resume: false,
        })
        .map_err(|_| "control channel closed".to_string())?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; crate::file_transfer::FILE_CHUNK_BYTES];
    let mut offset = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {name}: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
        ctrl_tx
            .blocking_send(ControlMsg::FileUploadChunk {
                transfer_id: tid.clone(),
                offset,
                data_b64: b64,
            })
            .map_err(|_| "control channel closed".to_string())?;
        offset += n as u64;
    }
    let sha: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    ctrl_tx
        .blocking_send(ControlMsg::FileUploadFinish {
            transfer_id: tid,
            sha256: Some(sha),
        })
        .map_err(|_| "control channel closed".to_string())?;
    Ok(())
}

pub fn launch_native_viewer(launch: MacNativeViewerLaunch) -> Result<NativeViewerHandle, String> {
    let sock_dir = std::env::temp_dir().join("mobihop-rd-viewer");
    let _ = std::fs::create_dir_all(&sock_dir);
    let _ = std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700));
    let sock_path = sock_dir.join(format!(
        "v-{}-{}.sock",
        std::process::id(),
        crate::session::now_epoch_ms()
    ));
    let _ = std::fs::remove_file(&sock_path);
    let listener =
        UnixListener::bind(&sock_path).map_err(|e| format!("bind viewer unix socket: {e}"))?;
    let _ = std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600));

    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child = Command::new(&exe)
        .arg("--macos-viewer")
        .arg(&sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&sock_path);
            format!("spawn macos viewer subprocess: {e}")
        })?;

    listener
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match listener.accept() {
            Ok((s, _)) => break s,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if let Ok(Some(st)) = child.try_wait() {
                    let _ = std::fs::remove_file(&sock_path);
                    return Err(format!("macos viewer exited early: {st}"));
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&sock_path);
                    return Err("macos_viewer_connect_timeout".into());
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(&sock_path);
                return Err(format!("accept viewer unix socket: {e}"));
            }
        }
    };
    drop(listener);
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut rd_stream = stream
        .try_clone()
        .map_err(|e| format!("clone viewer stream: {e}"))?;
    let mut wr_stream = stream;

    // Wait for Ready message (tolerating early telemetry if GPU shader compile takes >500ms).
    let (tag, payload) = loop {
        let (t, p) = ipc_read_frame(&mut rd_stream).map_err(|e| {
            let _ = child.kill();
            let _ = child.wait();
            let _ = std::fs::remove_file(&sock_path);
            format!("viewer ready read failed: {e}")
        })?;
        if t == TAG_TELEMETRY {
            continue;
        }
        break (t, p);
    };
    if tag != TAG_READY {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
        return Err(format!("viewer expected Ready tag, got {tag}"));
    }
    let ready: ReadyMsg = serde_json::from_slice(&payload).map_err(|e| {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
        format!("viewer ready json invalid: {e}")
    })?;
    if !ready.ok {
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_file(&sock_path);
        return Err(ready.error.unwrap_or_else(|| "viewer_init_failed".into()));
    }
    let _ = rd_stream.set_read_timeout(None);

    // Sync initial decoder capabilities to metrics.
    launch
        .metrics
        .yuv444_decode_supported
        .store(launch.yuv444_decode_supported, Ordering::Release);
    launch
        .metrics
        .p010_decode_supported
        .store(launch.p010_decode_supported, Ordering::Release);

    let (out_tx, out_rx) = std::sync::mpsc::sync_channel::<OutboundMsg>(MAX_INFLIGHT_FRAMES * 2);
    let init_state = build_state_snapshot(&launch.title, launch.codec, &launch.metrics);
    if let Ok(bytes) = serde_json::to_vec(&init_state) {
        let _ = out_tx.try_send(OutboundMsg::State(bytes));
    }

    // Parent writer thread.
    let stop_w = launch.stop.clone();
    std::thread::Builder::new()
        .name("mrd-mac-ipc-tx".into())
        .spawn(move || {
            while let Ok(msg) = out_rx.recv() {
                let res = match msg {
                    OutboundMsg::Video(b) => ipc_write_frame(&mut wr_stream, TAG_VIDEO_FRAME, &b),
                    OutboundMsg::Cursor(b) => ipc_write_frame(&mut wr_stream, TAG_CURSOR_SHAPE, &b),
                    OutboundMsg::State(b) => {
                        ipc_write_frame(&mut wr_stream, TAG_STATE_SNAPSHOT, &b)
                    }
                    OutboundMsg::Stop => {
                        let _ = ipc_write_frame(&mut wr_stream, TAG_STOP, &[]);
                        break;
                    }
                };
                if res.is_err() || stop_w.load(Ordering::Relaxed) {
                    break;
                }
            }
        })
        .ok();

    // Parent periodic state snapshot push thread.
    let out_tx_s = out_tx.clone();
    let title_s = launch.title.clone();
    let codec_s = launch.codec;
    let metrics_s = launch.metrics.clone();
    let stop_s = launch.stop.clone();
    std::thread::Builder::new()
        .name("mrd-mac-state-tx".into())
        .spawn(move || {
            while !stop_s.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                if stop_s.load(Ordering::Relaxed) {
                    break;
                }
                let snap = build_state_snapshot(&title_s, codec_s, &metrics_s);
                if let Ok(bytes) = serde_json::to_vec(&snap) {
                    let _ = out_tx_s.try_send(OutboundMsg::State(bytes));
                }
            }
        })
        .ok();

    // Parent reader thread (inputs, control center actions, telemetry, window close).
    let ctrl_tx_r = launch.ctrl_tx.clone();
    let metrics_r = launch.metrics.clone();
    let stop_r = launch.stop.clone();
    let host_dead_r = launch.host_dead.clone();
    let sock_cleanup = sock_path.clone();
    std::thread::Builder::new()
        .name("mrd-mac-ipc-rx".into())
        .spawn(move || {
            loop {
                match ipc_read_frame(&mut rd_stream) {
                    Ok((TAG_INPUT_EVENTS, buf)) => {
                        if let Ok(events) = serde_json::from_slice::<Vec<InputEvent>>(&buf) {
                            if !events.is_empty() {
                                let _ = ctrl_tx_r.try_send(ControlMsg::Input { events });
                            }
                        }
                    }
                    Ok((TAG_CONTROL_ACTION, buf)) => {
                        if let Ok(val) = serde_json::from_slice::<Value>(&buf) {
                            handle_control_action(&val, &ctrl_tx_r, &metrics_r, &stop_r);
                        }
                    }
                    Ok((TAG_TELEMETRY, buf)) => {
                        if let Ok(t) = serde_json::from_slice::<TelemetryMsg>(&buf) {
                            *metrics_r.rendered_fps.lock().unwrap() = t.rendered_fps;
                            *metrics_r.decode_queue.lock().unwrap() = t.decode_queue;
                            *metrics_r.decode_p95_ms.lock().unwrap() = t.decode_p95_ms;
                            *metrics_r.present_wait_p95_ms.lock().unwrap() = t.present_wait_p95_ms;
                            metrics_r
                                .hdr_presenting
                                .store(t.hdr_presenting, Ordering::Release);
                        }
                    }
                    Ok((TAG_WINDOW_CLOSED, _)) | Err(_) => {
                        break;
                    }
                    Ok(_) => {}
                }
            }
            stop_r.store(true, Ordering::SeqCst);
            host_dead_r.store(true, Ordering::SeqCst);
            let _ = std::fs::remove_file(&sock_cleanup);
        })
        .ok();

    crate::log_diag(&format!(
        "[rd-mac-viewer] launched subprocess codec={} size={}x{} local_hdr={} max_edr={:.2}",
        launch.codec.as_str(),
        launch.width,
        launch.height,
        ready.local_hdr,
        ready.max_edr
    ));

    Ok(NativeViewerHandle {
        out_tx,
        codec: launch.codec,
        width: launch.width,
        height: launch.height,
        metrics: launch.metrics,
        stop: launch.stop,
        sock_path,
        child: Mutex::new(Some(child)),
    })
}

// ---------------------------------------------------------------------------
// Subprocess Entry (Thread 0 = AppKit NSApplication)
// ---------------------------------------------------------------------------

#[repr(C)]
struct MrdMacCallbacks {
    user_data: *mut c_void,
    on_ready: Option<unsafe extern "C" fn(*mut c_void, c_int, f64)>,
    on_mouse_move: Option<unsafe extern "C" fn(*mut c_void, f64, f64, f64, f64)>,
    on_mouse_move_rel: Option<unsafe extern "C" fn(*mut c_void, f64, f64)>,
    on_mouse_button: Option<unsafe extern "C" fn(*mut c_void, c_int, c_int)>,
    on_mouse_wheel: Option<unsafe extern "C" fn(*mut c_void, f64, f64, c_int)>,
    on_key: Option<unsafe extern "C" fn(*mut c_void, u16, c_int, u64)>,
    on_text: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    on_action: Option<unsafe extern "C" fn(*mut c_void, *const c_char)>,
    on_window_closed: Option<unsafe extern "C" fn(*mut c_void)>,
}

unsafe extern "C" {
    fn mrd_macos_viewer_run(
        initial_title: *const c_char,
        init_w: u32,
        init_h: u32,
        cbs: *const MrdMacCallbacks,
    ) -> c_int;
    fn mrd_macos_viewer_stop();
    fn mrd_macos_viewer_presenter_backend() -> *const c_char;
    fn mrd_macos_viewer_present_pb(
        cv_pixel_buffer: *mut c_void,
        width: u32,
        height: u32,
        color_space: c_int,
        hdr_active: c_int,
    ) -> c_int;
    fn mrd_macos_viewer_update_cursor(
        visible: c_int,
        hash: u64,
        w: u32,
        h: u32,
        hot_x: i32,
        hot_y: i32,
        rgba: *const u8,
        rgba_len: usize,
    );
    fn mrd_macos_viewer_update_state(state_json: *const c_char);
    fn mrd_macos_viewer_update_hud(
        summary_utf8: *const c_char,
        detail_utf8: *const c_char,
        hint_utf8: *const c_char,
    );
    fn mrd_macos_viewer_save_screenshot(
        dest_path: *const c_char,
        err_buf: *mut c_char,
        err_cap: usize,
    ) -> c_int;
}

struct SubQueueInner {
    frames: VecDeque<IpcVideoPacket>,
    awaiting_keyframe: bool,
    closed: bool,
}

struct SubFrameQueue {
    cap: usize,
    inner: Mutex<SubQueueInner>,
    cv: Condvar,
    dropped: AtomicU64,
}

impl SubFrameQueue {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            inner: Mutex::new(SubQueueInner {
                frames: VecDeque::with_capacity(cap.max(1)),
                awaiting_keyframe: false,
                closed: false,
            }),
            cv: Condvar::new(),
            dropped: AtomicU64::new(0),
        }
    }

    fn push(&self, pkt: IpcVideoPacket) -> (u32, bool) {
        let mut q = self.inner.lock().unwrap();
        if q.awaiting_keyframe {
            if !pkt.keyframe {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                return (q.frames.len() as u32, false);
            }
            q.awaiting_keyframe = false;
        }
        if pkt.keyframe {
            if q.frames.len() >= self.cap {
                self.dropped
                    .fetch_add(q.frames.len() as u64, Ordering::Relaxed);
                q.frames.clear();
            }
            q.frames.push_back(pkt);
            let len = q.frames.len() as u32;
            self.cv.notify_one();
            return (len, false);
        }
        if q.frames.len() >= self.cap {
            self.dropped
                .fetch_add(q.frames.len() as u64 + 1, Ordering::Relaxed);
            q.frames.clear();
            q.awaiting_keyframe = true;
            self.cv.notify_one();
            return (0, true);
        }
        q.frames.push_back(pkt);
        let len = q.frames.len() as u32;
        self.cv.notify_one();
        (len, false)
    }

    fn pop_wait(&self, timeout: Duration) -> (Vec<IpcVideoPacket>, bool) {
        let mut q = self.inner.lock().unwrap();
        if q.frames.is_empty() && !q.closed {
            let (g, _) = self.cv.wait_timeout(q, timeout).unwrap();
            q = g;
        }
        let batch = q.frames.drain(..).collect();
        (batch, q.closed)
    }

    fn close(&self) {
        let mut q = self.inner.lock().unwrap();
        q.closed = true;
        self.cv.notify_all();
    }
}

struct LatencyWindow {
    samples: VecDeque<f64>,
    cap: usize,
}

impl LatencyWindow {
    fn new(cap: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(cap),
            cap: cap.max(1),
        }
    }
    fn record(&mut self, ms: f64) {
        if self.samples.len() >= self.cap {
            self.samples.pop_front();
        }
        self.samples.push_back(ms);
    }
    fn p95(&self) -> Option<f64> {
        if self.samples.is_empty() {
            return None;
        }
        let mut v: Vec<f64> = self.samples.iter().copied().collect();
        v.sort_by(|a, b| a.total_cmp(b));
        let idx = ((v.len() as f64) * 0.95).ceil() as usize;
        Some(v[idx.saturating_sub(1).min(v.len() - 1)])
    }
}

struct SubprocessCtx {
    tx: std::sync::mpsc::SyncSender<(u8, Vec<u8>)>,
    swap_cmd_ctrl: AtomicBool,
    ready_sent: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl SubprocessCtx {
    fn send_json(&self, tag: u8, val: &Value) {
        if let Ok(bytes) = serde_json::to_vec(val) {
            let _ = self.tx.try_send((tag, bytes));
        }
    }
    fn send_inputs(&self, events: Vec<InputEvent>) {
        if let Ok(bytes) = serde_json::to_vec(&events) {
            let _ = self.tx.try_send((TAG_INPUT_EVENTS, bytes));
        }
    }
}

unsafe extern "C" fn cb_ready(ud: *mut c_void, local_hdr: c_int, max_edr: f64) {
    let ctx = &*(ud as *const SubprocessCtx);
    let msg = ReadyMsg {
        ok: true,
        error: None,
        local_hdr: local_hdr != 0,
        max_edr,
    };
    if let Ok(bytes) = serde_json::to_vec(&msg) {
        let _ = ctx.tx.try_send((TAG_READY, bytes));
        ctx.ready_sent.store(true, Ordering::Release);
    }
}

unsafe extern "C" fn cb_mouse_move(ud: *mut c_void, x: f64, y: f64, _aw: f64, _ah: f64) {
    let ctx = &*(ud as *const SubprocessCtx);
    ctx.send_inputs(vec![InputEvent::MouseMove { x, y }]);
}

unsafe extern "C" fn cb_mouse_move_rel(ud: *mut c_void, dx: f64, dy: f64) {
    let ctx = &*(ud as *const SubprocessCtx);
    ctx.send_inputs(vec![InputEvent::MouseMoveRel {
        dx: dx.round() as i32,
        dy: dy.round() as i32,
    }]);
}

unsafe extern "C" fn cb_mouse_button(ud: *mut c_void, btn: c_int, down: c_int) {
    let ctx = &*(ud as *const SubprocessCtx);
    let button = match btn {
        0 => MouseButton::Left,
        1 => MouseButton::Right,
        2 => MouseButton::Middle,
        3 => MouseButton::Back,
        _ => MouseButton::Forward,
    };
    ctx.send_inputs(vec![InputEvent::MouseButton {
        button,
        down: down != 0,
    }]);
}

unsafe extern "C" fn cb_mouse_wheel(ud: *mut c_void, dx: f64, dy: f64, smooth: c_int) {
    let ctx = &*(ud as *const SubprocessCtx);
    let ev = if smooth != 0 {
        InputEvent::WheelSmooth { dx, dy }
    } else {
        InputEvent::MouseWheel {
            dx: dx.round() as i32,
            dy: dy.round() as i32,
        }
    };
    ctx.send_inputs(vec![ev]);
}

unsafe extern "C" fn cb_key(ud: *mut c_void, vk: u16, down: c_int, flags: u64) {
    let ctx = &*(ud as *const SubprocessCtx);
    let is_down = down != 0;
    let swap = ctx.swap_cmd_ctrl.load(Ordering::Acquire);
    // Intercept Cmd+V / Ctrl+V to trigger lazy clipboard upload before paste.
    if is_down
        && vk == 0x09 // kVK_ANSI_V
        && (flags & (NSEVENT_MOD_COMMAND | NSEVENT_MOD_CONTROL)) != 0
        && (flags & NSEVENT_MOD_OPTION) == 0
    {
        let meta = (flags & NSEVENT_MOD_COMMAND) != 0 && !swap;
        ctx.send_json(
            TAG_CONTROL_ACTION,
            &json!({ "type": "clipboard_paste", "meta": meta }),
        );
        return;
    }
    let _ = NSEVENT_MOD_SHIFT;
    if let Some(code) = map_viewer_dom_code(vk, swap) {
        ctx.send_inputs(vec![InputEvent::Key {
            code: code.to_string(),
            down: is_down,
        }]);
    }
}

unsafe extern "C" fn cb_text(ud: *mut c_void, utf8: *const c_char) {
    if utf8.is_null() {
        return;
    }
    let ctx = &*(ud as *const SubprocessCtx);
    if let Ok(s) = std::ffi::CStr::from_ptr(utf8).to_str() {
        if !s.is_empty() {
            ctx.send_inputs(vec![InputEvent::Text {
                text: s.to_string(),
            }]);
        }
    }
}

unsafe extern "C" fn cb_action(ud: *mut c_void, json_ptr: *const c_char) {
    if json_ptr.is_null() {
        return;
    }
    let ctx = &*(ud as *const SubprocessCtx);
    let Ok(s) = std::ffi::CStr::from_ptr(json_ptr).to_str() else {
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(s) else {
        return;
    };
    let t = val.get("type").and_then(Value::as_str).unwrap_or("");
    if t == "keymap" {
        if let Some(swap) = val.get("swap_cmd_ctrl").and_then(Value::as_bool) {
            ctx.swap_cmd_ctrl.store(swap, Ordering::Release);
        }
    } else if t == "screenshot" {
        let dir = crate::viewer::download_dir().unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join(format!("screenshot-{}.png", crate::session::now_epoch_ms()));
        if let Ok(cpath) = CString::new(file.to_string_lossy().as_bytes()) {
            let mut err = [0 as c_char; 256];
            let rc = mrd_macos_viewer_save_screenshot(cpath.as_ptr(), err.as_mut_ptr(), err.len());
            let msg = if rc == 0 {
                format!("截图已保存：{}", file.display())
            } else {
                "截图失败：尚无画面".into()
            };
            if let Ok(chint) = CString::new(msg.clone()) {
                mrd_macos_viewer_update_hud(std::ptr::null(), std::ptr::null(), chint.as_ptr());
            }
            ctx.send_json(
                TAG_CONTROL_ACTION,
                &json!({ "type": "hint", "message": msg }),
            );
        }
        return;
    }
    ctx.send_json(TAG_CONTROL_ACTION, &val);
}

unsafe extern "C" fn cb_window_closed(ud: *mut c_void) {
    let ctx = &*(ud as *const SubprocessCtx);
    ctx.stop.store(true, Ordering::SeqCst);
    let _ = ctx.tx.try_send((TAG_WINDOW_CLOSED, Vec::new()));
}

pub fn run_viewer_subprocess(sock_path: &str) -> i32 {
    crate::log_diag(&format!(
        "[rd-mac-viewer] subprocess started v{} sock={sock_path}",
        env!("CARGO_PKG_VERSION")
    ));
    let stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("[rd-mac-viewer] connect unix socket failed: {e}");
            crate::log_diag(&msg);
            eprintln!("{msg}");
            return 1;
        }
    };
    let mut rd_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("[rd-mac-viewer] clone stream failed: {e}");
            crate::log_diag(&msg);
            eprintln!("{msg}");
            return 1;
        }
    };
    let mut wr_stream = stream;
    let stop = Arc::new(AtomicBool::new(false));
    let ready_sent = Arc::new(AtomicBool::new(false));
    let queue = Arc::new(SubFrameQueue::new(MAX_INFLIGHT_FRAMES));
    let (ipc_tx, ipc_rx) = std::sync::mpsc::sync_channel::<(u8, Vec<u8>)>(64);

    // Subprocess IPC writer thread.
    let stop_w = stop.clone();
    std::thread::Builder::new()
        .name("mrd-sub-ipc-tx".into())
        .spawn(move || {
            while let Ok((tag, payload)) = ipc_rx.recv() {
                if ipc_write_frame(&mut wr_stream, tag, &payload).is_err() {
                    stop_w.store(true, Ordering::SeqCst);
                    break;
                }
                if tag == TAG_WINDOW_CLOSED {
                    break;
                }
            }
        })
        .ok();

    // Shared HUD metadata from parent StateSnapshot.
    type HudMeta = (String, String, Option<u64>, Option<u32>);
    let hud_meta: Arc<Mutex<HudMeta>> =
        Arc::new(Mutex::new(("H264".into(), "nv12".into(), None, None)));
    let hud_meta_r = hud_meta.clone();

    // Subprocess IPC reader thread.
    let queue_r = queue.clone();
    let stop_r = stop.clone();
    let ipc_tx_r = ipc_tx.clone();
    std::thread::Builder::new()
        .name("mrd-sub-ipc-rx".into())
        .spawn(move || loop {
            match ipc_read_frame(&mut rd_stream) {
                Ok((TAG_VIDEO_FRAME, buf)) => {
                    if let Some(pkt) = decode_video_packet(&buf) {
                        let (_, need_kf) = queue_r.push(pkt);
                        if need_kf {
                            if let Ok(bytes) = serde_json::to_vec(&json!({ "type": "keyframe" })) {
                                let _ = ipc_tx_r.try_send((TAG_CONTROL_ACTION, bytes));
                            }
                        }
                    }
                }
                Ok((TAG_CURSOR_SHAPE, buf)) => {
                    if let Some(c) = decode_cursor_packet(&buf) {
                        let rgba = c.rgba.as_deref().unwrap_or(&[]);
                        unsafe {
                            mrd_macos_viewer_update_cursor(
                                i32::from(c.visible),
                                c.shape_hash,
                                c.width,
                                c.height,
                                c.hotspot_x,
                                c.hotspot_y,
                                if rgba.is_empty() {
                                    std::ptr::null()
                                } else {
                                    rgba.as_ptr()
                                },
                                rgba.len(),
                            );
                        }
                    }
                }
                Ok((TAG_STATE_SNAPSHOT, buf)) => {
                    if let Ok(s) = std::str::from_utf8(&buf) {
                        if let Ok(val) = serde_json::from_str::<Value>(s) {
                            let codec = val
                                .get("codec")
                                .and_then(Value::as_str)
                                .unwrap_or("h264")
                                .to_ascii_uppercase();
                            let pfmt = val
                                .get("pixel_format")
                                .and_then(Value::as_str)
                                .unwrap_or("nv12")
                                .to_string();
                            let rtt = val.get("rtt_ms").and_then(Value::as_u64);
                            let br = val
                                .get("bitrate_bps")
                                .and_then(Value::as_u64)
                                .map(|v| v as u32);
                            *hud_meta_r.lock().unwrap() = (codec, pfmt, rtt, br);
                        }
                        if let Ok(cs) = CString::new(s) {
                            unsafe { mrd_macos_viewer_update_state(cs.as_ptr()) };
                        }
                    }
                }
                Ok((TAG_STOP, _)) | Err(_) => {
                    stop_r.store(true, Ordering::SeqCst);
                    queue_r.close();
                    unsafe { mrd_macos_viewer_stop() };
                    break;
                }
                Ok(_) => {}
            }
        })
        .ok();

    // VideoToolbox decode + Metal CAMetalLayer render thread.
    let last_q_depth = Arc::new(AtomicU32::new(0));
    let queue_d = queue.clone();
    let stop_d = stop.clone();
    let ready_d = ready_sent.clone();
    let ipc_tx_d = ipc_tx.clone();
    let hud_meta_d = hud_meta;
    let render_thread = std::thread::Builder::new()
        .name("mrd-sub-vt-render".into())
        .spawn(move || {
            let mut decoder: Option<super::vt_dec::VtVideoDecoder> = None;
            let mut active_key: Option<(VideoCodec, PixelFormat)> = None;
            let mut dec_win = LatencyWindow::new(120);
            let mut pres_win = LatencyWindow::new(120);
            let mut fps_count = 0u32;
            let mut fps_tick = Instant::now();
            let mut last_fps: Option<u32> = None;
            let mut tel_tick = Instant::now();
            let mut logged_first = false;
            let mut logged_first_present = false;
            let mut last_dec_err_log = Instant::now() - Duration::from_secs(10);
            let mut last_pres_err_log = Instant::now() - Duration::from_secs(10);
            let mut cur_w = 0u32;
            let mut cur_h = 0u32;
            let mut hdr_presenting = false;

            loop {
                if stop_d.load(Ordering::Relaxed) {
                    break;
                }
                let (batch, closed) = queue_d.pop_wait(Duration::from_millis(200));
                last_q_depth.store(batch.len() as u32, Ordering::Relaxed);
                for pkt in batch {
                    let key = (pkt.codec, pkt.pixel_format);
                    if active_key != Some(key) {
                        match super::vt_dec::VtVideoDecoder::open(pkt.codec, pkt.pixel_format) {
                            Ok(d) => {
                                decoder = Some(d);
                                crate::log_diag(&format!(
                                    "[rd-mac-viewer] decoder opened codec={} fmt={}",
                                    pkt.codec.as_str(),
                                    pkt.pixel_format.as_str()
                                ));
                            }
                            Err(e) => {
                                decoder = None;
                                let msg = format!(
                                    "[rd-mac-viewer] decoder open failed codec={} fmt={}: {e}",
                                    pkt.codec.as_str(),
                                    pkt.pixel_format.as_str()
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                        }
                        active_key = Some(key);
                    }
                    let Some(dec) = decoder.as_mut() else {
                        continue;
                    };
                    let t0 = Instant::now();
                    match dec.decode(&pkt.data, pkt.pts_us) {
                        Ok(Some(pb)) => {
                            let dec_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            dec_win.record(dec_ms);
                            cur_w = pb.width;
                            cur_h = pb.height;
                            hdr_presenting = pkt.hdr_active;
                            let p0 = Instant::now();
                            let prc = unsafe {
                                mrd_macos_viewer_present_pb(
                                    pb.as_raw(),
                                    pb.width,
                                    pb.height,
                                    pkt.color_space as c_int,
                                    i32::from(pkt.hdr_active),
                                )
                            };
                            let pres_ms = p0.elapsed().as_secs_f64() * 1000.0;
                            pres_win.record(pres_ms);
                            if prc < 0 && last_pres_err_log.elapsed() >= Duration::from_secs(2) {
                                last_pres_err_log = Instant::now();
                                let msg = format!(
                                    "[rd-mac-viewer] present failed rc={prc} size={}x{} fmt={}",
                                    pb.width,
                                    pb.height,
                                    pkt.pixel_format.as_str()
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                            if prc == 1 {
                                if let Ok(bytes) =
                                    serde_json::to_vec(&json!({ "type": "keyframe" }))
                                {
                                    let _ = ipc_tx_d.try_send((TAG_CONTROL_ACTION, bytes));
                                }
                            }
                            fps_count += 1;
                            if !logged_first {
                                logged_first = true;
                                let msg = format!(
                                    "[rd-mac-viewer] first frame decoded {}x{} codec={} fmt={} hw={} decode_ms={dec_ms:.1}",
                                    pb.width,
                                    pb.height,
                                    pkt.codec.as_str(),
                                    pkt.pixel_format.as_str(),
                                    pb.hw_accel
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                            if !logged_first_present && prc == 0 {
                                logged_first_present = true;
                                let backend = unsafe {
                                    let p = mrd_macos_viewer_presenter_backend();
                                    if p.is_null() {
                                        "unknown"
                                    } else {
                                        std::ffi::CStr::from_ptr(p).to_str().unwrap_or("unknown")
                                    }
                                };
                                let msg = format!(
                                    "[rd-mac-viewer] first frame presented backend={backend} {}x{} codec={} fmt={} hdr={} present_ms={pres_ms:.1}",
                                    pb.width,
                                    pb.height,
                                    pkt.codec.as_str(),
                                    pkt.pixel_format.as_str(),
                                    pkt.hdr_active
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if last_dec_err_log.elapsed() >= Duration::from_secs(2) {
                                last_dec_err_log = Instant::now();
                                let msg = format!("[rd-mac-viewer] vt decode error: {e}");
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                            dec.reset();
                            if let Ok(bytes) = serde_json::to_vec(&json!({ "type": "keyframe" })) {
                                let _ = ipc_tx_d.try_send((TAG_CONTROL_ACTION, bytes));
                            }
                        }
                    }
                }
                if fps_tick.elapsed() >= Duration::from_secs(1) {
                    let secs = fps_tick.elapsed().as_secs_f64().max(0.001);
                    last_fps = Some((fps_count as f64 / secs).round() as u32);
                    fps_count = 0;
                    fps_tick = Instant::now();
                }
                if ready_d.load(Ordering::Acquire) && tel_tick.elapsed() >= Duration::from_millis(500) {
                    tel_tick = Instant::now();
                    let dec_p95 = dec_win.p95();
                    let pres_p95 = pres_win.p95();
                    let tel = TelemetryMsg {
                        rendered_fps: last_fps,
                        decode_queue: Some(last_q_depth.load(Ordering::Relaxed)),
                        dropped_by_backpressure: queue_d.dropped.load(Ordering::Relaxed),
                        decode_p95_ms: dec_p95,
                        present_wait_p95_ms: pres_p95,
                        hdr_presenting,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&tel) {
                        let _ = ipc_tx_d.try_send((TAG_TELEMETRY, bytes));
                    }
                    let (codec, pfmt, rtt, br) = hud_meta_d.lock().unwrap().clone();
                    let fps_s = last_fps.map(|f| format!("{f}fps")).unwrap_or_else(|| "—".into());
                    let rtt_s = rtt.map(|r| format!("{r}ms")).unwrap_or_else(|| "—".into());
                    let hdr_tag = if hdr_presenting { " · HDR10" } else { "" };
                    let summary = format!("{codec} · {cur_w}×{cur_h} · {fps_s} · {rtt_s}{hdr_tag}");
                    let br_s = br
                        .map(|b| format!("{:.1} Mbps", b as f64 / 1_000_000.0))
                        .unwrap_or_else(|| "—".into());
                    let dp = dec_p95.map(|v| format!("{v:.1}ms")).unwrap_or_else(|| "—".into());
                    let pp = pres_p95.map(|v| format!("{v:.1}ms")).unwrap_or_else(|| "—".into());
                    let detail = format!(
                        "{codec} ({pfmt}){hdr_tag}  {cur_w}×{cur_h} @ {fps_s}\nRTT: {rtt_s}  码率: {br_s}\n解码P95: {dp}  呈像P95: {pp}\n丢帧: {}",
                        queue_d.dropped.load(Ordering::Relaxed)
                    );
                    if let (Ok(cs), Ok(cd)) = (CString::new(summary), CString::new(detail)) {
                        unsafe { mrd_macos_viewer_update_hud(cs.as_ptr(), cd.as_ptr(), std::ptr::null()) };
                    }
                }
                if closed {
                    break;
                }
            }
        })
        .ok();

    let mut ctx = Box::new(SubprocessCtx {
        tx: ipc_tx,
        swap_cmd_ctrl: AtomicBool::new(true),
        ready_sent,
        stop: stop.clone(),
    });
    let cbs = MrdMacCallbacks {
        user_data: ctx.as_mut() as *mut SubprocessCtx as *mut c_void,
        on_ready: Some(cb_ready),
        on_mouse_move: Some(cb_mouse_move),
        on_mouse_move_rel: Some(cb_mouse_move_rel),
        on_mouse_button: Some(cb_mouse_button),
        on_mouse_wheel: Some(cb_mouse_wheel),
        on_key: Some(cb_key),
        on_text: Some(cb_text),
        on_action: Some(cb_action),
        on_window_closed: Some(cb_window_closed),
    };
    let title = CString::new("MobiHop 远程桌面").unwrap();
    let rc = unsafe { mrd_macos_viewer_run(title.as_ptr(), 1280, 720, &cbs) };

    stop.store(true, Ordering::SeqCst);
    queue.close();
    if let Some(t) = render_thread {
        let _ = t.join();
    }
    drop(ctx);
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_vk_roundtrips_with_dom_code_to_vk() {
        let codes = [
            "KeyA",
            "KeyZ",
            "Digit0",
            "Digit9",
            "Enter",
            "NumpadEnter",
            "Tab",
            "Space",
            "Backspace",
            "Escape",
            "MetaLeft",
            "MetaRight",
            "ShiftLeft",
            "ShiftRight",
            "CapsLock",
            "AltLeft",
            "AltRight",
            "ControlLeft",
            "ControlRight",
            "ArrowLeft",
            "ArrowRight",
            "ArrowDown",
            "ArrowUp",
            "Delete",
            "Home",
            "End",
            "PageUp",
            "PageDown",
            "F1",
            "F12",
            "Minus",
            "Equal",
            "BracketLeft",
            "BracketRight",
            "Backslash",
            "Semicolon",
            "Quote",
            "Backquote",
            "Comma",
            "Period",
            "Slash",
        ];
        for code in codes {
            let vk = crate::macos::input::dom_code_to_vk(code)
                .unwrap_or_else(|| panic!("missing vk for {code}"));
            assert_eq!(
                macos_vk_to_dom_code(vk),
                Some(code),
                "mismatch for vk=0x{vk:02x}"
            );
        }
        assert_eq!(map_viewer_dom_code(0x37, true), Some("ControlLeft"));
        assert_eq!(map_viewer_dom_code(0x37, false), Some("MetaLeft"));
    }

    #[test]
    fn ipc_video_and_cursor_packets_roundtrip() {
        let vp = IpcVideoPacket {
            codec: VideoCodec::Hevc,
            pixel_format: PixelFormat::P010,
            hdr_active: true,
            keyframe: true,
            color_space: 1,
            width: 2560,
            height: 1440,
            pts_us: 33_333,
            frame_id: 42,
            data: vec![0, 0, 0, 1, 0x40, 0x01],
        };
        let mut wire = Vec::new();
        ipc_write_frame(&mut wire, TAG_VIDEO_FRAME, &encode_video_packet(&vp)).unwrap();
        let (tag, body) = ipc_read_frame(&mut wire.as_slice()).unwrap();
        assert_eq!(tag, TAG_VIDEO_FRAME);
        assert_eq!(decode_video_packet(&body).unwrap(), vp);

        let cp = CursorShapeUpdate {
            visible: true,
            shape_hash: 0xdead_beef_cafe_babe,
            width: 2,
            height: 2,
            hotspot_x: 1,
            hotspot_y: 0,
            rgba: Some(vec![255; 16]),
        };
        let mut cwire = Vec::new();
        ipc_write_frame(&mut cwire, TAG_CURSOR_SHAPE, &encode_cursor_packet(&cp)).unwrap();
        let (ctag, cbody) = ipc_read_frame(&mut cwire.as_slice()).unwrap();
        assert_eq!(ctag, TAG_CURSOR_SHAPE);
        let got = decode_cursor_packet(&cbody).unwrap();
        assert_eq!(got.shape_hash, cp.shape_hash);
        assert_eq!(got.rgba, cp.rgba);
    }
}
