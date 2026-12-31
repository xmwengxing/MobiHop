//! Linux 原生查看器（独立 `--linux-viewer <unix-sock>` 子进程 + GTK3/Cairo + GStreamer）。
//!
//! 与 macOS 原生查看器对称的隔离架构：
//! - 父进程（headless companion）保留全部网络/传输/剪贴板/文件/音频职责，零 GUI 耦合；
//! - 子进程独占主线程运行 GTK3 事件循环，后台线程负责 IPC 与 GStreamer 解码；
//! - 本地 Unix Domain Socket（权限 `0600`）承载共享二进制/JSON 协议。

use std::collections::VecDeque;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::mpsc::Sender;

use crate::input::{InputEvent, MouseButton};
use crate::native_viewer_shared::{
    color_space_code, decode_cursor_packet, decode_video_packet, encode_cursor_packet,
    encode_video_packet, ipc_read_frame, ipc_write_frame, IpcVideoPacket, NativeViewerMetrics,
    ReadyMsg, TelemetryMsg, MAX_INFLIGHT_FRAMES, TAG_CONTROL_ACTION, TAG_CURSOR_SHAPE,
    TAG_INPUT_EVENTS, TAG_READY, TAG_STATE_SNAPSHOT, TAG_STOP, TAG_TELEMETRY, TAG_VIDEO_FRAME,
    TAG_WINDOW_CLOSED,
};
use crate::session::{ControlMsg, SystemActionKind};
use crate::transport::WireVideoFrame;
use crate::video::{CursorShapeUpdate, PixelFormat, VideoCodec};

const GDK_CONTROL_MASK: u32 = 1 << 2;
const GDK_MOD1_MASK: u32 = 1 << 3;

/// X11 evdev `hardware_keycode` (= Linux evdev scancode + 8) → DOM `KeyboardEvent.code`。
pub fn linux_hw_keycode_to_dom_code(hw_keycode: u16) -> Option<&'static str> {
    if hw_keycode < 8 {
        return None;
    }
    let sc = hw_keycode - 8;
    Some(match sc {
        1 => "Escape",
        2 => "Digit1",
        3 => "Digit2",
        4 => "Digit3",
        5 => "Digit4",
        6 => "Digit5",
        7 => "Digit6",
        8 => "Digit7",
        9 => "Digit8",
        10 => "Digit9",
        11 => "Digit0",
        12 => "Minus",
        13 => "Equal",
        14 => "Backspace",
        15 => "Tab",
        16 => "KeyQ",
        17 => "KeyW",
        18 => "KeyE",
        19 => "KeyR",
        20 => "KeyT",
        21 => "KeyY",
        22 => "KeyU",
        23 => "KeyI",
        24 => "KeyO",
        25 => "KeyP",
        26 => "BracketLeft",
        27 => "BracketRight",
        28 => "Enter",
        29 => "ControlLeft",
        30 => "KeyA",
        31 => "KeyS",
        32 => "KeyD",
        33 => "KeyF",
        34 => "KeyG",
        35 => "KeyH",
        36 => "KeyJ",
        37 => "KeyK",
        38 => "KeyL",
        39 => "Semicolon",
        40 => "Quote",
        41 => "Backquote",
        42 => "ShiftLeft",
        43 => "Backslash",
        44 => "KeyZ",
        45 => "KeyX",
        46 => "KeyC",
        47 => "KeyV",
        48 => "KeyB",
        49 => "KeyN",
        50 => "KeyM",
        51 => "Comma",
        52 => "Period",
        53 => "Slash",
        54 => "ShiftRight",
        55 => "NumpadMultiply",
        56 => "AltLeft",
        57 => "Space",
        58 => "CapsLock",
        59 => "F1",
        60 => "F2",
        61 => "F3",
        62 => "F4",
        63 => "F5",
        64 => "F6",
        65 => "F7",
        66 => "F8",
        67 => "F9",
        68 => "F10",
        71 => "Numpad7",
        72 => "Numpad8",
        73 => "Numpad9",
        74 => "NumpadSubtract",
        75 => "Numpad4",
        76 => "Numpad5",
        77 => "Numpad6",
        78 => "NumpadAdd",
        79 => "Numpad1",
        80 => "Numpad2",
        81 => "Numpad3",
        82 => "Numpad0",
        83 => "NumpadDecimal",
        87 => "F11",
        88 => "F12",
        96 => "NumpadEnter",
        97 => "ControlRight",
        98 => "NumpadDivide",
        100 => "AltRight",
        102 => "Home",
        103 => "ArrowUp",
        104 => "PageUp",
        105 => "ArrowLeft",
        106 => "ArrowRight",
        107 => "End",
        108 => "ArrowDown",
        109 => "PageDown",
        110 => "Insert",
        111 => "Delete",
        125 => "MetaLeft",
        126 => "MetaRight",
        _ => return None,
    })
}

pub struct LinuxNativeViewerLaunch {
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
        "target_fps": *m.target_fps.lock().unwrap(),
        "bitrate_bps": *m.bitrate_bps.lock().unwrap(),
        "transport": m.transport.lock().unwrap().clone(),
        "rtt_ms": *m.rtt_ms.lock().unwrap(),
        "audio_muted": m.audio_control.is_muted(),
        "audio_volume": m.audio_control.volume(),
        "file_list": files,
        "shared_dirs": shared_dirs,
        "action_hint": m.action_hint.lock().unwrap().clone(),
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
                crate::linux::x11::list_displays()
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
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: val
                    .get("max_width")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                max_height: val
                    .get("max_height")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
                max_fps: None,
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "fps" => {
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: val.get("fps").and_then(Value::as_u64).map(|v| v as u32),
                bitrate_bps: None,
                abr_enabled: None,
                encoder_preference: None,
                pixel_format: None,
            });
        }
        "bitrate" => {
            let _ = ctrl_tx.try_send(ControlMsg::UpdateStreamConfig {
                preset: None,
                max_width: None,
                max_height: None,
                max_fps: None,
                bitrate_bps: val
                    .get("bitrate_bps")
                    .and_then(Value::as_u64)
                    .map(|v| v as u32),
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
            metrics.clipboard_paste_meta.store(false, Ordering::Release);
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
                }
            }
            metrics.clipboard_rescan_seq.fetch_add(1, Ordering::Release);
            *metrics.action_hint.lock().unwrap() = "正在推送本机剪贴板到远端…".into();
        }
        "file_list" => {
            let _ = ctrl_tx.try_send(ControlMsg::FileListRequest);
        }
        "file_download" => {
            if let Some(name) = val.get("name").and_then(Value::as_str) {
                let tid = format!("lindl-{}", crate::session::now_epoch_ms());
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
                let tid = format!("linsh-{}", crate::session::now_epoch_ms());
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
    let tid = format!("linup-{}-{}", crate::session::now_epoch_ms(), name.len());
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

pub fn launch_native_viewer(launch: LinuxNativeViewerLaunch) -> Result<NativeViewerHandle, String> {
    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Err("no_display_env".into());
    }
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
        .arg("--linux-viewer")
        .arg(&sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| {
            let _ = std::fs::remove_file(&sock_path);
            format!("spawn linux viewer subprocess: {e}")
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
                    return Err(format!("linux viewer exited early: {st}"));
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = std::fs::remove_file(&sock_path);
                    return Err("linux_viewer_connect_timeout".into());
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

    // Wait for Ready (tolerating early telemetry if GTK/GStreamer startup exceeds 500ms).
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

    let (out_tx, out_rx) = std::sync::mpsc::sync_channel::<OutboundMsg>(MAX_INFLIGHT_FRAMES * 2);
    let init_state = build_state_snapshot(&launch.title, launch.codec, &launch.metrics);
    if let Ok(bytes) = serde_json::to_vec(&init_state) {
        let _ = out_tx.try_send(OutboundMsg::State(bytes));
    }

    let stop_w = launch.stop.clone();
    std::thread::Builder::new()
        .name("mrd-lin-ipc-tx".into())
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

    let out_tx_s = out_tx.clone();
    let title_s = launch.title.clone();
    let codec_s = launch.codec;
    let metrics_s = launch.metrics.clone();
    let stop_s = launch.stop.clone();
    std::thread::Builder::new()
        .name("mrd-lin-state-tx".into())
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

    let ctrl_tx_r = launch.ctrl_tx.clone();
    let metrics_r = launch.metrics.clone();
    let stop_r = launch.stop.clone();
    let host_dead_r = launch.host_dead.clone();
    let sock_cleanup = sock_path.clone();
    std::thread::Builder::new()
        .name("mrd-lin-ipc-rx".into())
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
                        }
                    }
                    Ok((TAG_WINDOW_CLOSED, _)) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            stop_r.store(true, Ordering::SeqCst);
            host_dead_r.store(true, Ordering::SeqCst);
            let _ = std::fs::remove_file(&sock_cleanup);
        })
        .ok();

    crate::log_diag(&format!(
        "[rd-linux-viewer] launched subprocess codec={} size={}x{}",
        launch.codec.as_str(),
        launch.width,
        launch.height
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

pub fn run_viewer_subprocess(sock_path: &str) -> i32 {
    crate::log_diag(&format!(
        "[rd-linux-viewer] subprocess started v{} sock={sock_path}",
        env!("CARGO_PKG_VERSION")
    ));
    let stream = match UnixStream::connect(sock_path) {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("[rd-linux-viewer] connect unix socket failed: {e}");
            crate::log_diag(&msg);
            eprintln!("{msg}");
            return 1;
        }
    };
    let mut rd_stream = match stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            let msg = format!("[rd-linux-viewer] clone stream failed: {e}");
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

    let stop_w = stop.clone();
    std::thread::Builder::new()
        .name("mrd-lin-sub-tx".into())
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

    type HudMeta = (String, String, Option<u64>, Option<u32>);
    let hud_meta: Arc<Mutex<HudMeta>> =
        Arc::new(Mutex::new(("H264".into(), "nv12".into(), None, None)));
    let hud_meta_r = hud_meta.clone();

    let queue_r = queue.clone();
    let stop_r = stop.clone();
    let ipc_tx_r = ipc_tx.clone();
    std::thread::Builder::new()
        .name("mrd-lin-sub-rx".into())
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
                        super::gtk_ui::update_cursor(
                            c.visible,
                            c.shape_hash,
                            c.width,
                            c.height,
                            c.hotspot_x,
                            c.hotspot_y,
                            c.rgba.as_deref().unwrap_or(&[]),
                        );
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
                        super::gtk_ui::update_state_json(s);
                    }
                }
                Ok((TAG_STOP, _)) | Err(_) => {
                    stop_r.store(true, Ordering::SeqCst);
                    queue_r.close();
                    super::gtk_ui::request_stop();
                    break;
                }
                Ok(_) => {}
            }
        })
        .ok();

    let last_q_depth = Arc::new(AtomicU32::new(0));
    let queue_d = queue.clone();
    let stop_d = stop.clone();
    let ready_d = ready_sent.clone();
    let ipc_tx_d = ipc_tx.clone();
    let hud_meta_d = hud_meta;
    let render_thread = std::thread::Builder::new()
        .name("mrd-lin-gst-dec".into())
        .spawn(move || {
            let mut decoder: Option<super::dec::GstVideoDecoder> = None;
            let mut active_codec: Option<VideoCodec> = None;
            let mut dec_win = LatencyWindow::new(120);
            let mut pres_win = LatencyWindow::new(120);
            let mut fps_count = 0u32;
            let mut fps_tick = Instant::now();
            let mut last_fps: Option<u32> = None;
            let mut tel_tick = Instant::now();
            let mut logged_first = false;
            let mut logged_first_present = false;
            let mut last_err_log = Instant::now() - Duration::from_secs(10);
            let mut cur_w = 0u32;
            let mut cur_h = 0u32;

            loop {
                if stop_d.load(Ordering::Relaxed) {
                    break;
                }
                let (batch, closed) = queue_d.pop_wait(Duration::from_millis(200));
                last_q_depth.store(batch.len() as u32, Ordering::Relaxed);
                for pkt in batch {
                    if active_codec != Some(pkt.codec) {
                        match super::dec::GstVideoDecoder::open(pkt.codec) {
                            Ok(d) => {
                                crate::log_diag(&format!(
                                    "[rd-linux-viewer] decoder opened codec={} element={} hw={}",
                                    pkt.codec.as_str(),
                                    d.element_name(),
                                    d.hw_accel()
                                ));
                                decoder = Some(d);
                            }
                            Err(e) => {
                                let msg = format!(
                                    "[rd-linux-viewer] decoder open failed codec={}: {e}",
                                    pkt.codec.as_str()
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                                decoder = None;
                            }
                        }
                        active_codec = Some(pkt.codec);
                    }
                    let Some(dec) = decoder.as_mut() else {
                        continue;
                    };
                    let t0 = Instant::now();
                    match dec.decode(&pkt.data, pkt.pts_us) {
                        Ok(Some(frame)) => {
                            let dec_ms = t0.elapsed().as_secs_f64() * 1000.0;
                            dec_win.record(dec_ms);
                            cur_w = frame.width;
                            cur_h = frame.height;
                            if !logged_first {
                                logged_first = true;
                                let msg = format!(
                                    "[rd-linux-viewer] first frame decoded {}x{} codec={} element={} hw={} decode_ms={dec_ms:.1}",
                                    frame.width,
                                    frame.height,
                                    pkt.codec.as_str(),
                                    frame.element,
                                    frame.hw_accel
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                            let p0 = Instant::now();
                            super::gtk_ui::update_frame(frame.width, frame.height, frame.data);
                            let pres_ms = p0.elapsed().as_secs_f64() * 1000.0;
                            pres_win.record(pres_ms);
                            if !logged_first_present {
                                logged_first_present = true;
                                let msg = format!(
                                    "[rd-linux-viewer] first frame presented backend=gtk3-cairo {}x{} codec={} present_ms={pres_ms:.1}",
                                    cur_w,
                                    cur_h,
                                    pkt.codec.as_str()
                                );
                                crate::log_diag(&msg);
                                eprintln!("{msg}");
                            }
                            fps_count += 1;
                        }
                        Ok(None) => {}
                        Err(e) => {
                            if last_err_log.elapsed() >= Duration::from_secs(2) {
                                last_err_log = Instant::now();
                                let msg = format!("[rd-linux-viewer] gst decode error: {e}");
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
                if ready_d.load(Ordering::Acquire) && tel_tick.elapsed() >= Duration::from_millis(500)
                {
                    tel_tick = Instant::now();
                    let dec_p95 = dec_win.p95();
                    let pres_p95 = pres_win.p95();
                    let tel = TelemetryMsg {
                        rendered_fps: last_fps,
                        decode_queue: Some(last_q_depth.load(Ordering::Relaxed)),
                        dropped_by_backpressure: queue_d.dropped.load(Ordering::Relaxed),
                        decode_p95_ms: dec_p95,
                        present_wait_p95_ms: pres_p95,
                        hdr_presenting: false,
                    };
                    if let Ok(bytes) = serde_json::to_vec(&tel) {
                        let _ = ipc_tx_d.try_send((TAG_TELEMETRY, bytes));
                    }
                    let (codec, pfmt, rtt, br) = hud_meta_d.lock().unwrap().clone();
                    let fps_s = last_fps
                        .map(|f| format!("{f}fps"))
                        .unwrap_or_else(|| "—".into());
                    let rtt_s = rtt.map(|r| format!("{r}ms")).unwrap_or_else(|| "—".into());
                    let summary = format!("{codec} · {cur_w}×{cur_h} · {fps_s} · {rtt_s}");
                    let br_s = br
                        .map(|b| format!("{:.1} Mbps", b as f64 / 1_000_000.0))
                        .unwrap_or_else(|| "—".into());
                    let dp = dec_p95
                        .map(|v| format!("{v:.1}ms"))
                        .unwrap_or_else(|| "—".into());
                    let pp = pres_p95
                        .map(|v| format!("{v:.1}ms"))
                        .unwrap_or_else(|| "—".into());
                    let detail = format!(
                        "{codec} ({pfmt})  {cur_w}×{cur_h} @ {fps_s}\nRTT: {rtt_s}  码率: {br_s}\n解码P95: {dp}  呈像P95: {pp}\n丢帧: {}",
                        queue_d.dropped.load(Ordering::Relaxed)
                    );
                    super::gtk_ui::update_hud(Some(&summary), Some(&detail), None);
                }
                if closed {
                    break;
                }
            }
        })
        .ok();

    let tx_ready = ipc_tx.clone();
    let ready_flag = ready_sent.clone();
    let tx_move = ipc_tx.clone();
    let tx_rel = ipc_tx.clone();
    let tx_btn = ipc_tx.clone();
    let tx_whl = ipc_tx.clone();
    let tx_key = ipc_tx.clone();
    let tx_act = ipc_tx.clone();
    let tx_cls = ipc_tx.clone();
    let stop_cls = stop.clone();

    let cbs = super::gtk_ui::UiCallbacks {
        on_ready: Box::new(move || {
            let msg = ReadyMsg {
                ok: true,
                error: None,
                local_hdr: false,
                max_edr: 1.0,
            };
            if let Ok(bytes) = serde_json::to_vec(&msg) {
                let _ = tx_ready.try_send((TAG_READY, bytes));
                ready_flag.store(true, Ordering::Release);
            }
        }),
        on_mouse_move: Box::new(move |x, y| {
            let evs = vec![InputEvent::MouseMove { x, y }];
            if let Ok(b) = serde_json::to_vec(&evs) {
                let _ = tx_move.try_send((TAG_INPUT_EVENTS, b));
            }
        }),
        on_mouse_move_rel: Box::new(move |dx, dy| {
            let evs = vec![InputEvent::MouseMoveRel {
                dx: dx.round() as i32,
                dy: dy.round() as i32,
            }];
            if let Ok(b) = serde_json::to_vec(&evs) {
                let _ = tx_rel.try_send((TAG_INPUT_EVENTS, b));
            }
        }),
        on_mouse_button: Box::new(move |btn, down| {
            let button = match btn {
                0 => MouseButton::Left,
                1 => MouseButton::Right,
                2 => MouseButton::Middle,
                3 => MouseButton::Back,
                _ => MouseButton::Forward,
            };
            let evs = vec![InputEvent::MouseButton { button, down }];
            if let Ok(b) = serde_json::to_vec(&evs) {
                let _ = tx_btn.try_send((TAG_INPUT_EVENTS, b));
            }
        }),
        on_mouse_wheel: Box::new(move |dx, dy, smooth| {
            let ev = if smooth {
                InputEvent::WheelSmooth { dx, dy }
            } else {
                InputEvent::MouseWheel {
                    dx: dx.round() as i32,
                    dy: dy.round() as i32,
                }
            };
            if let Ok(b) = serde_json::to_vec(&vec![ev]) {
                let _ = tx_whl.try_send((TAG_INPUT_EVENTS, b));
            }
        }),
        on_key: Box::new(move |kc, down, state| {
            if down && kc == 55 && (state & GDK_CONTROL_MASK) != 0 && (state & GDK_MOD1_MASK) == 0 {
                if let Ok(b) = serde_json::to_vec(&json!({ "type": "clipboard_paste" })) {
                    let _ = tx_key.try_send((TAG_CONTROL_ACTION, b));
                }
                return;
            }
            if let Some(code) = linux_hw_keycode_to_dom_code(kc) {
                let evs = vec![InputEvent::Key {
                    code: code.to_string(),
                    down,
                }];
                if let Ok(b) = serde_json::to_vec(&evs) {
                    let _ = tx_key.try_send((TAG_INPUT_EVENTS, b));
                }
            }
        }),
        on_action: Box::new(move |val| {
            let t = val.get("type").and_then(Value::as_str).unwrap_or("");
            if t == "screenshot" {
                let dir = crate::viewer::download_dir().unwrap_or_else(std::env::temp_dir);
                let _ = std::fs::create_dir_all(&dir);
                let file = dir.join(format!("screenshot-{}.png", crate::session::now_epoch_ms()));
                let msg = match super::gtk_ui::save_latest_screenshot(&file) {
                    Ok(()) => format!("截图已保存：{}", file.display()),
                    Err(e) => format!("截图失败：{e}"),
                };
                super::gtk_ui::update_hud(None, None, Some(&msg));
                if let Ok(b) = serde_json::to_vec(&json!({ "type": "hint", "message": msg })) {
                    let _ = tx_act.try_send((TAG_CONTROL_ACTION, b));
                }
                return;
            }
            if let Ok(b) = serde_json::to_vec(&val) {
                let _ = tx_act.try_send((TAG_CONTROL_ACTION, b));
            }
        }),
        on_window_closed: Box::new(move || {
            stop_cls.store(true, Ordering::SeqCst);
            let _ = tx_cls.try_send((TAG_WINDOW_CLOSED, Vec::new()));
        }),
    };

    let rc = match super::gtk_ui::run_viewer_ui("MobiHop 远程桌面", 1280, 720, cbs) {
        Ok(()) => 0,
        Err(e) => {
            crate::log_diag(&format!("[rd-linux-viewer] ui init failed: {e}"));
            let msg = ReadyMsg {
                ok: false,
                error: Some(e),
                local_hdr: false,
                max_edr: 1.0,
            };
            if let Ok(bytes) = serde_json::to_vec(&msg) {
                let _ = ipc_tx.try_send((TAG_READY, bytes));
            }
            std::thread::sleep(Duration::from_millis(100));
            1
        }
    };

    stop.store(true, Ordering::SeqCst);
    queue.close();
    if let Some(t) = render_thread {
        let _ = t.join();
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_hw_keycode_maps_common_keys() {
        assert_eq!(linux_hw_keycode_to_dom_code(9), Some("Escape"));
        assert_eq!(linux_hw_keycode_to_dom_code(36), Some("Enter"));
        assert_eq!(linux_hw_keycode_to_dom_code(37), Some("ControlLeft"));
        assert_eq!(linux_hw_keycode_to_dom_code(38), Some("KeyA"));
        assert_eq!(linux_hw_keycode_to_dom_code(55), Some("KeyV"));
        assert_eq!(linux_hw_keycode_to_dom_code(65), Some("Space"));
        assert_eq!(linux_hw_keycode_to_dom_code(111), Some("ArrowUp"));
        assert_eq!(linux_hw_keycode_to_dom_code(116), Some("ArrowDown"));
        assert_eq!(linux_hw_keycode_to_dom_code(119), Some("Delete"));
        assert_eq!(linux_hw_keycode_to_dom_code(133), Some("MetaLeft"));
        assert_eq!(linux_hw_keycode_to_dom_code(0), None);
    }
}
