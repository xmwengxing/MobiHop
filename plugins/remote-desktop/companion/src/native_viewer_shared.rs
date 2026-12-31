//! 跨平台原生查看器共享类型与纯逻辑工具（无 OS 依赖，全平台可单测）。
//!
//! 统一 Windows（D3D11/MF）与 macOS（VideoToolbox/AVSampleBufferDisplayLayer）共用：
//! - `NativeViewerMetrics` / `FileListState` 会话状态快照；
//! - `HEVC_PROBE_IDR_ANNEXB` 静态 HEVC Main 样帧；
//! - `annexb_to_avcc_hvcc` Annex-B → AVCC/HVCC 长度前缀与参数集拆分；
//! - `ViewportMode` / `ViewportRect` / `plan_viewport` / `client_to_norm` 视口几何规划。

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::annexb;
use crate::audio::PlayerControl;
use crate::video::{CursorShapeUpdate, PixelFormat, VideoCodec};

/// 收件箱列表状态：(目录, [(文件名, 字节数)], 版本号)。
pub type FileListState = (String, Vec<(String, u64)>, u64);

/// 原生查看器向 `ViewerHandle` 汇报的实时统计与控制中心共享结构。
pub struct NativeViewerMetrics {
    pub rendered_fps: Mutex<Option<u32>>,
    pub decode_queue: Mutex<Option<u32>>,
    pub dropped_by_backpressure: AtomicU64,
    pub decode_p95_ms: Mutex<Option<f64>>,
    pub present_wait_p95_ms: Mutex<Option<f64>>,
    pub rtt_ms: Mutex<Option<u64>>,
    pub allow_control: AtomicBool,
    /// 本会话独立的播放音量/静音控制，跨窗口互不污染。
    pub audio_control: Arc<PlayerControl>,
    pub active_windows: AtomicU32,
    /// Host 上报的显示器列表 `(index, width, height)`（控制中心菜单切屏用）。
    pub displays: Mutex<Vec<(u32, u32, u32)>>,
    pub active_display: Mutex<Option<u32>>,
    /// Host 实际生效的画质预设名与像素格式。
    pub preset: Mutex<Option<String>>,
    /// 分辨率跟随模式：`Some("local")` / `Some("remote")` / `None`。
    pub resolution_mode: Mutex<Option<String>>,
    pub pixel_format: Mutex<Option<String>>,
    /// Host 实际生效的 HDR 状态与色彩空间。
    pub stream_hdr_active: AtomicBool,
    /// Host 当前活动显示器是否具备 HDR 能力。
    pub remote_display_hdr: AtomicBool,
    pub stream_color_space: Mutex<Option<String>>,
    /// 当前帧是否正以本地 HDR10/EDR 交换链呈现。
    pub hdr_presenting: AtomicBool,
    /// HUD 补全字段：目标帧率/码率/通道。
    pub target_fps: Mutex<Option<u32>>,
    pub bitrate_bps: Mutex<Option<u32>>,
    pub transport: Mutex<Option<String>>,
    /// 面板工具页状态：远端剪贴板文本+版本、收件箱列表+版本、上传续传回执、动作提示、音频/麦克风状态行。
    pub clipboard: Mutex<(String, u64)>,
    pub file_list: Mutex<FileListState>,
    /// 按 transfer_id 保存的上传续传回执，避免多文件并发上传互相覆盖。
    pub upload_ack: Mutex<std::collections::HashMap<String, u64>>,
    pub action_hint: Mutex<String>,
    pub audio_state_text: Mutex<String>,
    pub mic_state_text: Mutex<String>,
    /// 原生查看器本地发起的文件下载请求 `(transfer_id, name)`。
    pub download_requests: Mutex<Vec<(String, String)>>,
    /// 原生查看器本地发起的共享目录下载请求 `(transfer_id, rel_path)`。
    pub shared_dir_download_requests: Mutex<Vec<(String, String)>>,
    /// 远端剪贴板清单（延迟拉取）与受控共享目录列表。
    pub remote_clipboard_offer: Mutex<Option<crate::clipboard_offer::ClipboardOffer>>,
    pub shared_dirs: Mutex<Vec<crate::shared_dirs::SharedDirSummary>>,
    /// 本机剪贴板清单（复制时只发清单，粘贴时才上传真实内容）。
    pub local_clipboard_offer: Mutex<Option<Arc<crate::clipboard_offer::LocalClipboardOffer>>>,
    /// 当前 `local_clipboard_offer` 是否已完成上传并写入被控端系统剪贴板。
    pub local_clipboard_ready: AtomicBool,
    /// 原生窗口收到 Ctrl+V / Cmd+V 时递增，由会话泵读走并在上传完成后补发粘贴按键。
    pub clipboard_paste_seq: AtomicU64,
    /// 触发粘贴时使用的是 Meta(Cmd) 还是 Control 修饰键（供 macOS/Windows 差异补发）。
    pub clipboard_paste_meta: AtomicBool,
    /// 原生面板点击“拉取远端剪贴板”时递增，由会话泵发起延迟拉取。
    pub clipboard_pull_seq: AtomicU64,
    /// 窗口重新获焦时递增，通知会话泵立即重扫本机剪贴板（不强制重传远端暂存文件）。
    pub clipboard_rescan_seq: AtomicU64,
    /// 用户显式点击「推送剪贴板」按钮时递增，允许强制上传非远端来源的本地剪贴板。
    pub clipboard_push_seq: AtomicU64,
    /// 会话泵最近一次观察到的系统剪贴板变更序号。
    pub last_seen_clip_seq: AtomicU32,
    /// 主控端预探测的 4:4:4 与 P010 解码能力（供状态快照与控制中心菜单提示）。
    pub yuv444_decode_supported: AtomicBool,
    pub p010_decode_supported: AtomicBool,
}

/// 内置合成 HEVC Main 256×144 Annex-B 样帧（VPS+SPS+PPS+IDR，375 B）。
/// 用于在无 HEVC 硬件编码器的纯硬解主控端也能实测 D3D11 DXVA / VideoToolbox 真硬解闭环。
pub const HEVC_PROBE_IDR_ANNEXB: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0c, 0x01, 0xff, 0xff, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00,
    0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x3c, 0xac, 0x09, 0x00, 0x00, 0x00, 0x01, 0x42,
    0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00,
    0x3c, 0xa0, 0x08, 0x08, 0x0a, 0x1f, 0x13, 0x96, 0xb4, 0xa4, 0x25, 0x92, 0xe3, 0x01, 0x6a, 0x02,
    0x02, 0x02, 0x08, 0x00, 0x00, 0x03, 0x00, 0x08, 0x00, 0x00, 0x03, 0x00, 0xf0, 0x40, 0x00, 0x00,
    0x00, 0x01, 0x44, 0x01, 0xc0, 0xf7, 0xc0, 0xcc, 0x90, 0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xaf,
    0x0c, 0xe0, 0x2c, 0xdd, 0x37, 0xff, 0x78, 0x5e, 0x7f, 0x81, 0xe0, 0xb7, 0x80, 0x83, 0x65, 0x6b,
    0x36, 0x63, 0xff, 0xc1, 0xa6, 0xff, 0x56, 0x07, 0xb9, 0x59, 0x14, 0xf3, 0xb7, 0x68, 0x91, 0x8a,
    0x49, 0x0c, 0xbc, 0x1b, 0x96, 0x9f, 0x84, 0xa0, 0x42, 0xa9, 0xc1, 0x7b, 0xed, 0xfa, 0x9d, 0xfe,
    0x59, 0xdf, 0xfa, 0xff, 0xa9, 0x61, 0x81, 0x69, 0xbd, 0xf0, 0xf4, 0x2a, 0x4f, 0xaa, 0x0e, 0xa0,
    0x58, 0x6f, 0x68, 0xde, 0xaf, 0xcc, 0xab, 0x8f, 0x24, 0xa6, 0xeb, 0xcb, 0x1c, 0xa9, 0x41, 0x3a,
    0x9b, 0x73, 0x46, 0x0a, 0xf2, 0x22, 0xd8, 0x07, 0x75, 0xcf, 0x85, 0x42, 0x0f, 0xa3, 0x93, 0x32,
    0x70, 0x9b, 0xd9, 0x7d, 0x59, 0xe8, 0x1b, 0xe8, 0xb4, 0xb3, 0x83, 0x0f, 0x81, 0x35, 0x42, 0xc9,
    0x2e, 0xd3, 0x06, 0x3e, 0xb9, 0x76, 0x8c, 0x0f, 0x36, 0x41, 0x35, 0x5c, 0x80, 0x88, 0x79, 0x50,
    0x44, 0x7d, 0xe9, 0xf1, 0x95, 0xb1, 0x18, 0x95, 0xf7, 0xc1, 0x4b, 0xa4, 0xc3, 0xfc, 0x83, 0x3a,
    0xd0, 0x90, 0x6e, 0xdc, 0x68, 0x6e, 0x75, 0xd4, 0x8f, 0xdc, 0xbe, 0xa8, 0xa7, 0xe8, 0xfd, 0x5a,
    0xcd, 0xde, 0x82, 0x30, 0xa9, 0x34, 0xfe, 0x01, 0x0a, 0x17, 0x41, 0x8e, 0x5e, 0xaa, 0x92, 0x96,
    0xf9, 0x2a, 0x31, 0xd4, 0xa5, 0xbd, 0xa6, 0xd8, 0x44, 0x2d, 0x84, 0xcb, 0x9d, 0xc7, 0x47, 0x2d,
    0x9e, 0x78, 0x64, 0x85, 0x3c, 0xd7, 0x3e, 0x08, 0x18, 0x40, 0x24, 0xd7, 0xa2, 0x0a, 0x04, 0xd1,
    0xf5, 0xa8, 0xa7, 0xf4, 0x85, 0x8b, 0x81, 0x74, 0xca, 0xb4, 0x05, 0xc2, 0xbe, 0xb1, 0xa7, 0xee,
    0x56, 0xa7, 0xfa, 0x88, 0xaa, 0x18, 0xa6, 0x3a, 0xb7, 0xd3, 0xea, 0xa4, 0x31, 0x13, 0xb8, 0x4f,
    0x5a, 0xac, 0x04, 0x4b, 0x93, 0x25, 0x43, 0x3f, 0x54, 0x65, 0xff, 0x60, 0x00, 0x1d, 0x23, 0x18,
    0x95, 0x3d, 0xd3, 0xe1, 0x0f, 0x6e, 0x12, 0x00, 0x00, 0x03, 0x00, 0x01, 0xd3, 0x03, 0x01, 0x7e,
    0x6f, 0x16, 0x8f, 0x78, 0x00, 0xe3, 0x80,
];

/// 从 Annex-B 码流拆出的参数集与 AVCC/HVCC（4 字节大端长度前缀）载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvccFrame {
    /// H.264: `[SPS, PPS]`（可多条）；HEVC: `[VPS, SPS, PPS]`；AV1: 空。
    pub param_sets: Vec<Vec<u8>>,
    /// 4 字节大端长度前缀拼装的 VCL/SEI 样帧数据；AV1 时为原始 OBU 字节。
    pub sample_data: Vec<u8>,
    pub is_idr: bool,
}

/// 将 Annex-B 压缩帧转换为 VideoToolbox 所需的参数集 + AVCC/HVCC 载荷。
pub fn annexb_to_avcc_hvcc(codec: VideoCodec, annex_b: &[u8]) -> AvccFrame {
    if codec == VideoCodec::Av1 {
        let info = annexb::inspect_for_codec(codec, annex_b);
        return AvccFrame {
            param_sets: Vec::new(),
            sample_data: annex_b.to_vec(),
            is_idr: info.has_idr,
        };
    }
    let mut param_sets = Vec::new();
    let mut sample_data = Vec::with_capacity(annex_b.len() + 16);
    let mut is_idr = false;
    for range in annexb::nal_units(annex_b) {
        let nal = &annex_b[range];
        if nal.is_empty() {
            continue;
        }
        match codec {
            VideoCodec::H264 => {
                let nal_type = nal[0] & 0x1f;
                match nal_type {
                    7 | 8 => param_sets.push(nal.to_vec()),
                    9 => {} // 忽略 AUD
                    5 => {
                        is_idr = true;
                        push_len_prefixed(&mut sample_data, nal);
                    }
                    _ => push_len_prefixed(&mut sample_data, nal),
                }
            }
            VideoCodec::Hevc => {
                let nal_type = (nal[0] >> 1) & 0x3f;
                match nal_type {
                    32..=34 => param_sets.push(nal.to_vec()),
                    35 => {} // 忽略 AUD
                    19..=21 => {
                        is_idr = true;
                        push_len_prefixed(&mut sample_data, nal);
                    }
                    _ => push_len_prefixed(&mut sample_data, nal),
                }
            }
            VideoCodec::Av1 => unreachable!(),
        }
    }
    AvccFrame {
        param_sets,
        sample_data,
        is_idr,
    }
}

#[inline]
fn push_len_prefixed(out: &mut Vec<u8>, nal: &[u8]) {
    let len = u32::try_from(nal.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&nal[..len as usize]);
}

/// 视口缩放模式（与 Windows/网页查看器语义一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ViewportMode {
    /// 完整显示，等比缩放并留黑边。
    #[default]
    Fit,
    /// 等比铺满，裁剪溢出边缘。
    Fill,
    /// 1:1 原始像素尺寸。
    Actual,
}

impl ViewportMode {
    pub fn as_u32(self) -> u32 {
        match self {
            Self::Fit => 0,
            Self::Fill => 1,
            Self::Actual => 2,
        }
    }

    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Fill,
            2 => Self::Actual,
            _ => Self::Fit,
        }
    }
}

/// 左上角原点的矩形区域（逻辑点或像素）。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewportRect {
    pub left: f64,
    pub top: f64,
    pub width: f64,
    pub height: f64,
}

/// 规划视频内容在客户区中的绘制矩形 `dst` 与源裁剪矩形 `src`（像素）。
#[allow(clippy::too_many_arguments)]
pub fn plan_viewport(
    area_w: f64,
    area_h: f64,
    video_w: f64,
    video_h: f64,
    mode: ViewportMode,
    zoom_pct: u32,
    pan_x: f64,
    pan_y: f64,
) -> (ViewportRect, ViewportRect) {
    let aw = area_w.max(1.0);
    let ah = area_h.max(1.0);
    let vw = video_w.max(1.0);
    let vh = video_h.max(1.0);
    let zoom = (zoom_pct.clamp(100, 200) as f64) / 100.0;
    let pan_x = pan_x.clamp(0.0, 1.0);
    let pan_y = pan_y.clamp(0.0, 1.0);

    let (draw_w, draw_h) = match mode {
        ViewportMode::Fit => {
            let s = (aw / vw).min(ah / vh) * zoom;
            (vw * s, vh * s)
        }
        ViewportMode::Fill => {
            let s = (aw / vw).max(ah / vh) * zoom;
            (vw * s, vh * s)
        }
        ViewportMode::Actual => (vw * zoom, vh * zoom),
    };

    let (dst_left, dst_w, src_x, src_w) = if draw_w <= aw {
        ((aw - draw_w) * 0.5, draw_w, 0.0, vw)
    } else {
        let vis_frac = (aw / draw_w).clamp(0.0, 1.0);
        let sw = vw * vis_frac;
        let sx = (vw - sw) * pan_x;
        (0.0, aw, sx, sw)
    };
    let (dst_top, dst_h, src_y, src_h) = if draw_h <= ah {
        ((ah - draw_h) * 0.5, draw_h, 0.0, vh)
    } else {
        let vis_frac = (ah / draw_h).clamp(0.0, 1.0);
        let sh = vh * vis_frac;
        let sy = (vh - sh) * pan_y;
        (0.0, ah, sy, sh)
    };

    (
        ViewportRect {
            left: dst_left,
            top: dst_top,
            width: dst_w,
            height: dst_h,
        },
        ViewportRect {
            left: src_x,
            top: src_y,
            width: src_w,
            height: src_h,
        },
    )
}

// ---------------------------------------------------------------------------
// Unix Domain Socket IPC Protocol (shared by macOS & Linux isolated viewers)
// ---------------------------------------------------------------------------

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_INFLIGHT_FRAMES: usize = 16;

pub const TAG_VIDEO_FRAME: u8 = 1;
pub const TAG_CURSOR_SHAPE: u8 = 2;
pub const TAG_STATE_SNAPSHOT: u8 = 3;
pub const TAG_STOP: u8 = 4;

pub const TAG_READY: u8 = 10;
pub const TAG_INPUT_EVENTS: u8 = 11;
pub const TAG_CONTROL_ACTION: u8 = 12;
pub const TAG_TELEMETRY: u8 = 13;
pub const TAG_WINDOW_CLOSED: u8 = 14;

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

pub fn color_space_code(s: &str) -> u8 {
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
pub struct ReadyMsg {
    pub ok: bool,
    pub error: Option<String>,
    pub local_hdr: bool,
    pub max_edr: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryMsg {
    pub rendered_fps: Option<u32>,
    pub decode_queue: Option<u32>,
    pub dropped_by_backpressure: u64,
    pub decode_p95_ms: Option<f64>,
    pub present_wait_p95_ms: Option<f64>,
    pub hdr_presenting: bool,
}

/// 将客户区左上角原点坐标映射为被控端归一化坐标 `[0.0, 1.0]`。
#[allow(clippy::too_many_arguments)]
pub fn client_to_norm(
    x: f64,
    y: f64,
    area_w: f64,
    area_h: f64,
    dst: ViewportRect,
    src: ViewportRect,
    video_w: f64,
    video_h: f64,
) -> Option<(f64, f64)> {
    if area_w <= 0.0 || area_h <= 0.0 || dst.width <= 0.0 || dst.height <= 0.0 {
        return None;
    }
    let vw = video_w.max(1.0);
    let vh = video_h.max(1.0);
    let u = ((x - dst.left) / dst.width).clamp(0.0, 1.0);
    let v = ((y - dst.top) / dst.height).clamp(0.0, 1.0);
    let nx = ((src.left + u * src.width) / vw).clamp(0.0, 1.0);
    let ny = ((src.top + v * src.height) / vh).clamp(0.0, 1.0);
    Some((nx, ny))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_hevc_probe_idr_extracts_vps_sps_pps_and_idr() {
        let avcc = annexb_to_avcc_hvcc(VideoCodec::Hevc, HEVC_PROBE_IDR_ANNEXB);
        assert!(avcc.is_idr);
        assert_eq!(avcc.param_sets.len(), 3);
        let ps_types: Vec<u8> = avcc.param_sets.iter().map(|p| (p[0] >> 1) & 0x3f).collect();
        assert_eq!(ps_types, vec![32, 33, 34]);
        assert!(avcc.sample_data.len() > 4);
        let nal_len = u32::from_be_bytes(avcc.sample_data[0..4].try_into().unwrap()) as usize;
        assert_eq!(nal_len + 4, avcc.sample_data.len());
        assert_eq!((avcc.sample_data[4] >> 1) & 0x3f, 19);
    }

    #[test]
    fn h264_annexb_converts_to_avcc_and_strips_aud() {
        let stream: Vec<u8> = [
            &[0, 0, 0, 1, 0x09, 0x10][..],             // AUD (dropped)
            &[0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1f][..], // SPS
            &[0, 0, 0, 1, 0x68, 0xee, 0x3c][..],       // PPS
            &[0, 0, 1, 0x65, 0x88, 0x84, 0x21][..],    // IDR (3-byte start code)
        ]
        .concat();
        let out = annexb_to_avcc_hvcc(VideoCodec::H264, &stream);
        assert!(out.is_idr);
        assert_eq!(
            out.param_sets,
            vec![vec![0x67, 0x64, 0x00, 0x1f], vec![0x68, 0xee, 0x3c]]
        );
        assert_eq!(out.sample_data, vec![0, 0, 0, 4, 0x65, 0x88, 0x84, 0x21]);
    }

    #[test]
    fn av1_passes_through_without_param_sets() {
        let raw = vec![0x12, 0x00, 0x0a, 0x0b];
        let out = annexb_to_avcc_hvcc(VideoCodec::Av1, &raw);
        assert!(out.param_sets.is_empty());
        assert_eq!(out.sample_data, raw);
    }

    #[test]
    fn viewport_fit_fill_and_zoom_mapping() {
        // 16:9 video in wider 2000x1000 area -> letterboxed horizontally.
        let (dst, src) = plan_viewport(
            2000.0,
            1000.0,
            1920.0,
            1080.0,
            ViewportMode::Fit,
            100,
            0.5,
            0.5,
        );
        assert!((dst.height - 1000.0).abs() < 0.01);
        assert!((dst.left - (2000.0 - dst.width) * 0.5).abs() < 0.01);
        assert!((src.width - 1920.0).abs() < 0.01);

        let center =
            client_to_norm(1000.0, 500.0, 2000.0, 1000.0, dst, src, 1920.0, 1080.0).unwrap();
        assert!((center.0 - 0.5).abs() < 0.001);
        assert!((center.1 - 0.5).abs() < 0.001);

        // 200% zoom pans to right edge when pan_x = 1.0.
        let (dst_z, src_z) = plan_viewport(
            1920.0,
            1080.0,
            1920.0,
            1080.0,
            ViewportMode::Fit,
            200,
            1.0,
            0.0,
        );
        assert!((dst_z.width - 1920.0).abs() < 0.01);
        assert!((src_z.left - 960.0).abs() < 0.01);
        assert!((src_z.top - 0.0).abs() < 0.01);
        let right =
            client_to_norm(1920.0, 0.0, 1920.0, 1080.0, dst_z, src_z, 1920.0, 1080.0).unwrap();
        assert!((right.0 - 1.0).abs() < 0.001);
        assert!((right.1 - 0.0).abs() < 0.001);

        // Fill mode crops vertically when area is wider than video.
        let (dst_f, src_f) = plan_viewport(
            2000.0,
            1000.0,
            1920.0,
            1080.0,
            ViewportMode::Fill,
            100,
            0.5,
            0.5,
        );
        assert!((dst_f.width - 2000.0).abs() < 0.01);
        assert!(src_f.height < 1080.0);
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
