//! Linux H.264 编码器：按需调用系统已安装的 GStreamer 管线（VA-API 硬件优先 → OpenH264 → x264）。
//!
//! 遵守 ADR-005 与 `许可证白名单`：
//! - 不静态链接 GPL/LGPL 编码库，也不在插件包中携带任何编解码器二进制；
//! - 运行时通过 `gst-inspect-1.0` 探测宿主机已有插件；缺失时返回可行动的 `EncodeError::NoEncoder`。

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::annexb;
use crate::video::{
    EncodeError, EncodedFrame, Encoder, EncoderConfig, EncoderKind, EncoderPreference, PixelFormat,
};

#[derive(Debug, Clone)]
pub struct LinuxEncoderInfo {
    pub element: &'static str,
    pub kind: EncoderKind,
    pub name: &'static str,
}

const CANDIDATES: &[LinuxEncoderInfo] = &[
    LinuxEncoderInfo {
        element: "vah264enc",
        kind: EncoderKind::Hardware,
        name: "GStreamer VA-API H.264 (vah264enc)",
    },
    LinuxEncoderInfo {
        element: "vaapih264enc",
        kind: EncoderKind::Hardware,
        name: "GStreamer VA-API H.264 (vaapih264enc)",
    },
    LinuxEncoderInfo {
        element: "nvh264enc",
        kind: EncoderKind::Hardware,
        name: "GStreamer NVENC H.264 (nvh264enc)",
    },
    LinuxEncoderInfo {
        element: "openh264enc",
        kind: EncoderKind::Software,
        name: "GStreamer OpenH264 (openh264enc)",
    },
    LinuxEncoderInfo {
        element: "x264enc",
        kind: EncoderKind::Software,
        name: "GStreamer x264 (x264enc)",
    },
];

/// 探测系统 GStreamer 中可用的 H.264 编码元素。
pub fn enumerate_encoders() -> Vec<LinuxEncoderInfo> {
    let mut found = Vec::new();
    for cand in CANDIDATES {
        let ok = Command::new("gst-inspect-1.0")
            .arg(cand.element)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            found.push(cand.clone());
        }
    }
    found
}

/// Phase D：仅执行轻量启动探测，把「启动探测 / 会话实测 / 缺失说明」显式分开，不伪造软编。
pub fn probe_encoder_report() -> crate::video::EncoderProbeReport {
    let candidates = enumerate_encoders()
        .into_iter()
        .map(|info| crate::video::EncoderProbeCandidate {
            name: info.name.to_string(),
            codec: "h264".into(),
            kind: info.kind,
            startup_detected: true,
        })
        .collect();
    crate::video::EncoderProbeReport::from_startup_candidates("linux", candidates)
}

pub fn open_encoder(config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> {
    config.validate()?;
    let available = enumerate_encoders();
    let preferred = |c: &&LinuxEncoderInfo| match config.preference {
        EncoderPreference::Auto => true,
        EncoderPreference::Hardware => c.kind == EncoderKind::Hardware,
        EncoderPreference::Software => c.kind == EncoderKind::Software,
    };
    let candidates: Vec<LinuxEncoderInfo> = available.iter().filter(preferred).cloned().collect();
    if candidates.is_empty() {
        return Err(EncodeError::NoEncoder(
            crate::video::EncoderProbeReport::linux_missing_h264_hint(),
        ));
    }
    // RD17：`i444` / `high-4:4:4` 组合不被该元素支持时 gst-launch 会立刻退出；
    // 写一帧空白数据即可探知。更进一步：元素「接受」4:4:4 不等于码流真是 4:4:4
    // （x264 在 profile 不受支持时会静默降级），所以必须回读 SPS 才算数。
    //
    // 申请 4:4:4 时按候选顺序挑**第一个真正产出色度 3 的元素**：实测 Ubuntu
    // 上 `vaapih264enc`/`nvh264enc` 都可能被 `gst-inspect` 报告存在却不接受 Y444，
    // 只在第一个候选上试会让「有 x264 可用却退回 4:2:0」。全部失败才回落 4:2:0
    // （不静默错配缓冲）。
    // Phase 4：Linux 的 HDR 源走 Windows 探测、X11 采集恒 8 位，故 P010 在 Linux 上
    // 由流水线 expand 到 P010 缓冲后送入；这里同样以 SPS 真实 profile 回读为准，
    // 不冒充 10 位。命中 High10 才返回真 P010，否则按 NV12 缓冲继续（绝不静默错配）。
    if config.pixel_format == PixelFormat::P010 {
        for cand in &candidates {
            let Ok(mut probe) = GstEncoder::spawn(cand.clone(), *config) else {
                continue;
            };
            let blank = vec![16u8; PixelFormat::P010.frame_len(config.width, config.height)];
            let ok = probe.encode(&blank, 0).is_ok() && {
                probe.drain_parameter_sets();
                probe.probe_parameter_sets(Duration::from_millis(200));
                matches!(probe.sps_profile(), Some(110))
            };
            if ok {
                return Ok(Box::new(probe));
            }
        }
        let fallback = EncoderConfig {
            pixel_format: PixelFormat::Nv12,
            ..*config
        };
        return Ok(Box::new(GstEncoder::spawn(
            candidates[0].clone(),
            fallback,
        )?));
    }
    if config.pixel_format == PixelFormat::Yuv444 {
        for cand in &candidates {
            let Ok(mut probe) = GstEncoder::spawn(cand.clone(), *config) else {
                continue;
            };
            let blank = vec![16u8; PixelFormat::Yuv444.frame_len(config.width, config.height)];
            let ok = probe.encode(&blank, 0).is_ok() && {
                probe.drain_parameter_sets();
                matches!(probe.sps_444(), Some(true))
            };
            if ok {
                return Ok(Box::new(probe));
            }
        }
        let fallback = EncoderConfig {
            pixel_format: PixelFormat::Nv12,
            ..*config
        };
        return Ok(Box::new(GstEncoder::spawn(
            candidates[0].clone(),
            fallback,
        )?));
    }
    Ok(Box::new(GstEncoder::spawn(candidates[0].clone(), *config)?))
}
/// 探测某元素在给定配置下真实写出的 `(profile_idc, chroma_format_idc)`（失败返回 `None`）。
pub fn probe_sps_format(info: &LinuxEncoderInfo, config: &EncoderConfig) -> Option<(u8, u32)> {
    let cfg = EncoderConfig {
        pixel_format: PixelFormat::Yuv444,
        ..*config
    };
    let mut probe = GstEncoder::spawn(info.clone(), cfg).ok()?;
    let blank = vec![16u8; PixelFormat::Yuv444.frame_len(cfg.width, cfg.height)];
    probe.encode(&blank, 0).ok()?;
    probe.drain_parameter_sets();
    probe.await_sps(Duration::from_millis(500));
    probe.parameter_sets().and_then(annexb::sps_facts)
}

struct GstEncoder {
    info: LinuxEncoderInfo,
    config: EncoderConfig,
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<EncodedFrame>,
    reader: Option<JoinHandle<()>>,
    frame_duration: i64,
    out_index: i64,
    /// RD17：见过的第一个 SPS NAL（用于回读编码器真实 profile）。
    sps: Option<Vec<u8>>,
    /// RD17：见过的第一个 PPS NAL（关键帧补参数集用）。
    pps: Option<Vec<u8>>,
    /// reader 线程交付 SPS 的通道（第一次拿到后置空）。
    sps_rx: Option<Receiver<Vec<u8>>>,
    /// reader 线程交付 PPS 的通道（P1-21：关键帧补参数集用）。
    pps_rx: Option<Receiver<Vec<u8>>>,
}

impl GstEncoder {
    /// 拉取当前已产出的码流（不写入新帧），顺便记录第一份 SPS。
    pub fn drain_parameter_sets(&mut self) {
        while let Ok(frame) = self.rx.try_recv() {
            self.note_sps(&frame.data);
        }
        self.poll_sps();
    }

    /// 关键帧必须自带参数集：GStreamer 的 AU 切分会把起头的 SPS/PPS 切到**上一帧之后**，
    /// 于是 IDR 单独发出去下游解不了（首帧尤其明显）。
    fn with_parameter_sets(&self, mut f: EncodedFrame) -> EncodedFrame {
        if !f.keyframe || self.sps.is_none() {
            return f;
        }
        let info = annexb::inspect(&f.data);
        if info.has_sps && info.has_pps {
            return f;
        }
        let Some(sps) = self.sps.as_deref() else {
            return f;
        };
        let Some(pps) = self.pps.as_deref() else {
            return f;
        };
        f.data = annexb::prepend_parameter_sets(sps, pps, &f.data);
        f
    }

    /// 从一帧码流里记住第一个 SPS NAL。
    fn note_sps(&mut self, data: &[u8]) {
        if self.sps.is_some() && self.pps.is_some() {
            return;
        }
        for range in annexb::nal_units(data) {
            let nal = &data[range];
            match annexb::nal_type(nal) {
                Some(annexb::NAL_SPS) if self.sps.is_none() => self.sps = Some(nal.to_vec()),
                Some(annexb::NAL_PPS) if self.pps.is_none() => self.pps = Some(nal.to_vec()),
                _ => continue,
            }
            if self.sps.is_some() && self.pps.is_some() {
                return;
            }
        }
    }

    /// 已产出的 SPS（未产出前为 `None`）。
    pub fn parameter_sets(&self) -> Option<&[u8]> {
        self.sps.as_deref()
    }

    /// 编码器真实写出的是否为 4:4:4；未知一律返回 `None`（不假装成功）。
    pub fn sps_444(&self) -> Option<bool> {
        self.sps_chroma_format().map(|c| c == 3)
    }

    /// Phase 4：编码器真实写出的 SPS `profile_idc`（110 = High10）；未知返回 `None`。
    pub fn sps_profile(&self) -> Option<u8> {
        self.sps
            .as_deref()
            .and_then(annexb::sps_facts)
            .map(|(p, _)| p)
    }

    /// Phase 4：等一小会儿收 SPS（与 `await_sps` 同义，命名区分用途）。
    pub fn probe_parameter_sets(&mut self, timeout: Duration) {
        self.await_sps(timeout);
    }

    /// 再等一小会儿，看 reader 线程是否已经把 SPS 送上来（首帧可能还没凑齐一个完整 AU）。
    fn await_sps(&mut self, timeout: Duration) {
        if self.sps.is_some() {
            return;
        }
        if let Some(rx) = self.sps_rx.as_ref() {
            if let Ok(sps) = rx.recv_timeout(timeout) {
                self.sps = Some(sps);
            }
        }
        self.sps_rx = None;
    }

    fn spawn(info: LinuxEncoderInfo, config: EncoderConfig) -> Result<Self, EncodeError> {
        let kbps = (config.bitrate_bps / 1000).max(100);
        // RD17：4:4:4 用 `format=Y444` + `profile=high-4:4:4`。元素不支持时下游 `h264parse`
        // 协商失败会让 gst-launch 退出（reader 线程立刻 EOF），首帧写入即报错，
        // 流水线据此回落 4:2:0 重建编码器。
        //
        // 注意是 GStreamer 的 `Y444`（平面 4:4:4），不是 `I444`（那是 U/V 交换的分量顺序，
        // x264enc 的 sink caps 里根本没有它，写了会让 gst-launch 直接退出）。
        // `profile` 只有 openh264enc 认；x264enc 没有这个属性，传了同样会启动失败，
        // 它按输入 caps 自动选 profile（Y444 输入 → `High 4:4:4 Predictive`，实测 SPS `67 f4`）。
        // rawvideoparse 只认小写 GstVideoFormat（`y444` / `nv12`），喂 `Y444` 会直接报
        // "无法设置属性 format"。4:4:4 的 caps 名才是大写 `Y444`，所以拆成两步：
        // 解析用小写，再让 videoconvert 转到大写 caps（x264enc 的 sink caps 只收大写）。
        // 输入永远按 nv12 喂（采集侧本来就产出 nv12 长度之外的 4:4:4 时也要先转）。
        // 4:4:4 由 videoconvert 之后的大写 caps 完成：rawvideoparse 只认小写 GstVideoFormat
        // 且对 y444 的帧长计算有偏差（实测 "No valid frames found"），所以解析阶段固定 nv12，
        // 4:4:4 只在 sink caps 上要求——x264enc 的 sink caps 里就有 Y444。
        let sink_caps = match config.pixel_format {
            PixelFormat::Yuv444 => Some(format!(
                "video/x-raw,format=Y444,width={},height={},framerate={}/1",
                config.width, config.height, config.fps
            )),
            // Phase 4：P010 由 x264 的 10 位档承接（format=P010 + high-10-4:2:0），
            // 硬件元素多半不收，协商失败在 open 时三级回落 NV12 处理（见上 open_encoder）。
            PixelFormat::P010 => Some(format!(
                "video/x-raw,format=P010_10LE,width={},height={},framerate={}/1",
                config.width, config.height, config.fps
            )),
            PixelFormat::Nv12 => None,
        };
        let profile = match config.pixel_format {
            PixelFormat::Yuv444 => Some("high-4:4:4"),
            PixelFormat::P010 => Some("high-10-4:2:0"),
            PixelFormat::Nv12 => None,
        };
        // Phase 4：P010 解析格式需与缓冲长度对齐（rawvideoparse format=p010，每采样 2 字节）；
        // 其余格式沿用 nv12 解析（换算后的帧长由调用方按 config 决定）。
        let parse_fmt = match config.pixel_format {
            PixelFormat::P010 => "p010-10le",
            PixelFormat::Yuv444 => "y444",
            PixelFormat::Nv12 => "nv12",
        };
        // 显式传紧致 plane-strides / plane-offsets / frame-size：
        // GStreamer rawvideoparse 默认把宽度按 4 字节对齐（例如 1898 → 1900），
        // 而采集侧输出紧致平面缓冲（NV12/Y444/P010 无行尾 padding），
        // 宽度非 4 的倍数时会导致逐行斜向错位和逐帧晃动。
        let mut args: Vec<String> = vec![
            "-q".into(),
            "fdsrc".into(),
            "fd=0".into(),
            "!".into(),
            "rawvideoparse".into(),
            format!("format={parse_fmt}"),
            format!("width={}", config.width),
            format!("height={}", config.height),
            format!("framerate={}/1", config.fps),
        ];
        args.extend(rawvideoparse_layout_args(
            config.pixel_format,
            config.width,
            config.height,
        ));
        args.extend(["!".into(), "videoconvert".into(), "!".into()]);
        if let Some(caps) = &sink_caps {
            args.push(caps.clone());
            args.push("!".into());
        }
        args.push(info.element.into());
        match info.element {
            "openh264enc" => {
                args.push(format!("bitrate={}", config.bitrate_bps));
                args.push(format!("gop-size={}", config.gop));
                args.push("complexity=low".into());
                args.push("rate-control=bitrate".into());
            }
            "x264enc" => {
                args.push("tune=zerolatency".into());
                args.push("speed-preset=ultrafast".into());
                args.push(format!("bitrate={kbps}"));
                args.push(format!("key-int-max={}", config.gop));
                args.push("bframes=0".into());
            }
            "vah264enc" | "vaapih264enc" => {
                args.push(format!("bitrate={kbps}"));
                args.push(format!("keyframe-period={}", config.gop));
            }
            "nvh264enc" => {
                args.push(format!("bitrate={kbps}"));
                args.push(format!("gop-size={}", config.gop));
                args.push("preset=low-latency-hp".into());
            }
            _ => {}
        }
        // `profile` 属性只有 openh264enc 有；x264enc / VA-API / NVENC 传了会让 gst-launch 退出。
        if let Some(p) = profile {
            if info.element == "openh264enc" {
                args.push(format!("profile={p}"));
            }
        }
        args.extend([
            "!".into(),
            "h264parse".into(),
            "config-interval=-1".into(),
            "!".into(),
            "video/x-h264,stream-format=byte-stream,alignment=au".into(),
            "!".into(),
            "fdsink".into(),
            "fd=1".into(),
        ]);

        let mut child = Command::new("gst-launch-1.0")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| EncodeError::Os(format!("spawn gst-launch-1.0: {e}")))?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| EncodeError::Os("gst stdin unavailable".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| EncodeError::Os("gst stdout unavailable".into()))?;

        let (tx, rx) = mpsc::channel::<EncodedFrame>();
        // RD17：参数集（SPS/PPS）通常随 IDR 的 AU 一起搬走，而切分器会把起头的 SPS/PPS
        // 留进下一个 AU，导致首帧根本没有 SPS。这里另开一路：reader 线程把见到的第一个
        // SPS 直接交付，回读 profile 不再依赖“哪一帧刚好带着它”。
        let (sps_tx, sps_rx) = mpsc::channel::<Vec<u8>>();
        let (pps_tx, pps_rx) = mpsc::channel::<Vec<u8>>();
        let frame_duration = 10_000_000 / config.fps as i64;
        let reader = std::thread::Builder::new()
            .name("mrd-gst-read".into())
            .spawn(move || {
                let mut acc: Vec<u8> = Vec::with_capacity(64 * 1024);
                let mut buf = [0u8; 16 * 1024];
                let mut seq = 0i64;
                let mut sps_seen = false;
                let mut pps_seen = false;
                // 只扫描「本次新到的字节」找 SPS：旧字节里没找到的，留着不算数。
                let mut scanned = 0usize;
                loop {
                    match stdout.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            acc.extend_from_slice(&buf[..n]);
                            if !sps_seen || !pps_seen {
                                // 从上一轮扫描位置回退 4 字节（起始码最长 4B，可能跨块）。
                                let from = scanned.saturating_sub(4);
                                let window: Vec<u8> = acc[from..].to_vec();
                                if !sps_seen {
                                    if let Some(sps) = find_sps(&window) {
                                        sps_seen = true;
                                        let _ = sps_tx.send(sps);
                                    }
                                }
                                if !pps_seen {
                                    if let Some(pps) = find_nal(&window, annexb::NAL_PPS) {
                                        pps_seen = true;
                                        let _ = pps_tx.send(pps);
                                    }
                                }
                                scanned = acc.len();
                            }
                            for au in drain_complete_aus(&mut acc) {
                                let info = annexb::inspect(&au);
                                if info.slices == 0 {
                                    continue;
                                }
                                let frame = EncodedFrame {
                                    data: au,
                                    keyframe: info.has_idr,
                                    pts_100ns: seq * frame_duration,
                                };
                                seq += 1;
                                if tx.send(frame).is_err() {
                                    return;
                                }
                            }
                            // P1-21：drain 会消费 acc 前缀，扫描游标必须回落到消费后的长度，
                            // 否则下一块 `acc[from..]` 会越界 panic。
                            if !sps_seen || !pps_seen {
                                scanned = acc.len();
                            }
                        }
                    }
                }
                if !acc.is_empty() {
                    let info = annexb::inspect(&acc);
                    if info.slices > 0 {
                        let _ = tx.send(EncodedFrame {
                            data: acc,
                            keyframe: info.has_idr,
                            pts_100ns: seq * frame_duration,
                        });
                    }
                }
            })
            .map_err(|e| EncodeError::Os(format!("spawn gst reader: {e}")))?;

        Ok(Self {
            info,
            config,
            child,
            stdin: Some(stdin),
            rx,
            reader: Some(reader),
            frame_duration,
            out_index: 0,
            sps: None,
            pps: None,
            sps_rx: Some(sps_rx),
            pps_rx: Some(pps_rx),
        })
    }

    /// 收 reader 线程交付的第一个 SPS（非阻塞）。
    fn poll_sps(&mut self) {
        if self.sps.is_some() && self.pps.is_some() {
            return;
        }
        if let Some(rx) = self.sps_rx.as_ref() {
            if let Ok(sps) = rx.try_recv() {
                self.sps = Some(sps);
            }
        }
        if let Some(rx) = self.pps_rx.as_ref() {
            if let Ok(pps) = rx.try_recv() {
                self.pps = Some(pps);
            }
        }
    }
}

/// 找出窗口里第一个**完整**的 SPS NAL（返回不含起始码的 NAL 字节）。
///
/// 最后一个 NAL 的长度未知（可能只到一半），一律跳过；只有后面还跟着下一个
/// 起始码时，它才算收全了。没有下一个起始码 = 等下一批字节再来。
fn find_nal(data: &[u8], wanted: u8) -> Option<Vec<u8>> {
    let ranges = annexb::nal_units(data);
    for range in ranges.iter().take(ranges.len().saturating_sub(1)) {
        let nal = &data[range.clone()];
        if annexb::nal_type(nal) != Some(wanted) {
            continue;
        }
        return Some(nal.to_vec());
    }
    None
}

fn find_sps(data: &[u8]) -> Option<Vec<u8>> {
    let ranges = annexb::nal_units(data);
    for range in ranges.iter().take(ranges.len().saturating_sub(1)) {
        let nal = &data[range.clone()];
        if annexb::nal_type(nal) != Some(annexb::NAL_SPS) {
            continue;
        }
        // 只有能完整解析出 profile / chroma 的 SPS 才算数，截断的半截一律丢弃。
        if annexb::sps_facts(nal).is_some() {
            return Some(nal.to_vec());
        }
    }
    None
}

/// 从连续的 Annex-B 字节流里切出已完整的 Access Unit（当检测到下一帧的 SPS/slice 起始码时发射上一帧）。
fn drain_complete_aus(acc: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let units = annexb::nal_units(acc);
    if units.len() < 2 {
        return Vec::new();
    }
    let mut cuts = Vec::new();
    let mut seen_slice = false;
    for r in &units {
        let Some(ty) = annexb::nal_type(&acc[r.clone()]) else {
            continue;
        };
        let is_boundary = matches!(ty, annexb::NAL_SPS | annexb::NAL_IDR | annexb::NAL_SLICE);
        if seen_slice && is_boundary {
            // 回退到该 NAL 的 3B/4B 起始码位置
            let start = if r.start >= 4 && acc[r.start - 4..r.start] == [0, 0, 0, 1] {
                r.start - 4
            } else {
                r.start.saturating_sub(3)
            };
            cuts.push(start);
            seen_slice = matches!(ty, annexb::NAL_IDR | annexb::NAL_SLICE);
        } else if matches!(ty, annexb::NAL_IDR | annexb::NAL_SLICE) {
            seen_slice = true;
        }
    }
    if cuts.is_empty() {
        return Vec::new();
    }
    let mut frames = Vec::with_capacity(cuts.len());
    let mut prev = 0usize;
    for cut in cuts {
        if cut > prev {
            frames.push(acc[prev..cut].to_vec());
            prev = cut;
        }
    }
    acc.drain(..prev);
    frames
}

impl Encoder for GstEncoder {
    fn kind(&self) -> EncoderKind {
        self.info.kind
    }

    fn name(&self) -> &str {
        self.info.name
    }

    fn pixel_format(&self) -> PixelFormat {
        self.config.pixel_format
    }

    /// 回读已产出码流里的 SPS（gst 侧参数集由元素实时写出）。
    fn sps_profile(&self) -> Option<u8> {
        self.sps.as_deref().and_then(annexb::sps_facts).map(|f| f.0)
    }

    fn sps_chroma_format(&self) -> Option<u32> {
        self.sps.as_deref().and_then(annexb::sps_facts).map(|f| f.1)
    }

    fn encode(&mut self, nv12: &[u8], _pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        let expected = self
            .config
            .pixel_format
            .frame_len(self.config.width, self.config.height);
        if nv12.len() != expected {
            return Err(EncodeError::InvalidConfig(format!(
                "{} buffer is {} bytes, expected {expected}",
                self.config.pixel_format.as_str(),
                nv12.len()
            )));
        }
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| EncodeError::Os("encoder already flushed".into()))?;
        stdin
            .write_all(nv12)
            .map_err(|e| EncodeError::Os(format!("gst write frame: {e}")))?;

        let mut out = Vec::new();
        while let Ok(mut f) = self.rx.try_recv() {
            self.note_sps(&f.data);
            f.pts_100ns = self.out_index * self.frame_duration;
            self.out_index += 1;
            out.push(self.with_parameter_sets(f));
        }
        if out.is_empty() {
            if let Ok(mut f) = self.rx.recv_timeout(Duration::from_millis(15)) {
                self.note_sps(&f.data);
                f.pts_100ns = self.out_index * self.frame_duration;
                self.out_index += 1;
                out.push(self.with_parameter_sets(f));
            }
        }
        Ok(out)
    }

    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        // GStreamer fdsrc 管线依赖短 GOP 周期性输出关键帧；后续可升级为 libgstreamer GstForceKeyUnit。
        Ok(())
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        self.stdin.take();
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
        let mut out = Vec::new();
        while let Ok(mut f) = self.rx.try_recv() {
            self.note_sps(&f.data);
            f.pts_100ns = self.out_index * self.frame_duration;
            self.out_index += 1;
            out.push(self.with_parameter_sets(f));
        }
        let _ = self.child.wait();
        Ok(out)
    }
}

impl Drop for GstEncoder {
    fn drop(&mut self) {
        self.stdin.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(h) = self.reader.take() {
            let _ = h.join();
        }
    }
}

/// 返回与采集侧紧致平面缓冲布局一致的 `rawvideoparse` 属性参数。
/// GStreamer `rawvideoparse` 默认按 4 字节对齐行步长（`GST_ROUND_UP_4(width)`），
/// 若不显式指定 `plane-strides` / `plane-offsets` / `frame-size`，当编码宽度
/// 不是 4 的倍数（如 1898×1080）时会出现逐行斜向错位与逐帧偏移晃动。
fn rawvideoparse_layout_args(fmt: PixelFormat, width: u32, height: u32) -> [String; 3] {
    let w = width as usize;
    let h = height as usize;
    let total = fmt.frame_len(width, height);
    match fmt {
        PixelFormat::Nv12 => {
            let y_bytes = w * h;
            [
                format!("plane-strides=<{w},{w}>"),
                format!("plane-offsets=<0,{y_bytes}>"),
                format!("frame-size={total}"),
            ]
        }
        PixelFormat::Yuv444 => {
            let plane = w * h;
            [
                format!("plane-strides=<{w},{w},{w}>"),
                format!("plane-offsets=<0,{plane},{}>", plane * 2),
                format!("frame-size={total}"),
            ]
        }
        PixelFormat::P010 => {
            let row = w * 2;
            let y_bytes = row * h;
            [
                format!("plane-strides=<{row},{row}>"),
                format!("plane-offsets=<0,{y_bytes}>"),
                format!("frame-size={total}"),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rawvideoparse_layout_args_uses_packed_strides_for_non_mod4_width() {
        assert_eq!(
            rawvideoparse_layout_args(PixelFormat::Nv12, 1898, 1080),
            [
                "plane-strides=<1898,1898>".to_string(),
                "plane-offsets=<0,2049840>".to_string(),
                "frame-size=3074760".to_string(),
            ]
        );
        assert_eq!(
            rawvideoparse_layout_args(PixelFormat::Yuv444, 1898, 1080),
            [
                "plane-strides=<1898,1898,1898>".to_string(),
                "plane-offsets=<0,2049840,4099680>".to_string(),
                "frame-size=6149520".to_string(),
            ]
        );
        assert_eq!(
            rawvideoparse_layout_args(PixelFormat::P010, 1898, 1080),
            [
                "plane-strides=<3796,3796>".to_string(),
                "plane-offsets=<0,4099680>".to_string(),
                "frame-size=6149520".to_string(),
            ]
        );
    }

    #[test]
    fn drain_complete_aus_splits_sps_idr_and_p_slices() {
        let mut buf = vec![
            0, 0, 0, 1, 0x67, 1, 2, // SPS
            0, 0, 0, 1, 0x68, 3, // PPS
            0, 0, 0, 1, 0x65, 4, 5, // IDR
            0, 0, 0, 1, 0x41, 6, 7, // P1
            0, 0, 0, 1, 0x41, 8, 9, // P2 (still accumulating)
        ];
        let frames = drain_complete_aus(&mut buf);
        assert_eq!(frames.len(), 2);
        assert!(annexb::inspect(&frames[0]).has_idr);
        assert!(annexb::inspect(&frames[0]).has_sps);
        assert!(!annexb::inspect(&frames[1]).has_idr);
        assert_eq!(annexb::inspect(&frames[1]).slices, 1);
        assert!(!buf.is_empty());
    }
}
