//! RD1 本机探针：枚举显示器 / 探测编码器 / 采集+编码录制到 Annex-B 文件并输出统计 JSON。
//!
//! 开发与验收用，不随插件包分发（`stage-package.ps1` 只拷 `mobihop-rd-host.exe`）。
//!
//! ```text
//! mrd-probe displays
//! mrd-probe encoders
//! mrd-probe record --out cap.h264 --seconds 10 [--display 0] [--fps 30]
//!                  [--max-width 1280] [--max-height 720] [--bitrate 3000000]
//!                  [--gop 60] [--encoder auto|hw|sw] [--sample-secs 5] [--chroma 420|444]
//! mrd-probe chromatests        # 逐个编码器实测 SPS：协商成功 ≠ 真 4:4:4
//! mrd-probe gamepad [--pulse-ms 600]
//! ```

#[cfg(target_os = "macos")]
fn main() {
    if let Err(message) = macos_main::run() {
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn main() {
    eprintln!("mrd-probe is supported on Windows, Linux X11 and macOS");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(message) = linux_main::run() {
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

/// RD18：合成画面源（**不需要显示器 / 交互会话**）。
///
/// 每次 `next_frame` 都返回 `Fresh` 并改动一块区域，等价于「源刷新率无限高」的桌面：
/// 配合流水线自身的拍点限速，就能在任意机器上确定性测量「转换 + 编码」的真实吞吐上限
/// （真实 DXGI 路径还要叠加 GPU→CPU 回读成本，那部分用 `--source dxgi` 在真机测）。
#[cfg_attr(not(windows), allow(dead_code))]
struct SyntheticSource {
    frame: mrd_companion::video::BgraFrame,
    tick: u32,
    has_frame: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl SyntheticSource {
    fn new(width: u32, height: u32) -> Self {
        Self {
            frame: mrd_companion::video::BgraFrame::new(width, height),
            tick: 0,
            has_frame: false,
        }
    }
}

impl mrd_companion::video::FrameSource for SyntheticSource {
    fn next_frame(
        &mut self,
        _timeout_ms: u32,
    ) -> Result<mrd_companion::video::FrameStatus, mrd_companion::video::CaptureError> {
        self.tick = self.tick.wrapping_add(1);
        let (w, h) = (self.frame.width as usize, self.frame.height as usize);
        // 每帧改一条 16 行高的横带（带内做渐变），既保证「有变化」又不整帧重写。
        let band = 16usize;
        let y0 = (self.tick as usize * band) % h.max(1);
        let stride = w * 4;
        for y in y0..(y0 + band).min(h) {
            let row = &mut self.frame.data[y * stride..y * stride + stride];
            let (px_all, _) = row.as_chunks_mut::<4>();
            for (x, px) in px_all.iter_mut().enumerate() {
                let v = ((x + self.tick as usize * 3) % 251) as u8;
                px.copy_from_slice(&[v, v.wrapping_add(40), v.wrapping_add(90), 255]);
            }
        }
        self.has_frame = true;
        Ok(mrd_companion::video::FrameStatus::Fresh)
    }
    fn frame(&self) -> &mrd_companion::video::BgraFrame {
        &self.frame
    }
    fn has_frame(&self) -> bool {
        self.has_frame
    }
}

/// RD18：纯 CPU 转换基准（**不需要显示器 / 交互会话**），量化 BGRA→NV12 的吞吐。
///
/// 同时跑并行与串行实现并断言逐字节一致，避免「优化了但结果变了」。
fn bench_convert(width: u32, height: u32, iters: u32, threads: usize) -> serde_json::Value {
    use mrd_companion::video::{
        bgra_to_nv12, bgra_to_nv12_serial, bgra_to_nv12_threads, default_convert_threads, BgraFrame,
    };
    use std::time::Instant;

    let mut frame = BgraFrame::new(width, height);
    let (px_all, _) = frame.data.as_chunks_mut::<4>();
    for (i, px) in px_all.iter_mut().enumerate() {
        let v = (i % 251) as u8;
        px.copy_from_slice(&[v, v.wrapping_mul(3), v.wrapping_mul(7), 255]);
    }
    let mut out_par = Vec::new();
    let mut out_ser = Vec::new();
    // 预热 + 一致性校验。
    bgra_to_nv12(&frame, width, height, &mut out_par);
    bgra_to_nv12_serial(&frame, width, height, &mut out_ser);
    let identical = out_par == out_ser;

    let measure = |f: &mut dyn FnMut()| -> (f64, f64, f64) {
        let mut samples: Vec<f64> = Vec::with_capacity(iters as usize);
        for _ in 0..iters {
            let started = Instant::now();
            f();
            samples.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let min = samples.first().copied().unwrap_or(0.0);
        let median = samples.get(samples.len() / 2).copied().unwrap_or(0.0);
        let mean = samples.iter().sum::<f64>() / samples.len().max(1) as f64;
        (min, median, mean)
    };
    let (par_min, par_med, par_mean) = measure(&mut || {
        bgra_to_nv12_threads(&frame, width, height, &mut out_par, threads);
    });
    let (ser_min, ser_med, ser_mean) = measure(&mut || {
        bgra_to_nv12_serial(&frame, width, height, &mut out_ser);
    });

    let bytes_in = (width as f64) * (height as f64) * 4.0;
    serde_json::json!({
        "width": width,
        "height": height,
        "iters": iters,
        "threads": if threads == 0 { default_convert_threads() } else { threads },
        "parallelMinMs": par_min,
        "parallelMedianMs": par_med,
        "parallelMeanMs": par_mean,
        "serialMinMs": ser_min,
        "serialMedianMs": ser_med,
        "serialMeanMs": ser_mean,
        "speedupMedian": ser_med / par_med.max(1e-6),
        "parallelGBps": bytes_in / (par_med / 1000.0) / 1e9,
        "serialGBps": bytes_in / (ser_med / 1000.0) / 1e9,
        "identical": identical,
    })
}

#[cfg(target_os = "linux")]
mod linux_main {
    use std::io::Write;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mrd_companion::host::{self, HostOptions};
    use mrd_companion::linux::{encode, x11};
    use mrd_companion::pipeline::{self, PipelineConfig};
    use mrd_companion::transport::TransportMode;
    use mrd_companion::video::{EncoderConfig, EncoderPreference, FrameSource, PixelFormat};
    use mrd_companion::viewer;
    use serde_json::json;

    struct Args(Vec<String>);
    impl Args {
        fn value(&self, name: &str) -> Option<&str> {
            self.0
                .iter()
                .position(|a| a == name)
                .and_then(|i| self.0.get(i + 1))
                .map(String::as_str)
        }
        fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
            match self.value(name) {
                None => Ok(default),
                Some(v) => v
                    .parse()
                    .map_err(|_| format!("invalid value for {name}: {v}")),
            }
        }
    }

    pub fn run() -> Result<(), String> {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        if raw.first().map(String::as_str) == Some("--linux-viewer") {
            if let Some(sock) = raw.get(1) {
                std::process::exit(mrd_companion::linux::viewer::run_viewer_subprocess(sock));
            }
            return Err("missing unix socket path after --linux-viewer".into());
        }
        let cmd = raw.first().cloned().unwrap_or_default();
        let args = Args(raw);
        match cmd.as_str() {
            "decode-caps" => {
                use mrd_companion::linux::{audio, dec};
                use mrd_companion::video::VideoCodec;
                let all_decs = dec::enumerate_decoders();
                let h264_decs: Vec<&str> = all_decs
                    .iter()
                    .filter(|d| d.codec == VideoCodec::H264)
                    .map(|d| d.element)
                    .collect();
                let hevc_decs: Vec<&str> = all_decs
                    .iter()
                    .filter(|d| d.codec == VideoCodec::Hevc)
                    .map(|d| d.element)
                    .collect();
                let value = json!({
                    "platform": "linux",
                    "gtkAvailable": mrd_companion::linux::gtk_ui::gtk_available(),
                    "gstAvailable": dec::gst_available(),
                    "h264Decoders": h264_decs,
                    "hevcDecoders": hevc_decs,
                    "hevcHwDecode": dec::probe_hevc_hardware_decode_verified(),
                    "hevcYuv444Decode": dec::supports_yuv444_decode(),
                    "hevcP010Decode": dec::probe_hevc_p010_decode_verified(),
                    "av1HwDecode": dec::probe_av1_decode_verified(false),
                    "audioPlayback": audio::probe_audio_playback_available(),
                    "audioBackend": audio::playback_backend_name(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "native-viewer-smoke" => {
                struct NoopInput;
                impl mrd_companion::input::InputBackend for NoopInput {
                    fn apply(&mut self, _event: &mrd_companion::input::InputEvent) -> Result<(), String> {
                        Ok(())
                    }
                }
                let seconds: u64 = args.num("--seconds", 5)?;
                let width: u32 = args.num("--width", 1280)?;
                let height: u32 = args.num("--height", 720)?;
                let fps: u32 = args.num("--fps", 30)?;
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                rt.block_on(async {
                    let opts = HostOptions {
                        bind_addr: "127.0.0.1:0".parse().unwrap(),
                        width,
                        height,
                        fps,
                        bitrate_bps: 4_000_000,
                        allow_control: true,
                        transport: TransportMode::Quic,
                        audit_path: None,
                        enable_consent_panel: false,
                        access_password: Some("SmokeTest#1".into()),
                        persistent: true,
                        ..Default::default()
                    };
                    let mut host_handle = host::start_host(
                        opts,
                        host::HostBackends {
                            make_source: Box::new(move || {
                                Ok(Box::new(super::SyntheticSource::new(width, height)))
                            }),
                            make_encoder: Box::new(|c: &EncoderConfig| encode::open_encoder(c)),
                            input_backend: Box::new(NoopInput),
                            displays: vec![mrd_companion::session::DisplayDescriptor {
                                index: 0,
                                name: "Synthetic".into(),
                                width,
                                height,
                                primary: true,
                                hdr: false,
                            }],
                            switch_display: None,
                            active_hdr: None,
                            live_displays: false,
                        },
                    )
                    .await?;
                    let port = host_handle.listen_addr.port();
                    let mut v = viewer::open_viewer_direct(
                        "127.0.0.1",
                        port,
                        &viewer::DirectAuth {
                            password: "SmokeTest#1".into(),
                            username: None,
                            mode: mrd_companion::session::AuthMode::Legacy,
                            watch_only: false,
                            trust_new_host_key: false,
                        },
                        TransportMode::Quic,
                        viewer::WindowLaunchMode::Native,
                        None,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_secs(seconds.max(1))).await;
                    let snap = v.snapshot();
                    v.stop();
                    host_handle.stop();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "launchedMode": snap.launched_mode,
                            "fallbackReason": snap.fallback_reason,
                            "framesReceived": snap.frames_received,
                            "bytesReceived": snap.bytes_received,
                            "renderedFps": snap.rendered_fps,
                            "decodeP95Ms": snap.decode_p95_ms,
                            "presentWaitP95Ms": snap.present_wait_p95_ms,
                            "rttMs": snap.rtt_ms,
                        }))
                        .unwrap()
                    );
                    Ok(())
                })
            }
            "displays" => {
                let displays = x11::list_displays().map_err(|e| format!("{}: {e}", e.code()))?;
                let value = json!({
                    "displayServer": "x11",
                    "displayEnv": std::env::var("DISPLAY").ok(),
                    "displays": displays.iter().map(|d| json!({
                        "index": d.index, "name": d.name, "adapter": d.adapter_name,
                        "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                        "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                        "primary": d.primary,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "chromas" => {
                // 逐个编码器实测 SPS：协商成功 ≠ 真的输出 4:4:4，这里给出可复现的名字级结论。
                // 探测尺寸用主显示器真实分辨率：GStreamer 管线的 videoconvert 要跟着屏幕走，
                // 拿 640x360 这种和当前模式对不上的尺寸会直接断管（Broken pipe）。
                let (pw, ph) = x11::list_displays()
                    .ok()
                    .and_then(|ds| ds.into_iter().find(|d| d.primary))
                    .map(|d| (d.width & !1, d.height & !1))
                    .unwrap_or((640, 360));
                let mut rows = Vec::new();
                for c in encode::enumerate_encoders() {
                    let cfg = EncoderConfig {
                        width: pw.max(2),
                        height: ph.max(2),
                        fps: 30,
                        bitrate_bps: 2_000_000,
                        gop: 30,
                        preference: EncoderPreference::Auto,
                        pixel_format: PixelFormat::Yuv444,
                        codec: mrd_companion::video::VideoCodec::H264,
                        hdr_transfer: mrd_companion::video::HdrTransfer::Sdr,
                        sdr_white_nits: 80.0,
                        max_display_nits: 1000.0,
                    };
                    let probe = encode::probe_sps_format(&c, &cfg);
                    rows.push(json!({
                        "element": c.element,
                        "name": c.name,
                        "kind": c.kind.as_str(),
                        "profileIdc": probe.map(|p| p.0),
                        "chromaFormatIdc": probe.map(|p| p.1),
                        "sps444": probe.map(|p| p.1 == 3),
                    }));
                }
                println!("{}", serde_json::to_string_pretty(&json!(rows)).unwrap());
                Ok(())
            }
            "encoders" => {
                let list = encode::enumerate_encoders();
                let value = json!(list
                    .iter()
                    .map(|c| json!({"kind": c.kind.as_str(), "element": c.element, "name": c.name}))
                    .collect::<Vec<_>>());
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "gamepad" => {
                use mrd_companion::gamepad::{injection_supported, SystemGamepadInjector, PAD_A};
                use mrd_companion::peripherals::GamepadState;

                let pulse_ms: u64 = args.num("--pulse-ms", 600)?;
                let supported = injection_supported();
                let mut pad = SystemGamepadInjector::probe();
                let backend = pad.as_ref().map(|p| p.backend_name().to_string());
                let mut pulses = 0u32;
                if pad.is_some() {
                    let neutral = GamepadState {
                        index: 0,
                        buttons: 0,
                        lx: 0,
                        ly: 0,
                        rx: 0,
                        ry: 0,
                        lt: 0,
                        rt: 0,
                    };
                    let pressed = GamepadState {
                        buttons: PAD_A,
                        lx: 20_000,
                        ly: -20_000,
                        ..neutral
                    };
                    for _ in 0..2 {
                        if let Some(p) = pad.as_mut() {
                            p.report(&pressed).map_err(|e| format!("report: {e}"))?;
                            pulses += 1;
                            std::thread::sleep(Duration::from_millis(pulse_ms));
                            p.report(&neutral).map_err(|e| format!("report: {e}"))?;
                        }
                    }
                    if let Some(p) = pad.as_mut() {
                        let _ = p.release();
                    }
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "injectionSupported": supported,
                        "backend": backend,
                        "pulses": pulses,
                    }))
                    .unwrap()
                );
                Ok(())
            }
            "bench-convert" => {
                let w: u32 = args.num("--width", 2560)?;
                let h: u32 = args.num("--height", 1440)?;
                let iters: u32 = args.num("--iters", 30)?;
                let threads: usize = args.num("--threads", 0)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&super::bench_convert(w, h, iters, threads)).unwrap()
                );
                Ok(())
            }
            "record" => {
                let out_path = args.value("--out").ok_or("--out is required")?.to_string();
                let seconds: u64 = args.num("--seconds", 5)?;
                let display: u32 = args.num("--display", 0)?;
                let cfg = PipelineConfig {
                    fps: args.num("--fps", 30)?,
                    max_width: args.num("--max-width", 1280)?,
                    max_height: args.num("--max-height", 720)?,
                    bitrate_bps: args.num("--bitrate", 3_000_000)?,
                    gop: args.num("--gop", 60)?,
                    preference: match args.value("--encoder") {
                        None => EncoderPreference::Auto,
                        Some(v) => {
                            EncoderPreference::parse(v).ok_or("--encoder must be auto|hw|sw")?
                        }
                    },
                    pixel_format: match args.value("--chroma") {
                        None | Some("420") => PixelFormat::Nv12,
                        Some("444") => PixelFormat::Yuv444,
                        Some(_) => return Err("--chroma must be 420|444".into()),
                    },
                    codec: mrd_companion::video::VideoCodec::H264,
                };
                let file = std::fs::File::create(&out_path)
                    .map_err(|e| format!("create {out_path}: {e}"))?;
                let mut writer = std::io::BufWriter::new(file);
                let started = Instant::now();
                let stats = pipeline::run(
                    cfg,
                    Box::new(move || {
                        let s: Box<dyn FrameSource> = Box::new(x11::X11Capturer::new(display)?);
                        Ok(s)
                    }),
                    Box::new(|c: &EncoderConfig| encode::open_encoder(c)),
                    Box::new(move |f| writer.write_all(&f.data)),
                    Duration::from_secs(seconds),
                    Arc::new(AtomicBool::new(false)),
                )
                .map_err(|e| format!("{}: {e}", e.code()))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "out": out_path,
                        "wallSeconds": started.elapsed().as_secs_f64(),
                        "stats": stats,
                    }))
                    .unwrap()
                );
                Ok(())
            }
            "host" => {
                let display: u32 = args.num("--display", 0)?;
                let bind_addr: std::net::SocketAddr = args
                    .value("--bind")
                    .unwrap_or("0.0.0.0:0")
                    .parse()
                    .map_err(|_| "invalid --bind")?;
                let transport = match args.value("--transport") {
                    None => TransportMode::Quic,
                    Some(v) => TransportMode::parse(v).ok_or("--transport must be quic|tcp")?,
                };
                let seconds: u64 = args.num("--seconds", 300)?;
                let allow_control = args.0.iter().any(|a| a == "--allow-control");
                let (_info, backends) = host::linux_backends(display)?;
                let opts = HostOptions {
                    bind_addr,
                    advertise_ip: args.value("--advertise-ip").map(str::to_string),
                    display,
                    width: args.num("--max-width", 1280)?,
                    height: args.num("--max-height", 720)?,
                    fps: args.num("--fps", 30)?,
                    bitrate_bps: args.num("--bitrate", 3_000_000)?,
                    gop: args.num("--gop", 60)?,
                    allow_control,
                    transport,
                    ..Default::default()
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(async move {
                    let mut handle = host::start_host(opts, backends).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "sessionId": handle.session_id,
                            "listenAddr": handle.listen_addr.to_string(),
                            "panelUrl": handle.panel_url,
                            "transport": handle.transport.as_str(),
                            "invite": handle.invite_string,
                        }))
                        .unwrap()
                    );
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    handle.stop();
                    Ok(())
                })
            }
            "viewer" => {
                let invite = args.value("--invite").ok_or("--invite is required")?;
                let transport = match args.value("--transport") {
                    None => None,
                    Some(v) => Some(TransportMode::parse(v).ok_or("--transport must be quic|tcp")?),
                };
                let seconds: u64 = args.num("--seconds", 300)?;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(async move {
                    let mut handle = viewer::open_viewer(invite, transport).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "sessionId": handle.session_id,
                            "viewerUrl": handle.viewer_url,
                            "width": handle.width,
                            "height": handle.height,
                            "fps": handle.fps,
                        }))
                        .unwrap()
                    );
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    handle.stop();
                    Ok(())
                })
            }
            _ => Err(
                "usage: mrd-probe displays | encoders | chromas | decode-caps | native-viewer-smoke [--seconds 5] | gamepad [--pulse-ms 600] | record ... | host ... | viewer ... | bench-convert [--width 2560 --height 1440 --iters 30]".into(),
            ),
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_main {
    use std::io::Write;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mrd_companion::host::{self, HostOptions};
    use mrd_companion::macos::{encode, input, screen};
    use mrd_companion::pipeline::{self, PipelineConfig};
    use mrd_companion::transport::TransportMode;
    use mrd_companion::video::{EncoderConfig, EncoderPreference, FrameSource, PixelFormat};
    use mrd_companion::viewer;
    use serde_json::json;

    struct Args(Vec<String>);
    impl Args {
        fn value(&self, name: &str) -> Option<&str> {
            self.0
                .iter()
                .position(|a| a == name)
                .and_then(|i| self.0.get(i + 1))
                .map(String::as_str)
        }
        fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
            match self.value(name) {
                None => Ok(default),
                Some(v) => v
                    .parse()
                    .map_err(|_| format!("invalid value for {name}: {v}")),
            }
        }
    }

    pub fn run() -> Result<(), String> {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        if raw.first().map(String::as_str) == Some("--macos-viewer") {
            if let Some(sock) = raw.get(1) {
                std::process::exit(mrd_companion::macos::viewer::run_viewer_subprocess(sock));
            }
            return Err("missing unix socket path after --macos-viewer".into());
        }
        let cmd = raw.first().cloned().unwrap_or_default();
        let args = Args(raw);
        match cmd.as_str() {
            "displays" => {
                let displays = screen::list_displays().map_err(|e| format!("{}: {e}", e.code()))?;
                let value = json!({
                    "displayServer": "macos",
                    "screenCaptureAllowed": screen::screen_capture_allowed(),
                    "accessibilityAllowed": input::accessibility_allowed(),
                    "displays": displays.iter().map(|d| json!({
                        "index": d.index, "name": d.name, "adapter": d.adapter_name,
                        "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                        "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                        "primary": d.primary,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "encoders" => {
                let value = json!([{
                    "kind": "hardware",
                    "element": "videotoolbox",
                    "name": "Apple VideoToolbox H.264",
                    "available": encode::available(),
                }]);
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "decode-caps" => {
                use mrd_companion::macos::{audio, vt_dec};
                use mrd_companion::video::VideoCodec;
                let value = json!({
                    "platform": "macos",
                    "vtHevcHw": vt_dec::vt_hw_decode_supported(VideoCodec::Hevc),
                    "vtAv1Hw": vt_dec::vt_hw_decode_supported(VideoCodec::Av1),
                    "hevcHwDecode": vt_dec::probe_hevc_hardware_decode_verified(),
                    "hevcP010Decode": vt_dec::probe_hevc_p010_decode_verified(),
                    "hevcYuv444Decode": vt_dec::supports_yuv444_decode(),
                    "av1HwDecode": vt_dec::probe_av1_decode_verified(false),
                    "anyHdr": vt_dec::any_display_hdr_supported(),
                    "audioQueue": audio::probe_audioqueue_available(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "native-viewer-smoke" => {
                struct NoopInput;
                impl mrd_companion::input::InputBackend for NoopInput {
                    fn apply(&mut self, _event: &mrd_companion::input::InputEvent) -> Result<(), String> {
                        Ok(())
                    }
                }
                let seconds: u64 = args.num("--seconds", 5)?;
                let width: u32 = args.num("--width", 1280)?;
                let height: u32 = args.num("--height", 720)?;
                let fps: u32 = args.num("--fps", 30)?;
                let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
                rt.block_on(async {
                    let opts = HostOptions {
                        bind_addr: "127.0.0.1:0".parse().unwrap(),
                        width,
                        height,
                        fps,
                        bitrate_bps: 4_000_000,
                        allow_control: true,
                        transport: TransportMode::Quic,
                        audit_path: None,
                        enable_consent_panel: false,
                        access_password: Some("SmokeTest#1".into()),
                        persistent: true,
                        ..Default::default()
                    };
                    let mut host_handle = host::start_host(
                        opts,
                        host::HostBackends {
                            make_source: Box::new(move || {
                                Ok(Box::new(super::SyntheticSource::new(width, height)))
                            }),
                            make_encoder: Box::new(|c: &EncoderConfig| encode::open_encoder(c)),
                            input_backend: Box::new(NoopInput),
                            displays: vec![mrd_companion::session::DisplayDescriptor {
                                index: 0,
                                name: "Synthetic".into(),
                                width,
                                height,
                                primary: true,
                                hdr: false,
                            }],
                            switch_display: None,
                            active_hdr: None,
                            live_displays: false,
                        },
                    )
                    .await?;
                    let port = host_handle.listen_addr.port();
                    let mut v = viewer::open_viewer_direct(
                        "127.0.0.1",
                        port,
                        &viewer::DirectAuth {
                            password: "SmokeTest#1".into(),
                            username: None,
                            mode: mrd_companion::session::AuthMode::Legacy,
                            watch_only: false,
                            trust_new_host_key: false,
                        },
                        TransportMode::Quic,
                        viewer::WindowLaunchMode::Native,
                        None,
                    )
                    .await?;
                    tokio::time::sleep(Duration::from_secs(seconds.max(1))).await;
                    let snap = v.snapshot();
                    v.stop();
                    host_handle.stop();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "launchedMode": snap.launched_mode,
                            "fallbackReason": snap.fallback_reason,
                            "framesReceived": snap.frames_received,
                            "bytesReceived": snap.bytes_received,
                            "renderedFps": snap.rendered_fps,
                            "decodeP95Ms": snap.decode_p95_ms,
                            "presentWaitP95Ms": snap.present_wait_p95_ms,
                            "rttMs": snap.rtt_ms,
                        }))
                        .unwrap()
                    );
                    Ok(())
                })
            }
            "chromas" => {
                let cfg = EncoderConfig {
                    width: 640,
                    height: 360,
                    fps: 30,
                    bitrate_bps: 2_000_000,
                    gop: 30,
                    preference: EncoderPreference::Auto,
                    pixel_format: PixelFormat::Yuv444,
                    codec: mrd_companion::video::VideoCodec::H264,
                    hdr_transfer: mrd_companion::video::HdrTransfer::Sdr,
                    sdr_white_nits: 80.0,
                    max_display_nits: 1000.0,
                };
                let probe = encode::probe_sps_format(&cfg);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "element": "videotoolbox",
                        "profileIdc": probe.map(|p| p.0),
                        "chromaFormatIdc": probe.map(|p| p.1),
                        "sps444": probe.map(|p| p.1 == 3),
                    }))
                    .unwrap()
                );
                Ok(())
            }
            "bench-convert" => {
                let w: u32 = args.num("--width", 2560)?;
                let h: u32 = args.num("--height", 1440)?;
                let iters: u32 = args.num("--iters", 30)?;
                let threads: usize = args.num("--threads", 0)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&super::bench_convert(w, h, iters, threads)).unwrap()
                );
                Ok(())
            }
            "record" => {
                let out_path = args.value("--out").ok_or("--out is required")?.to_string();
                let seconds: u64 = args.num("--seconds", 5)?;
                let display: u32 = args.num("--display", 0)?;
                let cfg = PipelineConfig {
                    fps: args.num("--fps", 30)?,
                    max_width: args.num("--max-width", 1280)?,
                    max_height: args.num("--max-height", 720)?,
                    bitrate_bps: args.num("--bitrate", 3_000_000)?,
                    gop: args.num("--gop", 60)?,
                    preference: match args.value("--encoder") {
                        None => EncoderPreference::Auto,
                        Some(v) => EncoderPreference::parse(v).ok_or("--encoder must be auto|hw|sw")?,
                    },
                    pixel_format: match args.value("--chroma") {
                        None | Some("420") => PixelFormat::Nv12,
                        Some("444") => PixelFormat::Yuv444,
                        Some(_) => return Err("--chroma must be 420|444".into()),
                    },
                    codec: mrd_companion::video::VideoCodec::H264,
                };
                let file = std::fs::File::create(&out_path)
                    .map_err(|e| format!("create {out_path}: {e}"))?;
                let mut writer = std::io::BufWriter::new(file);
                let displays = screen::list_displays().map_err(|e| format!("{}: {e}", e.code()))?;
                let info = displays
                    .iter()
                    .find(|d| d.index == display)
                    .or_else(|| displays.first())
                    .cloned()
                    .ok_or("no display")?;
                let started = Instant::now();
                let stats = pipeline::run(
                    cfg,
                    Box::new(move || {
                        let s: Box<dyn FrameSource> =
                            Box::new(screen::ScreenCapturer::new(&info)?);
                        Ok(s)
                    }),
                    Box::new(|c: &EncoderConfig| encode::open_encoder(c)),
                    Box::new(move |f| writer.write_all(&f.data)),
                    Duration::from_secs(seconds),
                    Arc::new(AtomicBool::new(false)),
                )
                .map_err(|e| format!("{}: {e}", e.code()))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "ok": true,
                        "out": out_path,
                        "wallSeconds": started.elapsed().as_secs_f64(),
                        "stats": stats,
                    }))
                    .unwrap()
                );
                Ok(())
            }
            "host" => {
                let display: u32 = args.num("--display", 0)?;
                let bind_addr: std::net::SocketAddr = args
                    .value("--bind")
                    .unwrap_or("0.0.0.0:0")
                    .parse()
                    .map_err(|_| "invalid --bind")?;
                let transport = match args.value("--transport") {
                    None => TransportMode::Quic,
                    Some(v) => TransportMode::parse(v).ok_or("--transport must be quic|tcp")?,
                };
                let seconds: u64 = args.num("--seconds", 300)?;
                let allow_control = args.0.iter().any(|a| a == "--allow-control");
                let (_info, backends) = host::macos_backends(display)?;
                let opts = HostOptions {
                    bind_addr,
                    advertise_ip: args.value("--advertise-ip").map(str::to_string),
                    display,
                    width: args.num("--max-width", 1280)?,
                    height: args.num("--max-height", 720)?,
                    fps: args.num("--fps", 30)?,
                    bitrate_bps: args.num("--bitrate", 3_000_000)?,
                    gop: args.num("--gop", 60)?,
                    allow_control,
                    transport,
                    ..Default::default()
                };
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(async move {
                    let mut handle = host::start_host(opts, backends).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "sessionId": handle.session_id,
                            "listenAddr": handle.listen_addr.to_string(),
                            "panelUrl": handle.panel_url,
                            "transport": handle.transport.as_str(),
                            "invite": handle.invite_string,
                        }))
                        .unwrap()
                    );
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    handle.stop();
                    Ok(())
                })
            }
            "viewer" => {
                let invite = args.value("--invite").ok_or("--invite is required")?;
                let transport = match args.value("--transport") {
                    None => None,
                    Some(v) => Some(TransportMode::parse(v).ok_or("--transport must be quic|tcp")?),
                };
                let seconds: u64 = args.num("--seconds", 300)?;
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .map_err(|e| e.to_string())?;
                rt.block_on(async move {
                    let mut handle = viewer::open_viewer(invite, transport).await?;
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&json!({
                            "ok": true,
                            "sessionId": handle.session_id,
                            "viewerUrl": handle.viewer_url,
                            "width": handle.width,
                            "height": handle.height,
                            "fps": handle.fps,
                        }))
                        .unwrap()
                    );
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                    handle.stop();
                    Ok(())
                })
            }
            _ => Err(
                "usage: mrd-probe displays | encoders | chromas | record ... | host ... | viewer ... | bench-convert [--width 2560 --height 1440 --iters 30]".into(),
            ),
        }
    }
}

/// 检查 Annex-B HEVC 码流中是否含有前缀/后缀 SEI NAL。
#[cfg(windows)]
fn has_av1_metadata_obu(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        let header = data[i];
        if header & 0x80 != 0 {
            return false;
        }
        let obu_type = (header >> 3) & 0x0f;
        if obu_type == 5 {
            return true;
        }
        let has_ext = header & 0x04 != 0;
        let has_size = header & 0x02 != 0;
        i += 1 + usize::from(has_ext);
        if !has_size {
            return false;
        }
        let mut size = 0usize;
        let mut shift = 0usize;
        loop {
            if i >= data.len() || shift > 28 {
                return false;
            }
            let b = data[i];
            i += 1;
            size |= ((b & 0x7f) as usize) << shift;
            if b & 0x80 == 0 {
                break;
            }
            shift += 7;
        }
        if size > data.len() - i {
            return false;
        }
        i += size;
    }
    false
}

#[cfg(windows)]
fn has_hevc_sei(data: &[u8]) -> bool {
    let mut i = 0;
    while i + 5 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1 {
            let nal = (data[i + 3] >> 1) & 0x3f;
            if nal == 39 || nal == 40 {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

#[cfg(windows)]
fn main() {
    if let Err(message) = windows_main::run() {
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod windows_main {
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mrd_companion::pipeline::{self, PipelineConfig};
    use mrd_companion::video::{EncoderConfig, EncoderPreference, FrameSource, PixelFormat};
    use mrd_companion::win::{dxgi, mf};
    use serde_json::json;
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    fn working_set_mb() -> f64 {
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        unsafe {
            if GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb).is_ok() {
                counters.WorkingSetSize as f64 / 1_048_576.0
            } else {
                0.0
            }
        }
    }

    fn cpu_seconds() -> f64 {
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        unsafe {
            if GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u).is_err() {
                return 0.0;
            }
        }
        let ticks = |f: FILETIME| ((f.dwHighDateTime as u64) << 32 | f.dwLowDateTime as u64) as f64;
        (ticks(k) + ticks(u)) / 10_000_000.0
    }

    struct Args(Vec<String>);

    impl Args {
        fn value(&self, name: &str) -> Option<&str> {
            self.0
                .iter()
                .position(|a| a == name)
                .and_then(|i| self.0.get(i + 1))
                .map(String::as_str)
        }
        fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
            match self.value(name) {
                None => Ok(default),
                Some(v) => v
                    .parse()
                    .map_err(|_| format!("invalid value for {name}: {v}")),
            }
        }
    }

    fn run_bulk_bench(args: &Args) -> Result<(), String> {
        use mrd_companion::clipboard_offer::{
            sha256_hex, ClipboardFileEntry, ClipboardOffer, CLIPBOARD_BINARY_CHUNK_BYTES,
        };
        use mrd_companion::session::{ControlMsg, EphemeralCert};
        use mrd_companion::transport::{connect, BulkMsg, Listener, TransportMode};
        use std::sync::atomic::AtomicU64;

        let listen_addr = args.value("--listen").map(str::to_string);
        let connect_addr = args.value("--connect").map(str::to_string);
        let spki_hex = args.value("--spki").map(str::to_string);
        let size_mb: u64 = args.num("--size-mb", 10)?;
        let use_virtual_clip = args.0.iter().any(|a| a == "--virtual-clip");

        fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
            let t = s.trim();
            if t.len() != 64 {
                return Err("spki must be 64 hex chars".into());
            }
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16)
                    .map_err(|e| format!("invalid hex: {e}"))?;
            }
            Ok(out)
        }
        fn make_payload(bytes: usize) -> Vec<u8> {
            (0..bytes).map(|i| ((i * 31 + 17) & 0xFF) as u8).collect()
        }
        fn hex32(b: &[u8; 32]) -> String {
            b.iter().map(|v| format!("{v:02x}")).collect()
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;

        if let Some(addr_s) = listen_addr {
            let addr: std::net::SocketAddr = addr_s.parse().map_err(|e| format!("addr: {e}"))?;
            rt.block_on(async move {
                let cert = EphemeralCert::generate()?;
                let listener = Listener::bind(TransportMode::Quic, addr, &cert).await?;
                println!(
                    "listening={} spki={}",
                    listener.local_addr(),
                    hex32(&cert.spki_sha256)
                );
                let _ = std::io::stdout().flush();

                let mut ch = listener.accept().await?;
                let v2 = tokio::time::timeout(Duration::from_secs(5), async {
                    while !ch.bulk_proto_v2.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .is_ok();
                println!("accepted peer={} bulk_proto_v2={v2}", ch.peer_addr);
                let _ = std::io::stdout().flush();

                let mut up_buf: Vec<u8> = Vec::new();
                let mut up_offer_id = String::new();
                let mut up_started = Instant::now();
                loop {
                    tokio::select! {
                        c = ch.ctrl_rx.recv() => {
                            let Some(msg) = c else { break; };
                            match msg {
                                ControlMsg::Ping { seq, sent_ms } => {
                                    let _ = ch.ctrl_tx.try_send(ControlMsg::Pong { seq, sent_ms });
                                }
                                ControlMsg::ClipboardPull { offer_id, entry_id, .. } => {
                                    let total_bytes: usize = if let Some(rest) = offer_id.strip_prefix("bench-bytes-") {
                                        rest.parse().unwrap_or(10 * 1024 * 1024)
                                    } else {
                                        (size_mb as usize) * 1024 * 1024
                                    };
                                    let btx = ch.bulk_tx.clone();
                                    let eid = entry_id.unwrap_or_else(|| "e0".into());
                                    tokio::spawn(async move {
                                        let payload = make_payload(total_bytes);
                                        let sha = sha256_hex(&payload);
                                        let mut off = 0usize;
                                        while off < payload.len() {
                                            let end = (off + CLIPBOARD_BINARY_CHUNK_BYTES).min(payload.len());
                                            let eof = end == payload.len();
                                            if btx.send(BulkMsg::FileChunk {
                                                offer_id: offer_id.clone(),
                                                entry_id: eid.clone(),
                                                rel_path: "bench.bin".into(),
                                                offset: off as u64,
                                                total_bytes: payload.len() as u64,
                                                data: payload[off..end].to_vec(),
                                                eof,
                                                sha256: eof.then(|| sha.clone()),
                                            }).await.is_err() {
                                                break;
                                            }
                                            off = end;
                                        }
                                    });
                                }
                                ControlMsg::Stop { .. } => break,
                                _ => {}
                            }
                        }
                        b = ch.bulk_rx.recv() => {
                            let Some(bmsg) = b else { break; };
                            if let BulkMsg::FileChunk { offer_id, offset, total_bytes, data, eof, sha256, .. } = bmsg {
                                if offset == 0 {
                                    up_buf.clear();
                                    up_buf.reserve(total_bytes as usize);
                                    up_offer_id = offer_id.clone();
                                    up_started = Instant::now();
                                }
                                up_buf.extend_from_slice(&data);
                                if eof {
                                    let elapsed_ms = up_started.elapsed().as_millis().max(1);
                                    let actual = sha256_hex(&up_buf);
                                    let ok = up_buf.len() as u64 == total_bytes
                                        && sha256.as_deref() == Some(actual.as_str());
                                    let mbps = (up_buf.len() as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
                                    println!("server_rx_done id={up_offer_id} bytes={} ok={ok} ms={elapsed_ms} mbps={mbps:.2}", up_buf.len());
                                    let _ = std::io::stdout().flush();
                                    let _ = ch.ctrl_tx.send(ControlMsg::ClipboardTransferDone {
                                        transfer_id: "bench-up".into(),
                                        offer_id: up_offer_id.clone(),
                                        ok,
                                        saved_path: None,
                                        message: format!("bytes={} ms={elapsed_ms} mbps={mbps:.2} sha={actual}", up_buf.len()),
                                    }).await;
                                }
                            }
                        }
                    }
                }
                Ok(())
            })
        } else if let (Some(addr_s), Some(spki_s)) = (connect_addr, spki_hex) {
            let addr: std::net::SocketAddr = addr_s.parse().map_err(|e| format!("addr: {e}"))?;
            let spki = parse_hex32(&spki_s)?;
            rt.block_on(async move {
                let mut ch = connect(TransportMode::Quic, addr, spki).await?;
                ch.ctrl_tx
                    .send(ControlMsg::Ping { seq: 0, sent_ms: 0 })
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::time::timeout(Duration::from_secs(5), async {
                    while !ch.bulk_proto_v2.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .map_err(|_| "BLK2 did not negotiate".to_string())?;

                async fn run_down(
                    bytes: usize,
                    use_vclip: bool,
                    ch: &mut mrd_companion::transport::PeerChannel,
                ) -> Result<serde_json::Value, String> {
                    let offer_id = format!("bench-bytes-{bytes}");
                    let expected_sha = sha256_hex(&make_payload(bytes));
                    let max_rtt_ms = Arc::new(AtomicU64::new(0));
                    let pings_ok = Arc::new(AtomicU64::new(0));
                    let mut ping_tick = tokio::time::interval(Duration::from_millis(200));
                    let mut ping_seq = 1u64;
                    let now_ms = || {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0)
                    };

                    let started = Instant::now();
                    if use_vclip {
                        let h = mrd_companion::win::virtual_clipboard::VirtualClipboardHost::start()?;
                        let offer = ClipboardOffer {
                            offer_id: offer_id.clone(),
                            files: vec![ClipboardFileEntry {
                                entry_id: "e0".into(),
                                rel_path: "bench.bin".into(),
                                size: bytes as u64,
                                is_dir: false,
                            }],
                            image: None,
                            total_bytes: bytes as u64,
                        };
                        let (ptx, mut prx) = tokio::sync::mpsc::unbounded_channel();
                        h.publish(offer, ptx, None)?;
                        let (tx_std, rx_std) =
                            std::sync::mpsc::sync_channel::<Result<(Vec<u8>, u64), String>>(1);
                        let reader_thread = std::thread::spawn(move || {
                            use windows::core::PCWSTR;
                            use windows::Win32::Foundation::{S_FALSE, S_OK};
                            use windows::Win32::System::Com::{
                                DVASPECT_CONTENT, FORMATETC, STATFLAG_NONAME, STATSTG,
                                TYMED_ISTREAM,
                            };
                            use windows::Win32::System::LibraryLoader::{
                                GetProcAddress, LoadLibraryW,
                            };
                            use windows::Win32::System::Ole::{
                                OleGetClipboard, OleInitialize, OleUninitialize,
                                ReleaseStgMedium,
                            };
                            let res = (|| -> Result<(Vec<u8>, u64), String> {
                                unsafe {
                                    let _ = OleInitialize(None);
                                    let wide_dll: Vec<u16> =
                                        "user32.dll\0".encode_utf16().collect();
                                    let wide_name: Vec<u16> =
                                        "FileContents\0".encode_utf16().collect();
                                    let hdll = LoadLibraryW(PCWSTR(wide_dll.as_ptr()))
                                        .map_err(|e| e.to_string())?;
                                    let sym = GetProcAddress(
                                        hdll,
                                        windows::core::s!("RegisterClipboardFormatW"),
                                    )
                                    .ok_or("no RegisterClipboardFormatW")?;
                                    let reg: unsafe extern "system" fn(*const u16) -> u32 =
                                        std::mem::transmute(sym);
                                    let cf = reg(wide_name.as_ptr()) as u16;
                                    let obj = OleGetClipboard()
                                        .map_err(|e| format!("OleGetClipboard: {e}"))?;
                                    let fmt = FORMATETC {
                                        cfFormat: cf,
                                        ptd: std::ptr::null_mut(),
                                        dwAspect: DVASPECT_CONTENT.0,
                                        lindex: 0,
                                        tymed: TYMED_ISTREAM.0 as u32,
                                    };
                                    let mut med = obj
                                        .GetData(&fmt)
                                        .map_err(|e| format!("GetData: {e}"))?;
                                    let stm =
                                        med.u.pstm.as_ref().cloned().ok_or("no IStream")?;
                                    let mut stat = STATSTG::default();
                                    stm.Stat(&mut stat, STATFLAG_NONAME)
                                        .map_err(|e| format!("Stat: {e}"))?;
                                    let mut out = Vec::with_capacity(stat.cbSize as usize);
                                    let mut buf = vec![0u8; 64 * 1024];
                                    loop {
                                        let mut got = 0u32;
                                        let hr = stm.Read(
                                            buf.as_mut_ptr() as *mut std::ffi::c_void,
                                            buf.len() as u32,
                                            Some(&mut got),
                                        );
                                        if hr == S_OK && got > 0 {
                                            out.extend_from_slice(&buf[..got as usize]);
                                        } else if hr == S_FALSE {
                                            if got > 0 {
                                                out.extend_from_slice(&buf[..got as usize]);
                                            }
                                            break;
                                        } else {
                                            ReleaseStgMedium(&mut med);
                                            OleUninitialize();
                                            return Err(format!(
                                                "IStream::Read hr=0x{:08X}",
                                                hr.0 as u32
                                            ));
                                        }
                                    }
                                    ReleaseStgMedium(&mut med);
                                    OleUninitialize();
                                    Ok((out, stat.cbSize))
                                }
                            })();
                            let _ = tx_std.send(res);
                        });
                        let req = tokio::time::timeout(Duration::from_secs(5), prx.recv())
                            .await
                            .map_err(|_| "no VirtualPullRequest")?
                            .ok_or("pull_rx closed")?;
                        ch.ctrl_tx
                            .send(ControlMsg::ClipboardPull {
                                offer_id: req.offer_id,
                                want_files: true,
                                want_image: false,
                                entry_id: Some(req.entry_id),
                            })
                            .await
                            .map_err(|e| e.to_string())?;
                        loop {
                            tokio::select! {
                                _ = ping_tick.tick() => {
                                    let _ = ch.ctrl_tx.try_send(ControlMsg::Ping { seq: ping_seq, sent_ms: now_ms() });
                                    ping_seq += 1;
                                }
                                c = ch.ctrl_rx.recv() => {
                                    if let Some(ControlMsg::Pong { sent_ms, .. }) = c {
                                        if sent_ms > 0 {
                                            let rtt = now_ms().saturating_sub(sent_ms);
                                            max_rtt_ms.fetch_max(rtt, Ordering::Relaxed);
                                            pings_ok.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                                b = ch.bulk_rx.recv() => {
                                    let Some(BulkMsg::FileChunk { offset, data, eof, sha256, .. }) = b else {
                                        return Err("bulk_rx closed".into());
                                    };
                                    let _ = req.chunk_tx.send(
                                        mrd_companion::win::virtual_clipboard::VirtualChunk::Data {
                                            offset,
                                            bytes: data,
                                            eof,
                                            sha256,
                                        },
                                    );
                                    if eof { break; }
                                }
                            }
                        }
                        let (got, declared) = tokio::task::spawn_blocking(move || {
                            let r = rx_std.recv().map_err(|_| "reader dropped".to_string())?;
                            let _ = reader_thread.join();
                            r
                        })
                        .await
                        .map_err(|e| e.to_string())??;
                        let elapsed_ms = started.elapsed().as_millis().max(1);
                        let actual_sha = sha256_hex(&got);
                        let ok = declared == bytes as u64
                            && got.len() == bytes
                            && actual_sha == expected_sha;
                        let mbps = (got.len() as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
                        h.clear();
                        return Ok(json!({
                            "dir": "server_to_client_vclip_istream",
                            "bytes": got.len(),
                            "ms": elapsed_ms,
                            "mbps": (mbps * 100.0).round() / 100.0,
                            "sha_ok": ok,
                            "pings_ok": pings_ok.load(Ordering::Relaxed),
                            "max_ping_rtt_ms": max_rtt_ms.load(Ordering::Relaxed),
                        }));
                    }
                    ch.ctrl_tx
                        .send(ControlMsg::ClipboardPull {
                            offer_id: offer_id.clone(),
                            want_files: true,
                            want_image: false,
                            entry_id: Some("e0".into()),
                        })
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut got = Vec::with_capacity(bytes);
                    loop {
                        tokio::select! {
                            _ = ping_tick.tick() => {
                                let _ = ch.ctrl_tx.try_send(ControlMsg::Ping { seq: ping_seq, sent_ms: now_ms() });
                                ping_seq += 1;
                            }
                            c = ch.ctrl_rx.recv() => {
                                if let Some(ControlMsg::Pong { sent_ms, .. }) = c {
                                    if sent_ms > 0 {
                                        let rtt = now_ms().saturating_sub(sent_ms);
                                        max_rtt_ms.fetch_max(rtt, Ordering::Relaxed);
                                        pings_ok.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                            b = ch.bulk_rx.recv() => {
                                let Some(BulkMsg::FileChunk { data, eof, .. }) = b else {
                                    return Err("bulk_rx closed".into());
                                };
                                got.extend_from_slice(&data);
                                if eof { break; }
                            }
                        }
                    }
                    let elapsed_ms = started.elapsed().as_millis().max(1);
                    let ok = got.len() == bytes && sha256_hex(&got) == expected_sha;
                    let mbps = (got.len() as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
                    Ok(json!({
                        "dir": "server_to_client_blk2",
                        "bytes": got.len(),
                        "ms": elapsed_ms,
                        "mbps": (mbps * 100.0).round() / 100.0,
                        "sha_ok": ok,
                        "pings_ok": pings_ok.load(Ordering::Relaxed),
                        "max_ping_rtt_ms": max_rtt_ms.load(Ordering::Relaxed),
                    }))
                }

                async fn run_up(
                    bytes: usize,
                    ch: &mut mrd_companion::transport::PeerChannel,
                ) -> Result<serde_json::Value, String> {
                    let payload = make_payload(bytes);
                    let sha = sha256_hex(&payload);
                    let offer_id = format!("bench-up-{bytes}");
                    let max_rtt_ms = Arc::new(AtomicU64::new(0));
                    let pings_ok = Arc::new(AtomicU64::new(0));
                    let now_ms = || {
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0)
                    };
                    let btx = ch.bulk_tx.clone();
                    let oid_send = offer_id.clone();
                    let sha_send = sha.clone();
                    let started = Instant::now();
                    let sender = tokio::spawn(async move {
                        let mut off = 0usize;
                        while off < payload.len() {
                            let end = (off + CLIPBOARD_BINARY_CHUNK_BYTES).min(payload.len());
                            let eof = end == payload.len();
                            btx.send(BulkMsg::FileChunk {
                                offer_id: oid_send.clone(),
                                entry_id: "e0".into(),
                                rel_path: "bench.bin".into(),
                                offset: off as u64,
                                total_bytes: payload.len() as u64,
                                data: payload[off..end].to_vec(),
                                eof,
                                sha256: eof.then(|| sha_send.clone()),
                            })
                            .await
                            .map_err(|_| "bulk_tx closed".to_string())?;
                            off = end;
                        }
                        Ok::<(), String>(())
                    });
                    let mut ping_tick = tokio::time::interval(Duration::from_millis(200));
                    let mut ping_seq = 1u64;
                    let ack_ok = loop {
                        tokio::select! {
                            _ = ping_tick.tick() => {
                                let _ = ch.ctrl_tx.try_send(ControlMsg::Ping { seq: ping_seq, sent_ms: now_ms() });
                                ping_seq += 1;
                            }
                            c = tokio::time::timeout(Duration::from_secs(90), ch.ctrl_rx.recv()) => {
                                let msg = c.map_err(|_| "upload ack timeout".to_string())?.ok_or("ctrl_rx closed")?;
                                match msg {
                                    ControlMsg::Pong { sent_ms, .. } => {
                                        if sent_ms > 0 {
                                            let rtt = now_ms().saturating_sub(sent_ms);
                                            max_rtt_ms.fetch_max(rtt, Ordering::Relaxed);
                                            pings_ok.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                    ControlMsg::ClipboardTransferDone { ok, message, .. } => {
                                        break (ok, message);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    };
                    sender.await.map_err(|e| e.to_string())??;
                    let elapsed_ms = started.elapsed().as_millis().max(1);
                    let mbps = (bytes as f64 * 8.0) / (elapsed_ms as f64 * 1000.0);
                    Ok(json!({
                        "dir": "client_to_server_blk2",
                        "bytes": bytes,
                        "ms": elapsed_ms,
                        "mbps": (mbps * 100.0).round() / 100.0,
                        "sha_ok": ack_ok.0,
                        "server_msg": ack_ok.1,
                        "pings_ok": pings_ok.load(Ordering::Relaxed),
                        "max_ping_rtt_ms": max_rtt_ms.load(Ordering::Relaxed),
                    }))
                }

                let small = 500 * 1024usize;
                let large = (size_mb as usize) * 1024 * 1024;
                let r1 = run_down(small, false, &mut ch).await?;
                let r2 = run_up(small, &mut ch).await?;
                let r3 = run_down(large, use_virtual_clip, &mut ch).await?;
                let r4 = run_up(large, &mut ch).await?;
                let _ = ch
                    .ctrl_tx
                    .send(ControlMsg::Stop {
                        reason: "bench_done".into(),
                    })
                    .await;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "bulk_proto_v2": true,
                        "results": [r1, r2, r3, r4],
                    }))
                    .unwrap()
                );
                Ok(())
            })
        } else {
            Err("usage: mrd-probe bulk-bench --listen <addr:port> | --connect <addr:port> --spki <hex> [--size-mb 10] [--virtual-clip]".into())
        }
    }

    pub fn run() -> Result<(), String> {
        dxgi::enable_dpi_awareness();
        let raw: Vec<String> = std::env::args().skip(1).collect();
        let command = raw.first().cloned().unwrap_or_default();
        let args = Args(raw);
        match command.as_str() {
            "bulk-bench" => run_bulk_bench(&args),
            "displays" => {
                let displays = dxgi::list_displays().map_err(|e| e.to_string())?;
                let value = json!({
                    "sessionZero": dxgi::is_session_zero(),
                    "inputDesktop": dxgi::input_desktop_name(),
                    "primaryHdr": dxgi::primary_display_hdr_supported(),
                    "anyHdr": dxgi::any_display_hdr_supported(),
                    "displays": displays.iter().map(|d| json!({
                        "index": d.index, "name": d.name, "adapter": d.adapter_name,
                        "width": d.width, "height": d.height, "x": d.x, "y": d.y,
                        "rotation": d.rotation, "dpiScalePercent": d.dpi_scale_percent,
                        "primary": d.primary, "hdr": d.hdr.is_hdr,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "decode-caps" => {
                use mrd_companion::win::mf_dec;
                let _rt = mf::MfRuntime::init().map_err(|e| e.to_string())?;
                let adapter = mf_dec::default_adapter_info();
                let (adapter_name, adapter_vid, adapter_did, legacy_hybrid) = match &adapter {
                    Some((vid, did, name)) => (
                        name.clone(),
                        format!("0x{vid:04x}"),
                        format!("0x{did:04x}"),
                        mf_dec::is_legacy_hybrid_hevc_adapter(*vid, *did),
                    ),
                    None => ("unknown".into(), "0x0000".into(), "0x0000".into(), false),
                };
                let value = json!({
                    "adapter": adapter_name,
                    "adapterVendorId": adapter_vid,
                    "adapterDeviceId": adapter_did,
                    "legacyHybridHevcGpu": legacy_hybrid,
                    "dxvaHevcMain": mf_dec::dxva_profile_supported(&mf_dec::DXVA_HEVC_VLD_MAIN),
                    "dxvaHevcMain10": mf_dec::dxva_profile_supported(&mf_dec::DXVA_HEVC_VLD_MAIN10),
                    "dxvaAv1": mf_dec::dxva_profile_supported(&mf_dec::DXVA_AV1_VLD_PROFILE0),
                    "hevcHwDecode": mf_dec::probe_hevc_hardware_decode_verified(),
                    "hevcP010Decode": mf_dec::probe_hevc_p010_decode_verified(),
                    "hevcYuv444Decode": mf_dec::supports_yuv444_decode(),
                    "av1HwDecode": mf_dec::probe_av1_decode_verified(false),
                    "primaryHdr": dxgi::primary_display_hdr_supported(),
                    "anyHdr": dxgi::any_display_hdr_supported(),
                    "hostHevcP010Encode": mf::probe_hevc_hardware_encode_p010_verified(),
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "encoders" => {
                let _rt = mf::MfRuntime::init().map_err(|e| e.to_string())?;
                let list = mf::enumerate_encoders().map_err(|e| e.to_string())?;
                let value = json!(list
                    .iter()
                    .map(|c| json!({"kind": c.kind.as_str(), "name": c.name}))
                    .collect::<Vec<_>>());
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            "chromas" => {
                // 逐个编码器实测 SPS：协商成功 ≠ 真的输出 4:4:4，这里给出可复现的名字级结论。
                let _rt = mf::MfRuntime::init().map_err(|e| e.to_string())?;
                let cfg = EncoderConfig {
                    width: 640,
                    height: 360,
                    fps: 30,
                    bitrate_bps: 2_000_000,
                    gop: 30,
                    preference: EncoderPreference::Auto,
                    pixel_format: PixelFormat::Yuv444,
                    codec: mrd_companion::video::VideoCodec::H264,
            hdr_transfer: mrd_companion::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
                };
                let mut rows = Vec::new();
                for c in mf::enumerate_encoders().map_err(|e| e.to_string())? {
                    let probe = mf::probe_sps_format(&c, &cfg);
                    rows.push(json!({
                        "name": c.name,
                        "kind": c.kind.as_str(),
                        "profileIdc": probe.map(|p| p.0),
                        "chromaFormatIdc": probe.map(|p| p.1),
                        "sps444": probe.map(|p| p.1 == 3),
                    }));
                }
                println!("{}", serde_json::to_string_pretty(&json!(rows)).unwrap());
                Ok(())
            }
            "record" => record(&args),
            "host" => run_host(&args),
            "viewer" => run_viewer(&args),
            "encode-test" => run_encode_test(&args),
            "gamepad" => run_gamepad(&args),
            "bench-convert" => {
                let w: u32 = args.num("--width", 2560)?;
                let h: u32 = args.num("--height", 1440)?;
                let iters: u32 = args.num("--iters", 30)?;
                let threads: usize = args.num("--threads", 0)?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&super::bench_convert(w, h, iters, threads)).unwrap()
                );
                Ok(())
            }
            "bench-transport" => super::bench_transport::run(&args.0),
            _ => Err(
                "usage: mrd-probe displays | encoders | chromas | gamepad [--pulse-ms 600] | record ... | host ... | viewer ... | bench-convert [--width 2560 --height 1440 --iters 30] | bench-transport --role server|client ..."
                    .into(),
            ),
        }
    }

    /// 真机验收：捕获纹理 → 原生编码器 GPU 直输，校验编码输出与 HDR SEI。
    fn run_encode_test(args: &Args) -> Result<(), String> {
        use mrd_companion::host;
        use mrd_companion::video::{EncoderConfig, EncoderPreference, HdrTransfer};
        let hdr = args.0.iter().any(|a| a == "--hdr");
        if args.0.iter().any(|a| a == "--synthetic") {
            return run_synthetic_encode(args, hdr);
        }
        let window = args.value("--window").map(str::to_string);
        let frames: u32 = args.num("--frames", 45)?;
        let _rt = mf::MfRuntime::init().map_err(|e| e.to_string())?;
        let (info, mut backends) = host::windows_backends_with_window(0, window.clone())?;
        let mut source = (backends.make_source)().map_err(|e| e.to_string())?;
        source.gpu_mode(true).map_err(|e| e.to_string())?;
        if window.is_none() {
            // 先消费静止桌面的 GDI 初始帧，再制造画面更新以进入 DXGI GPU 纹理路径。
            let _ = source.next_frame(300);
            let _ = std::process::Command::new("cmd")
                .args(["/c", "title MobiTrigger & timeout /t 5"])
                .spawn();
            std::thread::sleep(std::time::Duration::from_millis(1000));
        }
        let (w, h) = (info.width & !1, info.height & !1);
        let cfg = EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 8_000_000,
            gop: 60,
            preference: EncoderPreference::Hardware,
            pixel_format: if hdr {
                PixelFormat::P010
            } else {
                PixelFormat::Nv12
            },
            codec: mrd_companion::video::VideoCodec::Hevc,
            hdr_transfer: if hdr {
                HdrTransfer::Pq
            } else {
                HdrTransfer::Sdr
            },
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        let mut enc = (backends.make_encoder)(&cfg).map_err(|e| e.to_string())?;
        let mut fresh = 0u32;
        let mut packets = 0usize;
        let mut bytes = 0usize;
        let mut keyframes = 0usize;
        let mut sei_frames = 0usize;
        let mut texture_frames = 0usize;
        let mut encode_errors: Vec<String> = Vec::new();
        let mut ticks = 0u32;
        while fresh < frames && ticks < frames.saturating_mul(4) {
            ticks += 1;
            let status = source.next_frame(200).map_err(|e| e.to_string())?;
            if matches!(status, mrd_companion::video::FrameStatus::Fresh) {
                fresh += 1;
            } else if fresh == 0 {
                continue;
            }
            let pts = (fresh as i64) * 333_333;
            let res = if let Some(texture) = source.texture() {
                texture_frames += 1;
                enc.configure_dynamic_hdr(hdr, 1000);
                if hdr {
                    if let Some(st) = enc.analyze_texture(&texture) {
                        let meta = mrd_companion::hdr_meta::DynamicHdrMeta::from_stats(st, 1000)
                            .expect("stats");
                        enc.push_sei(mrd_companion::hdr_meta::build_hdr10plus_sei_nal(&meta));
                        enc.push_sei(mrd_companion::hdr_meta::build_hdr_vivid_sei_nal(&meta));
                    }
                }
                enc.encode_texture(&texture, pts)
            } else {
                enc.encode(&source.frame().data, pts)
            };
            match res {
                Ok(out) => {
                    for f in out {
                        packets += 1;
                        bytes += f.data.len();
                        if f.keyframe {
                            keyframes += 1;
                        }
                        if super::has_hevc_sei(&f.data) {
                            sei_frames += 1;
                        }
                    }
                }
                Err(e) => encode_errors.push(e.to_string()),
            }
        }
        let mut flushed = 0usize;
        if let Ok(out) = enc.flush() {
            flushed = out.len();
            packets += out.len();
        }
        let out = json!({
            "encoder": enc.name(),
            "width": w,
            "height": h,
            "hdr": hdr,
            "window": window,
            "sourceHdr": info.hdr.is_hdr,
            "fresh": fresh,
            "textureFrames": texture_frames,
            "packets": packets,
            "flushed": flushed,
            "bytes": bytes,
            "keyframes": keyframes,
            "seiFrames": sei_frames,
            "encodeErrors": encode_errors,
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        Ok(())
    }

    /// 使用合成 D3D11 纹理验证 NVENC 纹理直输（SDR BGRA8 零拷贝 / HDR FP16 经 Compute 转 P010）。
    fn run_synthetic_encode(args: &Args, hdr: bool) -> Result<(), String> {
        use mrd_companion::host;
        use mrd_companion::video::{EncoderConfig, EncoderPreference, HdrTransfer};
        use windows::core::Interface;
        use windows::Win32::Graphics::Direct3D11::*;
        use windows::Win32::Graphics::Dxgi::Common::{
            DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_R16G16B16A16_FLOAT, DXGI_SAMPLE_DESC,
        };
        let frames: u32 = args.num("--frames", 5)?;
        let yuv444 = args.0.iter().any(|a| a == "--yuv444");
        let decode_check = args.0.iter().any(|a| a == "--decode");
        if yuv444 && hdr {
            return Err("--yuv444 and --hdr cannot be combined".into());
        }
        let codec = match args.value("--codec").unwrap_or("hevc") {
            "h264" => mrd_companion::video::VideoCodec::H264,
            "av1" => mrd_companion::video::VideoCodec::Av1,
            _ => mrd_companion::video::VideoCodec::Hevc,
        };
        let (w, h) = (640u32, 360u32);
        let _rt = mf::MfRuntime::init().map_err(|e| e.to_string())?;
        let (_info, mut backends) = host::windows_backends_with_window(0, None)?;
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                None,
                windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE,
                windows::Win32::Foundation::HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT
                    | if decode_check {
                        D3D11_CREATE_DEVICE_VIDEO_SUPPORT
                    } else {
                        D3D11_CREATE_DEVICE_FLAG(0)
                    },
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
        }
        let device = device.ok_or("D3D11 device null")?;
        if decode_check {
            unsafe {
                let _ = context
                    .ok_or("D3D11 context null")?
                    .cast::<ID3D11Multithread>()
                    .map_err(|e| format!("ID3D11Multithread: {e}"))?
                    .SetMultithreadProtected(true);
            }
        }
        let mut tex = None;
        unsafe {
            device
                .CreateTexture2D(
                    &D3D11_TEXTURE2D_DESC {
                        Width: w,
                        Height: h,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: if hdr {
                            DXGI_FORMAT_R16G16B16A16_FLOAT
                        } else {
                            DXGI_FORMAT_B8G8R8A8_UNORM
                        },
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_DEFAULT,
                        BindFlags: (D3D11_BIND_SHADER_RESOURCE.0 | D3D11_BIND_RENDER_TARGET.0)
                            as u32,
                        CPUAccessFlags: 0,
                        MiscFlags: 0,
                    },
                    None,
                    Some(&mut tex),
                )
                .map_err(|e| format!("CreateTexture2D: {e}"))?;
        }
        let tex = tex.ok_or("synthetic texture null")?;
        let mut pixels: Vec<u8> = if hdr {
            // scRGB FP16：中间亮区 2.0，高光块 8.0，用于直方图和动态 HDR 元数据。
            let mut v = Vec::with_capacity((w * h * 8) as usize);
            for y in 0..h {
                for x in 0..w {
                    let val: f32 = if (x / 80 + y / 60) % 2 == 0 { 2.0 } else { 8.0 };
                    let half: u16 = if val > 4.0 { 0x4800 } else { 0x4000 };
                    v.extend_from_slice(&half.to_le_bytes());
                    v.extend_from_slice(&half.to_le_bytes());
                    v.extend_from_slice(&half.to_le_bytes());
                    v.extend_from_slice(&0x3C00u16.to_le_bytes());
                }
            }
            v
        } else {
            vec![0x80; (w * h * 4) as usize]
        };
        // UpdateSubresource 通过立即上下文提交。
        if let Ok(ctx) = unsafe { device.GetImmediateContext() } {
            unsafe {
                ctx.UpdateSubresource(
                    &tex,
                    0,
                    None,
                    pixels.as_ptr().cast(),
                    if hdr { w * 8 } else { w * 4 },
                    0,
                );
            }
        }
        let cfg = EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 4_000_000,
            gop: 60,
            preference: EncoderPreference::Hardware,
            pixel_format: if yuv444 {
                PixelFormat::Yuv444
            } else if hdr {
                PixelFormat::P010
            } else {
                PixelFormat::Nv12
            },
            codec,
            hdr_transfer: if hdr {
                HdrTransfer::Pq
            } else {
                HdrTransfer::Sdr
            },
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        // 4:4:4 走 CPU 平面输入：用高饱和细棋盘同时区分 U/V，避免灰帧掩盖色度错误。
        let mut plane444 = Vec::new();
        if yuv444 {
            plane444 = vec![0u8; (w * h * 3) as usize];
            let px = (w * h) as usize;
            for y in 0..h as usize {
                for x in 0..w as usize {
                    let i = y * w as usize + x;
                    let on = ((x / 8) + (y / 8)) % 2 == 0;
                    plane444[i] = if on { 235 } else { 16 };
                    plane444[px + i] = if on { 240 } else { 16 };
                    plane444[px * 2 + i] = if on { 16 } else { 240 };
                }
            }
        }
        let mut enc = (backends.make_encoder)(&cfg).map_err(|e| e.to_string())?;
        let mut packets = 0usize;
        let mut bytes = 0usize;
        let mut keyframes = 0usize;
        let mut sei_frames = 0usize;
        let mut errors = Vec::new();
        let mut meta_frames = 0usize;
        let mut sps444: Option<(u8, u32)> = None;
        let mut stream_bytes: Vec<u8> = Vec::new();
        let mut encoded_packets: Vec<Vec<u8>> = Vec::new();
        for i in 0..frames {
            enc.configure_dynamic_hdr(hdr, 1000);
            if hdr {
                if let Some(st) = enc.analyze_texture(&tex) {
                    if let Some(meta) =
                        mrd_companion::hdr_meta::DynamicHdrMeta::from_stats(st, 1000)
                    {
                        meta_frames += 1;
                        enc.push_sei(mrd_companion::hdr_meta::build_hdr10plus_sei_nal(&meta));
                        enc.push_sei(mrd_companion::hdr_meta::build_hdr_vivid_sei_nal(&meta));
                    }
                }
            }
            let sent = if yuv444 {
                enc.encode(&plane444, i as i64 * 333_333)
            } else {
                enc.encode_texture(&tex, i as i64 * 333_333)
            };
            match sent {
                Ok(out) => {
                    for f in out {
                        packets += 1;
                        bytes += f.data.len();
                        if f.keyframe {
                            keyframes += 1;
                        }
                        if yuv444 {
                            stream_bytes.extend_from_slice(&f.data);
                        }
                        if decode_check {
                            encoded_packets.push(f.data.to_vec());
                        }
                        if yuv444 && keyframes == 1 && !f.data.is_empty() {
                            // 报告参数集真实 chroma_format_idc，防止编码器静默降级 4:2:0。
                            for range in mrd_companion::annexb::nal_units(&f.data) {
                                let nal = &f.data[range];
                                if codec == mrd_companion::video::VideoCodec::H264 {
                                    if mrd_companion::annexb::nal_type(nal)
                                        == Some(mrd_companion::annexb::NAL_SPS)
                                    {
                                        if let Some((profile, chroma)) =
                                            mrd_companion::annexb::sps_facts(nal)
                                        {
                                            sps444 = Some((profile, chroma));
                                        }
                                        break;
                                    }
                                } else if codec == mrd_companion::video::VideoCodec::Hevc
                                    && mrd_companion::annexb::hevc_nal_type(nal)
                                        == Some(mrd_companion::annexb::HEVC_NAL_SPS)
                                {
                                    if let Some(chroma) =
                                        mrd_companion::annexb::hevc_sps_chroma_format(nal)
                                    {
                                        sps444 = Some((0, chroma));
                                    }
                                    break;
                                }
                            }
                        }
                        let has_hdr_meta = if codec == mrd_companion::video::VideoCodec::Av1 {
                            super::has_av1_metadata_obu(&f.data)
                        } else {
                            super::has_hevc_sei(&f.data)
                        };
                        if has_hdr_meta {
                            sei_frames += 1;
                        }
                    }
                }
                Err(e) => errors.push(e.to_string()),
            }
        }
        if let Ok(out) = enc.flush() {
            packets += out.len();
            if yuv444 {
                for f in &out {
                    stream_bytes.extend_from_slice(&f.data);
                }
            }
        }
        if yuv444 {
            if let Some(path) = args.value("--output") {
                std::fs::write(path, &stream_bytes).map_err(|e| format!("write {path}: {e}"))?;
            }
        }
        let mut decoded_frames = 0usize;
        let mut decode_errors: Vec<String> = Vec::new();
        let mut decoded_pixel_format: Option<String> = None;
        if decode_check {
            match mrd_companion::win::mf_dec::MfH264Decoder::open_with_codec_and_format(
                &device,
                codec,
                if yuv444 {
                    mrd_companion::video::PixelFormat::Yuv444
                } else {
                    mrd_companion::video::PixelFormat::Nv12
                },
                w,
                h,
            ) {
                Ok(mut decoder) => {
                    let mut pts = 0i64;
                    for pkt in &encoded_packets {
                        match decoder.decode(pkt, pts) {
                            Ok(surfaces) => {
                                for surface in surfaces {
                                    decoded_frames += 1;
                                    decoded_pixel_format =
                                        Some(surface.pixel_format.as_str().to_string());
                                    if !surface.hw_d3d11 {
                                        decode_errors
                                            .push("decoder returned non-D3D11 surface".into());
                                    }
                                }
                            }
                            Err(e) => decode_errors.push(e),
                        }
                        pts += 333_333;
                    }
                }
                Err(e) => decode_errors.push(format!("open: {e}")),
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "encoder": enc.name(),
                "synthetic": true,
                "hdr": hdr,
                "pixelFormat": if yuv444 { "yuv444" } else if hdr { "p010" } else { "nv12" },
                "spsProfileIdc": sps444.map(|p| p.0),
                "spsChromaFormatIdc": sps444.map(|p| p.1),
                "packets": packets,
                "bytes": bytes,
                "keyframes": keyframes,
                "metaFrames": meta_frames,
                "seiFrames": sei_frames,
                "encodeErrors": errors,
                "decodeChecked": decode_check,
                "decodedFrames": decoded_frames,
                "decodedPixelFormat": decoded_pixel_format,
                "decodeErrors": decode_errors,
            }))
            .unwrap()
        );
        let _ = &mut pixels;
        Ok(())
    }

    /// 真机验收：探测 ViGEmBus 并（若可用）把一个虚拟手柄插入系统，脉冲一次 A 键与左摇杆。
    fn run_gamepad(args: &Args) -> Result<(), String> {
        use mrd_companion::gamepad::{injection_supported, SystemGamepadInjector, PAD_A};
        use mrd_companion::peripherals::GamepadState;

        let pulse_ms: u64 = args.num("--pulse-ms", 600)?;
        let supported = injection_supported();
        let mut pad = SystemGamepadInjector::probe();
        let backend = pad.as_ref().map(|p| p.backend_name().to_string());
        let mut pulses = 0u32;
        if pad.is_some() {
            let neutral = GamepadState {
                index: 0,
                buttons: 0,
                lx: 0,
                ly: 0,
                rx: 0,
                ry: 0,
                lt: 0,
                rt: 0,
            };
            let pressed = GamepadState {
                buttons: PAD_A,
                lx: 20_000,
                ly: -20_000,
                ..neutral
            };
            for _ in 0..2 {
                if let Some(p) = pad.as_mut() {
                    p.report(&pressed).map_err(|e| format!("report: {e}"))?;
                    pulses += 1;
                    std::thread::sleep(Duration::from_millis(pulse_ms));
                    p.report(&neutral).map_err(|e| format!("report: {e}"))?;
                }
            }
            if let Some(p) = pad.as_mut() {
                let _ = p.release();
            }
        }
        let value = json!({
            "injectionSupported": supported,
            "backend": backend,
            "pulses": pulses,
        });
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        Ok(())
    }

    fn run_host(args: &Args) -> Result<(), String> {
        use mrd_companion::host::{self, HostOptions};
        use mrd_companion::transport::TransportMode;

        let display: u32 = args.num("--display", 0)?;
        let bind_str = args.value("--bind").unwrap_or("0.0.0.0:0");
        let bind_addr: std::net::SocketAddr = bind_str
            .parse()
            .map_err(|_| format!("invalid --bind: {bind_str}"))?;
        let transport = match args.value("--transport") {
            None => TransportMode::Quic,
            Some(v) => TransportMode::parse(v).ok_or("--transport must be quic|tcp")?,
        };
        let seconds: u64 = args.num("--seconds", 300)?;
        let allow_control = args.0.iter().any(|a| a == "--allow-control");
        let window = args.value("--window").map(str::to_string);
        let max_width: u32 = args.num("--max-width", 1280)?;
        let max_height: u32 = args.num("--max-height", 720)?;
        let synthetic = args.value("--source") == Some("synthetic");
        let (_info, mut backends) = host::windows_backends_with_window(display, window)?;
        if synthetic {
            let (sw, sh) = (max_width, max_height);
            backends.make_source = Box::new(move || {
                let source: Box<dyn FrameSource> = Box::new(super::SyntheticSource::new(sw, sh));
                Ok(source)
            });
        }
        let opts = HostOptions {
            bind_addr,
            advertise_ip: args.value("--advertise-ip").map(str::to_string),
            display,
            width: max_width,
            height: max_height,
            fps: args.num("--fps", 30)?,
            bitrate_bps: args.num("--bitrate", 3_000_000)?,
            gop: args.num("--gop", 60)?,
            allow_control,
            transport,
            audit_path: args
                .value("--audit-log")
                .map(std::path::PathBuf::from)
                .or_else(mrd_companion::audit::AuditLog::default_path),
            ..Default::default()
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async move {
            let mut handle = host::start_host(opts, backends).await?;
            let info = json!({
                "ok": true,
                "sessionId": handle.session_id,
                "listenAddr": handle.listen_addr.to_string(),
                "panelUrl": handle.panel_url,
                "transport": handle.transport.as_str(),
                "allowControl": handle.allow_control,
                "expiresAtMs": handle.expires_at_ms(),
                "inviteTtlSeconds": handle.invite_ttl_ms() / 1000,
                "invite": handle.invite_string,
            });
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            let snap = handle.snapshot();
            handle.stop();
            eprintln!("stopped: {}", serde_json::to_string(&snap).unwrap());
            Ok(())
        })
    }

    fn run_viewer(args: &Args) -> Result<(), String> {
        use mrd_companion::transport::TransportMode;
        use mrd_companion::viewer::{self, WindowLaunchMode};

        let invite = args.value("--invite").ok_or("--invite is required")?;
        let native = args.0.iter().any(|a| a == "--native");
        let transport = match args.value("--transport") {
            None => None,
            Some(v) => Some(TransportMode::parse(v).ok_or("--transport must be quic|tcp")?),
        };
        let seconds: u64 = args.num("--seconds", 300)?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async move {
            let mode = if native {
                WindowLaunchMode::Native
            } else {
                WindowLaunchMode::None
            };
            let mut handle = viewer::open_viewer_with_mode(invite, transport, mode, None).await?;
            let info = json!({
                "ok": true,
                "sessionId": handle.session_id,
                "viewerUrl": handle.viewer_url,
                "transport": handle.transport.as_str(),
                "launchedMode": handle.launched_mode,
                "fallbackReason": handle.fallback_reason,
                "width": handle.width,
                "height": handle.height,
                "fps": handle.fps,
                "permissions": handle.permissions,
            });
            println!("{}", serde_json::to_string_pretty(&info).unwrap());
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            let snap = handle.snapshot();
            handle.stop();
            eprintln!("stopped: {}", serde_json::to_string(&snap).unwrap());
            Ok(())
        })
    }

    fn record(args: &Args) -> Result<(), String> {
        let out_path = args.value("--out").ok_or("--out is required")?.to_string();
        let seconds: u64 = args.num("--seconds", 10)?;
        let display: u32 = args.num("--display", 0)?;
        let cfg = PipelineConfig {
            fps: args.num("--fps", 30)?,
            max_width: args.num("--max-width", 1280)?,
            max_height: args.num("--max-height", 720)?,
            bitrate_bps: args.num("--bitrate", 3_000_000)?,
            gop: args.num("--gop", 60)?,
            preference: match args.value("--encoder") {
                None => EncoderPreference::Auto,
                Some(v) => EncoderPreference::parse(v).ok_or("--encoder must be auto|hw|sw")?,
            },
            // `--chroma 444`：真 4:4:4 录一段，用来肉眼对比文字边缘；默认 4:2:0。
            pixel_format: match args.value("--chroma") {
                None | Some("420") => PixelFormat::Nv12,
                Some("444") => PixelFormat::Yuv444,
                Some(_) => return Err("--chroma must be 420|444".into()),
            },
            codec: match args.value("--codec") {
                None => mrd_companion::video::VideoCodec::H264,
                Some(v) => {
                    mrd_companion::video::VideoCodec::parse(v).ok_or("--codec must be h264|hevc")?
                }
            },
        };
        let sample_secs: u64 = args.num("--sample-secs", 5)?;
        if !(1..=144).contains(&cfg.fps) {
            return Err("--fps must be 1..=144".into());
        }

        let file =
            std::fs::File::create(&out_path).map_err(|e| format!("create {out_path}: {e}"))?;
        let mut writer = std::io::BufWriter::new(file);

        let stop = Arc::new(AtomicBool::new(false));
        let samples = Arc::new(std::sync::Mutex::new(Vec::<(u64, f64)>::new()));
        let sampler = {
            let (stop, samples) = (stop.clone(), samples.clone());
            let started = Instant::now();
            std::thread::spawn(move || {
                let mut next = Duration::from_secs(sample_secs.max(1));
                while !stop.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(200));
                    if started.elapsed() >= next {
                        samples
                            .lock()
                            .unwrap()
                            .push((started.elapsed().as_secs(), working_set_mb()));
                        next += Duration::from_secs(sample_secs.max(1));
                    }
                }
            })
        };

        let cpu_before = cpu_seconds();
        let started = Instant::now();
        let synthetic = args.value("--source") == Some("synthetic");
        let result = pipeline::run(
            cfg,
            if synthetic {
                let (sw, sh) = (cfg.max_width, cfg.max_height);
                Box::new(move || {
                    let source: Box<dyn FrameSource> =
                        Box::new(super::SyntheticSource::new(sw, sh));
                    Ok(source)
                }) as mrd_companion::pipeline::SourceFactory
            } else {
                Box::new(move || {
                    let source: Box<dyn FrameSource> = Box::new(dxgi::Capturer::new(display)?);
                    Ok(source)
                }) as mrd_companion::pipeline::SourceFactory
            },
            Box::new(|c: &EncoderConfig| mf::open_encoder(c)),
            Box::new(move |frame| writer.write_all(&frame.data)),
            Duration::from_secs(seconds),
            stop.clone(),
        );
        stop.store(true, Ordering::Relaxed);
        let _ = sampler.join();
        let wall = started.elapsed().as_secs_f64();
        let cpu = cpu_seconds() - cpu_before;

        match result {
            Ok(stats) => {
                let samples = samples.lock().unwrap().clone();
                let value = json!({
                    "ok": true,
                    "out": out_path,
                    "wallSeconds": wall,
                    "cpuSeconds": cpu,
                    "cpuPercentOfOneCore": cpu / wall * 100.0,
                    "workingSetMbEnd": working_set_mb(),
                    "workingSetMbSamples": samples.iter().map(|(t, mb)| json!({"t": t, "mb": mb})).collect::<Vec<_>>(),
                    "stats": stats,
                });
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Ok(())
            }
            Err(e) => {
                let value = json!({"ok": false, "code": e.code(), "message": e.to_string()});
                println!("{}", serde_json::to_string_pretty(&value).unwrap());
                Err(format!("{}: {e}", e.code()))
            }
        }
    }
}

/// 开发期传输基准工具：在真实网络/TUN 路径上对照 TCP vs QUIC（Cubic/BBR、GSO、MTU、窗口），
/// 同步测量吞吐、丢包/拥塞事件以及并发控制流 Ping 延迟分位数。
#[cfg(windows)]
mod bench_transport {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use mrd_companion::session::EphemeralCert;
    use mrd_companion::transport::{client_tls_config_tofu, server_tls_config};
    use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
    use quinn::{
        congestion, ClientConfig, Endpoint, MtuDiscoveryConfig, ServerConfig, TransportConfig,
        VarInt,
    };
    use rustls::pki_types::ServerName;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct Params {
        role: String,
        mode: String,
        listen: SocketAddr,
        connect: SocketAddr,
        cc: String,
        gso: bool,
        max_mtu: u16,
        initial_rtt_ms: u64,
        init_win_kb: u64,
        stream_rwnd_kb: u32,
        recv_win_kb: u32,
        send_win_kb: u64,
        secs: u64,
        target_mbps: u32,
        frame_kb: usize,
        idr_kb: usize,
        idr_every: u32,
        fps: u32,
    }

    fn arg_val<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(String::as_str)
    }

    fn arg_num<T: std::str::FromStr>(args: &[String], name: &str, default: T) -> Result<T, String> {
        match arg_val(args, name) {
            None => Ok(default),
            Some(v) => v
                .parse()
                .map_err(|_| format!("invalid value for {name}: {v}")),
        }
    }

    fn make_tc(p: &Params) -> Arc<TransportConfig> {
        let mut tc = TransportConfig::default();
        tc.keep_alive_interval(Some(Duration::from_secs(5)));
        tc.max_idle_timeout(Some(Duration::from_secs(30).try_into().unwrap()));
        tc.initial_rtt(Duration::from_millis(p.initial_rtt_ms.max(1)));
        tc.initial_mtu(1200);
        if p.max_mtu <= 1200 {
            tc.mtu_discovery_config(None);
        } else {
            let mut mtu_cfg = MtuDiscoveryConfig::default();
            mtu_cfg.upper_bound(p.max_mtu);
            tc.mtu_discovery_config(Some(mtu_cfg));
        }
        tc.enable_segmentation_offload(p.gso);
        tc.receive_window(VarInt::from_u32(p.recv_win_kb.max(64) * 1024));
        tc.stream_receive_window(VarInt::from_u32(p.stream_rwnd_kb.max(64) * 1024));
        tc.send_window(p.send_win_kb.max(64) * 1024);
        match p.cc.as_str() {
            "bbr" => {
                let mut cfg = congestion::BbrConfig::default();
                if p.init_win_kb > 0 {
                    cfg.initial_window(p.init_win_kb * 1024);
                }
                tc.congestion_controller_factory(Arc::new(cfg));
            }
            _ => {
                let mut cfg = congestion::CubicConfig::default();
                if p.init_win_kb > 0 {
                    cfg.initial_window(p.init_win_kb * 1024);
                }
                tc.congestion_controller_factory(Arc::new(cfg));
            }
        }
        Arc::new(tc)
    }

    fn pct(samples: &mut [f64], p: f64) -> f64 {
        if samples.is_empty() {
            return 0.0;
        }
        samples.sort_by(|a, b| a.total_cmp(b));
        let idx = ((samples.len() as f64 * p).ceil() as usize)
            .saturating_sub(1)
            .min(samples.len() - 1);
        (samples[idx] * 100.0).round() / 100.0
    }

    pub fn run(args: &[String]) -> Result<(), String> {
        let p = Params {
            role: arg_val(args, "--role").unwrap_or("client").to_string(),
            mode: arg_val(args, "--mode")
                .unwrap_or("quic")
                .to_ascii_lowercase(),
            listen: arg_val(args, "--listen")
                .unwrap_or("0.0.0.0:47950")
                .parse()
                .map_err(|e| format!("bad --listen: {e}"))?,
            connect: arg_val(args, "--connect")
                .unwrap_or("127.0.0.1:47950")
                .parse()
                .map_err(|e| format!("bad --connect: {e}"))?,
            cc: arg_val(args, "--cc")
                .unwrap_or("cubic")
                .to_ascii_lowercase(),
            gso: arg_num::<u8>(args, "--gso", 1)? != 0,
            max_mtu: arg_num(args, "--max-mtu", 1452)?,
            initial_rtt_ms: arg_num(args, "--initial-rtt-ms", 333)?,
            init_win_kb: arg_num(args, "--init-win-kb", 0)?,
            stream_rwnd_kb: arg_num(args, "--stream-rwnd-kb", 256)?,
            recv_win_kb: arg_num(args, "--recv-win-kb", 1024)?,
            send_win_kb: arg_num(args, "--send-win-kb", 512)?,
            secs: arg_num(args, "--secs", 8)?,
            target_mbps: arg_num(args, "--target-mbps", 20)?,
            frame_kb: arg_num(args, "--frame-kb", 40)?,
            idr_kb: arg_num(args, "--idr-kb", 250)?,
            idr_every: arg_num(args, "--idr-every", 60)?,
            fps: arg_num(args, "--fps", 60)?,
        };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        rt.block_on(async move {
            match (p.role.as_str(), p.mode.as_str()) {
                ("server", "quic") => server_quic(p).await,
                ("client", "quic") => client_quic(p).await,
                ("server", "tcp") => server_tcp(p).await,
                ("client", "tcp") => client_tcp(p).await,
                _ => Err(format!("unsupported role={} mode={}", p.role, p.mode)),
            }
        })
    }

    async fn server_quic(p: Params) -> Result<(), String> {
        let cert = EphemeralCert::generate()?;
        let tls = server_tls_config(&cert)?;
        let crypto =
            QuicServerConfig::try_from(tls).map_err(|e| format!("quic server config: {e}"))?;
        let mut cfg = ServerConfig::with_crypto(Arc::new(crypto));
        cfg.transport_config(make_tc(&p));
        let ep = Endpoint::server(cfg, p.listen).map_err(|e| format!("bind {}: {e}", p.listen))?;
        let incoming = tokio::time::timeout(Duration::from_secs(30), ep.accept())
            .await
            .map_err(|_| "accept timeout".to_string())?
            .ok_or_else(|| "endpoint closed".to_string())?;
        let conn = incoming.await.map_err(|e| format!("accept hs: {e}"))?;
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| format!("accept_bi: {e}"))?;
        let _ = ctrl_send.set_priority(10);

        let echo = tokio::spawn(async move {
            let mut buf = [0u8; 16];
            while ctrl_recv.read_exact(&mut buf).await.is_ok() {
                if ctrl_send.write_all(&buf).await.is_err() {
                    break;
                }
            }
        });

        let mut uni = conn
            .open_uni()
            .await
            .map_err(|e| format!("open_uni: {e}"))?;
        let _ = uni.set_priority(0);
        let p_bytes = (p.frame_kb.max(1) * 1024).min(2 * 1024 * 1024);
        let idr_bytes = (p.idr_kb.max(1) * 1024).min(2 * 1024 * 1024);
        let p_buf = vec![0x42u8; p_bytes];
        let idr_buf = vec![0x65u8; idr_bytes];

        let started = Instant::now();
        let dur = Duration::from_secs(p.secs.max(1));
        let interval = Duration::from_micros(1_000_000 / p.fps.max(1) as u64);
        let target_bytes_per_sec = (p.target_mbps as f64) * 1_000_000.0 / 8.0;
        let mut next_tick = Instant::now();
        let mut frames = 0u64;
        let mut bytes = 0u64;
        let mut slow_writes = 0u64;
        let mut max_write_ms = 0.0f64;

        while started.elapsed() < dur {
            let is_idr = p.idr_every > 0 && frames.is_multiple_of(p.idr_every as u64);
            let payload = if is_idr { &idr_buf } else { &p_buf };
            let now = Instant::now();
            if next_tick > now {
                tokio::time::sleep(next_tick - now).await;
            }
            let mut hdr = [0u8; 9];
            hdr[0] = u8::from(is_idr);
            hdr[1..5].copy_from_slice(&(frames as u32).to_be_bytes());
            hdr[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            let w0 = Instant::now();
            if uni.write_all(&hdr).await.is_err() || uni.write_all(payload).await.is_err() {
                break;
            }
            let wms = w0.elapsed().as_secs_f64() * 1000.0;
            if wms >= 100.0 {
                slow_writes += 1;
            }
            if wms > max_write_ms {
                max_write_ms = wms;
            }
            frames += 1;
            bytes += (hdr.len() + payload.len()) as u64;
            let frame_pace = if target_bytes_per_sec > 0.0 {
                Duration::from_secs_f64(payload.len() as f64 / target_bytes_per_sec)
            } else {
                interval
            };
            next_tick = next_tick.max(Instant::now() - interval) + frame_pace.max(interval);
        }
        let _ = uni.finish();
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let st = conn.stats();
        echo.abort();
        conn.close(VarInt::from_u32(0), b"done");
        ep.wait_idle().await;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "role": "server",
                "mode": "quic",
                "cc": p.cc,
                "gso": p.gso,
                "maxMtu": p.max_mtu,
                "initWinKb": p.init_win_kb,
                "streamRwndKb": p.stream_rwnd_kb,
                "recvWinKb": p.recv_win_kb,
                "sendWinKb": p.send_win_kb,
                "elapsedSec": (elapsed * 100.0).round() / 100.0,
                "framesSent": frames,
                "bytesSent": bytes,
                "txMbps": ((bytes as f64 * 8.0 / elapsed / 1_000_000.0) * 100.0).round() / 100.0,
                "slowWritesOver100ms": slow_writes,
                "maxWriteMs": (max_write_ms * 100.0).round() / 100.0,
                "path": {
                    "rttMs": (st.path.rtt.as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                    "cwnd": st.path.cwnd,
                    "congestionEvents": st.path.congestion_events,
                    "lostPackets": st.path.lost_packets,
                    "lostBytes": st.path.lost_bytes,
                    "sentPackets": st.path.sent_packets,
                    "currentMtu": st.path.current_mtu,
                    "blackHoles": st.path.black_holes_detected,
                },
                "udpTxDatagrams": st.udp_tx.datagrams,
                "udpTxIos": st.udp_tx.ios,
            }))
            .unwrap()
        );
        Ok(())
    }

    async fn client_quic(p: Params) -> Result<(), String> {
        let (tls, _) = client_tls_config_tofu()?;
        let crypto =
            QuicClientConfig::try_from(tls).map_err(|e| format!("quic client config: {e}"))?;
        let mut cfg = ClientConfig::new(Arc::new(crypto));
        cfg.transport_config(make_tc(&p));
        let mut ep = Endpoint::client("0.0.0.0:0".parse().unwrap())
            .map_err(|e| format!("client ep: {e}"))?;
        ep.set_default_client_config(cfg);
        let conn = tokio::time::timeout(
            Duration::from_secs(10),
            ep.connect(p.connect, "mobihop-rd.local")
                .map_err(|e| format!("connect init: {e}"))?,
        )
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect: {e}"))?;
        let (mut ctrl_send, mut ctrl_recv) =
            conn.open_bi().await.map_err(|e| format!("open_bi: {e}"))?;
        let _ = ctrl_send.set_priority(10);

        let ping_task = tokio::spawn(async move {
            let mut rtts = Vec::<f64>::new();
            let mut seq = 0u64;
            let origin = Instant::now();
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                let t_us = origin.elapsed().as_micros() as u64;
                let mut msg = [0u8; 16];
                msg[0..8].copy_from_slice(&seq.to_be_bytes());
                msg[8..16].copy_from_slice(&t_us.to_be_bytes());
                if ctrl_send.write_all(&msg).await.is_err() {
                    break;
                }
                let mut echo = [0u8; 16];
                if ctrl_recv.read_exact(&mut echo).await.is_err() {
                    break;
                }
                let sent_us = u64::from_be_bytes(echo[8..16].try_into().unwrap());
                let now_us = origin.elapsed().as_micros() as u64;
                rtts.push(now_us.saturating_sub(sent_us) as f64 / 1000.0);
                seq += 1;
            }
            rtts
        });

        let mut uni = tokio::time::timeout(Duration::from_secs(10), conn.accept_uni())
            .await
            .map_err(|_| "accept_uni timeout".to_string())?
            .map_err(|e| format!("accept_uni: {e}"))?;
        let started = Instant::now();
        let mut frames = 0u64;
        let mut bytes = 0u64;
        let mut hdr = [0u8; 9];
        let mut scratch = vec![0u8; 64 * 1024];
        while uni.read_exact(&mut hdr).await.is_ok() {
            let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
            if len == 0 || len > 4 * 1024 * 1024 {
                break;
            }
            if scratch.len() < len {
                scratch.resize(len, 0);
            }
            if uni.read_exact(&mut scratch[..len]).await.is_err() {
                break;
            }
            frames += 1;
            bytes += (hdr.len() + len) as u64;
        }
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let st = conn.stats();
        conn.close(VarInt::from_u32(0), b"done");
        let mut rtts = ping_task.await.unwrap_or_default();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "role": "client",
                "mode": "quic",
                "elapsedSec": (elapsed * 100.0).round() / 100.0,
                "framesRecv": frames,
                "bytesRecv": bytes,
                "rxMbps": ((bytes as f64 * 8.0 / elapsed / 1_000_000.0) * 100.0).round() / 100.0,
                "pingSamples": rtts.len(),
                "pingP50Ms": pct(&mut rtts, 0.50),
                "pingP95Ms": pct(&mut rtts, 0.95),
                "pingP99Ms": pct(&mut rtts, 0.99),
                "pingMaxMs": pct(&mut rtts, 1.00),
                "clientPathRttMs": (st.path.rtt.as_secs_f64() * 1000.0 * 100.0).round() / 100.0,
                "clientCurrentMtu": st.path.current_mtu,
            }))
            .unwrap()
        );
        Ok(())
    }

    async fn server_tcp(p: Params) -> Result<(), String> {
        let cert = EphemeralCert::generate()?;
        let tls = server_tls_config(&cert)?;
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind(p.listen)
            .await
            .map_err(|e| format!("tcp bind: {e}"))?;
        let (stream, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
            .await
            .map_err(|_| "tcp accept timeout".to_string())?
            .map_err(|e| format!("tcp accept: {e}"))?;
        let _ = stream.set_nodelay(true);
        let tls_stream = acceptor
            .accept(stream)
            .await
            .map_err(|e| format!("tcp tls accept: {e}"))?;
        let (mut rd, mut wr) = tokio::io::split(tls_stream);
        let (ping_tx, mut ping_rx) = tokio::sync::mpsc::channel::<[u8; 16]>(64);
        tokio::spawn(async move {
            let mut buf = [0u8; 16];
            while rd.read_exact(&mut buf).await.is_ok() {
                let _ = ping_tx.try_send(buf);
            }
        });
        let p_buf = vec![0x42u8; p.frame_kb.max(1) * 1024];
        let idr_buf = vec![0x65u8; p.idr_kb.max(1) * 1024];
        let started = Instant::now();
        let dur = Duration::from_secs(p.secs.max(1));
        let interval = Duration::from_micros(1_000_000 / p.fps.max(1) as u64);
        let target_bytes_per_sec = (p.target_mbps as f64) * 1_000_000.0 / 8.0;
        let mut next_tick = Instant::now();
        let mut frames = 0u64;
        let mut bytes = 0u64;
        while started.elapsed() < dur {
            while let Ok(ping) = ping_rx.try_recv() {
                let mut phdr = [0u8; 5];
                phdr[0] = 1;
                phdr[1..5].copy_from_slice(&16u32.to_be_bytes());
                if wr.write_all(&phdr).await.is_err() || wr.write_all(&ping).await.is_err() {
                    break;
                }
            }
            let now = Instant::now();
            if next_tick > now {
                tokio::time::sleep(next_tick - now).await;
            }
            let is_idr = p.idr_every > 0 && frames.is_multiple_of(p.idr_every as u64);
            let payload = if is_idr { &idr_buf } else { &p_buf };
            let mut hdr = [0u8; 5];
            hdr[0] = 2;
            hdr[1..5].copy_from_slice(&(payload.len() as u32).to_be_bytes());
            if wr.write_all(&hdr).await.is_err() || wr.write_all(payload).await.is_err() {
                break;
            }
            frames += 1;
            bytes += (5 + payload.len()) as u64;
            let frame_pace = if target_bytes_per_sec > 0.0 {
                Duration::from_secs_f64(payload.len() as f64 / target_bytes_per_sec)
            } else {
                interval
            };
            next_tick = next_tick.max(Instant::now() - interval) + frame_pace.max(interval);
        }
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        let _ = wr.shutdown().await;
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "role": "server",
                "mode": "tcp",
                "elapsedSec": (elapsed * 100.0).round() / 100.0,
                "framesSent": frames,
                "bytesSent": bytes,
                "txMbps": ((bytes as f64 * 8.0 / elapsed / 1_000_000.0) * 100.0).round() / 100.0,
            }))
            .unwrap()
        );
        Ok(())
    }

    async fn client_tcp(p: Params) -> Result<(), String> {
        let (tls, _) = client_tls_config_tofu()?;
        let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(p.connect))
            .await
            .map_err(|_| "tcp connect timeout".to_string())?
            .map_err(|e| format!("tcp connect: {e}"))?;
        let _ = stream.set_nodelay(true);
        let connector = TlsConnector::from(Arc::new(tls));
        let sni = ServerName::try_from("mobihop-rd.local").unwrap();
        let tls_stream = connector
            .connect(sni, stream)
            .await
            .map_err(|e| format!("tcp tls: {e}"))?;
        let (mut rd, mut wr) = tokio::io::split(tls_stream);
        let origin = Instant::now();
        let ping_tx = tokio::spawn(async move {
            let mut seq = 0u64;
            let mut tick = tokio::time::interval(Duration::from_millis(20));
            loop {
                tick.tick().await;
                let t_us = origin.elapsed().as_micros() as u64;
                let mut msg = [0u8; 16];
                msg[0..8].copy_from_slice(&seq.to_be_bytes());
                msg[8..16].copy_from_slice(&t_us.to_be_bytes());
                if wr.write_all(&msg).await.is_err() {
                    break;
                }
                seq += 1;
            }
        });
        let started = Instant::now();
        let mut frames = 0u64;
        let mut bytes = 0u64;
        let mut rtts = Vec::<f64>::new();
        let mut hdr = [0u8; 5];
        let mut scratch = vec![0u8; 64 * 1024];
        while rd.read_exact(&mut hdr).await.is_ok() {
            let chan = hdr[0];
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            if len == 0 || len > 4 * 1024 * 1024 {
                break;
            }
            if scratch.len() < len {
                scratch.resize(len, 0);
            }
            if rd.read_exact(&mut scratch[..len]).await.is_err() {
                break;
            }
            if chan == 1 && len == 16 {
                let sent_us = u64::from_be_bytes(scratch[8..16].try_into().unwrap());
                let now_us = origin.elapsed().as_micros() as u64;
                rtts.push(now_us.saturating_sub(sent_us) as f64 / 1000.0);
            } else if chan == 2 {
                frames += 1;
                bytes += (5 + len) as u64;
            }
        }
        let elapsed = started.elapsed().as_secs_f64().max(0.001);
        ping_tx.abort();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "role": "client",
                "mode": "tcp",
                "elapsedSec": (elapsed * 100.0).round() / 100.0,
                "framesRecv": frames,
                "bytesRecv": bytes,
                "rxMbps": ((bytes as f64 * 8.0 / elapsed / 1_000_000.0) * 100.0).round() / 100.0,
                "pingSamples": rtts.len(),
                "pingP50Ms": pct(&mut rtts, 0.50),
                "pingP95Ms": pct(&mut rtts, 0.95),
                "pingP99Ms": pct(&mut rtts, 0.99),
                "pingMaxMs": pct(&mut rtts, 1.00),
            }))
            .unwrap()
        );
        Ok(())
    }
}
