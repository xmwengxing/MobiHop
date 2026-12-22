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
        let cmd = raw.first().cloned().unwrap_or_default();
        let args = Args(raw);
        match cmd.as_str() {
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
                "usage: mrd-probe displays | encoders | chromas | gamepad [--pulse-ms 600] | record ... | host ... | viewer ... | bench-convert [--width 2560 --height 1440 --iters 30]".into(),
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

    pub fn run() -> Result<(), String> {
        dxgi::enable_dpi_awareness();
        let raw: Vec<String> = std::env::args().skip(1).collect();
        let command = raw.first().cloned().unwrap_or_default();
        let args = Args(raw);
        match command.as_str() {
            "displays" => {
                let displays = dxgi::list_displays().map_err(|e| e.to_string())?;
                let value = json!({
                    "sessionZero": dxgi::is_session_zero(),
                    "inputDesktop": dxgi::input_desktop_name(),
                    "primaryHdr": dxgi::primary_display_hdr_supported(),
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
            _ => Err(
                "usage: mrd-probe displays | encoders | chromas | gamepad [--pulse-ms 600] | record ... | host ... | viewer ... | bench-convert [--width 2560 --height 1440 --iters 30]"
                    .into(),
            ),
        }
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
        let (_info, backends) = host::windows_backends(display)?;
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
