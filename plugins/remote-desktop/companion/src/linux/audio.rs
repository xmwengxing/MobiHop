//! Linux 系统音频采集（按需调用宿主机 `parec` / PulseAudio 或 PipeWire-Pulse 监视器，零 GPL 静态链接）。

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::audio::{
    is_silent_pcm16, AudioPacket, AudioPlaybackDecoder, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE,
};

/// 读取 `/proc/<pid>/stat` 第 22 字段（进程启动 tick），用于 pidfd 不可用时防 PID 复用误杀。
fn proc_start_ticks(pid: i32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let idx = text.rfind(')')?;
    let rest = text.get(idx + 2..)?;
    rest.split_whitespace().nth(19)?.parse().ok()
}

/// 启动 Linux `parec` 后台采集线程，每 20 ms 产出一条 PCM16 音频包（由 Host 侧决定编码）。
pub fn spawn_loopback_capture(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<AudioPacket>,
) -> Result<std::thread::JoinHandle<()>, String> {
    // 探测默认输出设备的 monitor 源
    let mut child = Command::new("parec")
        .args([
            "--format=s16le",
            &format!("--rate={AUDIO_SAMPLE_RATE}"),
            "--channels=2",
            "--latency-msec=20",
            "--device=@DEFAULT_MONITOR@",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("parec unavailable on this Linux host: {e}"))?;

    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "parec stdout unavailable".to_string())?;

    // P1-21：静音挂起时 parec 不再写 stdout，阻塞的 read_exact 永不返回；
    // 由看门狗在 stop 置位时主动 SIGTERM 子进程，保证线程能及时退出并回收进程。
    let parec_pid = child.id() as i32;
    let start_ticks = proc_start_ticks(parec_pid);
    let mut pidfd = unsafe { libc::syscall(434, parec_pid, 0) } as i32; // SYS_pidfd_open
    if pidfd < 0 {
        pidfd = -1;
    }
    let stop_watch = stop.clone();
    let _ = std::thread::Builder::new()
        .name("mrd-linux-audio-wd".into())
        .spawn(move || {
            while !stop_watch.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            unsafe {
                if pidfd >= 0 {
                    // pidfd 固定进程身份，不会因 PID 复用误杀无关进程。
                    let _ = libc::syscall(424, pidfd, libc::SIGTERM, std::ptr::null::<u8>(), 0);
                    libc::close(pidfd);
                } else if start_ticks.is_some() && proc_start_ticks(parec_pid) == start_ticks {
                    let _ = libc::kill(parec_pid, libc::SIGTERM);
                }
            }
        });

    std::thread::Builder::new()
        .name("mrd-linux-audio".into())
        .spawn(move || {
            let byte_len = AUDIO_FRAME_SAMPLES * 2 * 2; // 960 frames * 2ch * 2B
            let mut raw = vec![0u8; byte_len];
            let mut pcm = vec![0i16; AUDIO_FRAME_SAMPLES * 2];
            while !stop.load(Ordering::Relaxed) {
                if stdout.read_exact(&mut raw).is_err() {
                    break;
                }
                for (dst, chunk) in pcm.iter_mut().zip(raw.as_chunks::<2>().0) {
                    *dst = i16::from_le_bytes(*chunk);
                }
                if !is_silent_pcm16(&pcm) {
                    let _ = tx.try_send(AudioPacket::Pcm16(pcm.clone()));
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        })
        .map_err(|e| format!("spawn linux audio thread failed: {e}"))
}

/// 启动远程麦克风播放线程（Phase 3，Linux）：接收主控端上行的强类型音频包（Opus / 旧 IMA / PCM），
/// 解码为 48 kHz 立体声 PCM16 后喂给系统播放管线（`pw-cat` → `pacat` → `aplay` 依次回退）。
///
/// 搭配 PipeWire/PulseAudio 的虚拟 null-sink + loopback，可把远端语音桥接为被控端
/// 虚拟麦克风输入（无需内核驱动）。`stop` 置位后线程退出并回收子进程。
pub fn spawn_mic_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    // 探测可用的播放命令（只检查可执行文件是否存在，不启动进程）
    let which = |name: &str| -> bool {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in path_var.split(':') {
                if dir.is_empty() {
                    continue;
                }
                if std::path::Path::new(dir).join(name).exists() {
                    return true;
                }
            }
        }
        false
    };
    let (cmd, args, label): (&str, Vec<String>, &'static str) = if which("pw-cat") {
        (
            "pw-cat",
            vec![
                "--playback".into(),
                "--raw".into(),
                format!("--rate={AUDIO_SAMPLE_RATE}"),
                "--channels=2".into(),
                "--format=s16".into(),
            ],
            "pw-cat",
        )
    } else if which("pacat") {
        (
            "pacat",
            vec![
                "--playback".into(),
                "--raw".into(),
                format!("--rate={}", AUDIO_SAMPLE_RATE),
                "--channels=2".into(),
                "--format=s16le".into(),
                "--latency-msec=20".into(),
            ],
            "pacat",
        )
    } else if which("aplay") {
        (
            "aplay",
            vec![
                "-t".into(),
                "raw".into(),
                "-f".into(),
                "S16_LE".into(),
                "-r".into(),
                AUDIO_SAMPLE_RATE.to_string(),
                "-c".into(),
                "2".into(),
            ],
            "aplay",
        )
    } else {
        return Err(
            "no audio playback backend found (need pw-cat, pacat, or aplay) on this Linux host"
                .into(),
        );
    };

    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::Builder::new()
        .name("mrd-linux-mic-play".into())
        .spawn(move || {
            let mut child = match Command::new(cmd)
                .args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => {
                    let _ = ready_tx.send(Ok(()));
                    c
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("spawn {cmd} failed: {e}")));
                    return;
                }
            };
            let mut stdin = match child.stdin.take() {
                Some(s) => s,
                None => {
                    let _ = ready_tx.send(Err(format!("{cmd} stdin unavailable")));
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
            };
            use std::io::Write as _;
            let mut pcm_buf = vec![0i16; AUDIO_FRAME_SAMPLES * 2];
            let mut decoder = AudioPlaybackDecoder::new();
            loop {
                if stop_thread.load(Ordering::Relaxed) {
                    break;
                }
                match rx.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(pkt) => {
                        if let Ok(samples) =
                            decoder.decode(&pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                        {
                            pcm_buf.clear();
                            pcm_buf.extend_from_slice(&samples);
                            // 丢弃过长帧，只播放标准 20ms 帧（960 samples/ch）
                            if pcm_buf.len() > AUDIO_FRAME_SAMPLES * 2 {
                                pcm_buf.truncate(AUDIO_FRAME_SAMPLES * 2);
                            }
                            let mut bytes = Vec::with_capacity(pcm_buf.len() * 2);
                            for s in &pcm_buf {
                                bytes.extend_from_slice(&s.to_le_bytes());
                            }
                            if stdin.write_all(&bytes).is_err() {
                                break;
                            }
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
        })
        .map_err(|e| format!("spawn linux mic player thread failed: {e}"))?;
    // P1-21：等待播放端真正启动，不再把子进程启动失败静默吞在后台线程里。
    match ready_rx.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(Ok(())) => Ok((handle, label)),
        Ok(Err(e)) => {
            let _ = handle.join();
            Err(e)
        }
        Err(_) => {
            stop.store(true, Ordering::Relaxed);
            Err("linux mic playback backend startup timed out".into())
        }
    }
}

fn find_playback_backend() -> Option<(&'static str, Vec<String>, &'static str)> {
    let which = |name: &str| -> bool {
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in path_var.split(':') {
                if !dir.is_empty() && std::path::Path::new(dir).join(name).exists() {
                    return true;
                }
            }
        }
        false
    };
    if which("pw-cat") {
        Some((
            "pw-cat",
            vec![
                "--playback".into(),
                "--raw".into(),
                format!("--rate={AUDIO_SAMPLE_RATE}"),
                "--channels=2".into(),
                "--format=s16".into(),
            ],
            "pw-cat",
        ))
    } else if which("pacat") {
        Some((
            "pacat",
            vec![
                "--playback".into(),
                "--raw".into(),
                format!("--rate={AUDIO_SAMPLE_RATE}"),
                "--channels=2".into(),
                "--format=s16le".into(),
                "--latency-msec=20".into(),
            ],
            "pacat",
        ))
    } else if which("aplay") {
        Some((
            "aplay",
            vec![
                "-t".into(),
                "raw".into(),
                "-f".into(),
                "S16_LE".into(),
                "-r".into(),
                AUDIO_SAMPLE_RATE.to_string(),
                "-c".into(),
                "2".into(),
            ],
            "aplay",
        ))
    } else {
        None
    }
}

/// 探测当前 Linux 宿主是否具备可用音频播放后端（`pw-cat` / `pacat` / `aplay`）。
pub fn probe_audio_playback_available() -> bool {
    find_playback_backend().is_some()
}

pub fn playback_backend_name() -> Option<&'static str> {
    find_playback_backend().map(|(_, _, name)| name)
}

/// 启动带会话级音量/静音控制的 Linux 远程音频播放线程（原生查看器使用）。
pub fn spawn_audio_player_with_control(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    control: Arc<crate::audio::PlayerControl>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let (cmd, args, label) = find_playback_backend().ok_or_else(|| {
        "no audio playback backend found (need pw-cat, pacat, or aplay) on this Linux host"
            .to_string()
    })?;
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let stop_thread = Arc::clone(&stop);
    let handle = std::thread::Builder::new()
        .name("mrd-linux-audio-play".into())
        .spawn(move || {
            let mut child = match Command::new(cmd)
                .args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => {
                    let _ = ready_tx.send(Ok(()));
                    c
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(format!("spawn {cmd} failed: {e}")));
                    return;
                }
            };
            let mut stdin = match child.stdin.take() {
                Some(s) => s,
                None => {
                    let _ = ready_tx.send(Err(format!("{cmd} stdin unavailable")));
                    let _ = child.kill();
                    let _ = child.wait();
                    return;
                }
            };
            use std::io::Write as _;
            let mut decoder = AudioPlaybackDecoder::new();
            let mut bytes = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 4);
            loop {
                if stop_thread.load(Ordering::Relaxed) {
                    break;
                }
                match rx.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(pkt) => {
                        if let Ok(mut samples) =
                            decoder.decode(&pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                        {
                            if samples.len() > AUDIO_FRAME_SAMPLES * 2 {
                                samples.truncate(AUDIO_FRAME_SAMPLES * 2);
                            }
                            let muted = control.is_muted();
                            let vol = control.volume().min(100) as i32;
                            bytes.clear();
                            for s in &samples {
                                let out = if muted || vol == 0 {
                                    0i16
                                } else if vol >= 100 {
                                    *s
                                } else {
                                    ((*s as i32 * vol) / 100) as i16
                                };
                                bytes.extend_from_slice(&out.to_le_bytes());
                            }
                            if stdin.write_all(&bytes).is_err() {
                                break;
                            }
                        }
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
        })
        .map_err(|e| format!("spawn linux audio player ({label}) failed: {e}"))?;
    match ready_rx.recv_timeout(std::time::Duration::from_secs(2)) {
        Ok(Ok(())) => Ok(handle),
        Ok(Err(e)) => {
            let _ = handle.join();
            Err(e)
        }
        Err(_) => {
            stop.store(true, Ordering::Relaxed);
            Err(format!("linux audio playback ({label}) startup timed out"))
        }
    }
}
