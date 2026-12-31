//! macOS 远程麦克风播放（Phase 3）：主控端上行的 20 ms IMA-ADPCM 帧 →
//! 48 kHz 立体声 PCM16 → AudioQueue 实时播放（低延迟、无外部工具依赖）。
//!
//! 若被控端安装了虚拟声卡（如 BlackHole）并设为默认输出设备，远端语音
//! 即可直接桥接为被控端虚拟麦克风输入，无需捆绑内核驱动。

use std::ffi::{c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::audio::{AudioPacket, AudioPlaybackDecoder, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE};

type OSStatus = c_int;
type AudioQueueRef = *mut c_void;
type AudioQueueBufferRef = *mut AudioQueueBuffer;
type AudioQueueCallback = unsafe extern "C" fn(*mut c_void, AudioQueueRef, AudioQueueBufferRef);

#[repr(C)]
struct AudioStreamBasicDescription {
    sample_rate: f64,
    format_id: u32,
    format_flags: u32,
    bytes_per_packet: u32,
    frames_per_packet: u32,
    bytes_per_frame: u32,
    channels_per_frame: u32,
    bits_per_channel: u32,
    reserved: u32,
}

#[repr(C)]
struct AudioQueueBuffer {
    audio_data_bytes_capacity: u32,
    audio_data: *mut c_void,
    audio_data_byte_size: u32,
    user_data: *mut c_void,
    packet_description_count: u32,
    packet_descriptions: *mut c_void,
    packet_start_index: u32,
}

const K_AUDIO_FORMAT_LINEAR_PCM: u32 = 0x6c70_636d; // "lpcm"
const K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER: u32 = 1 << 2;
const K_AUDIO_FORMAT_FLAG_IS_PACKED: u32 = 1 << 3;
const K_AUDIO_FORMAT_FLAG_IS_FLOAT: u32 = 0;

unsafe extern "C" {
    fn AudioQueueNewOutput(
        in_desc: *const AudioStreamBasicDescription,
        in_callback: Option<AudioQueueCallback>,
        in_user_data: *mut c_void,
        in_run_loop: *mut c_void,
        in_run_loop_mode: *mut c_void,
        queue_flags: u32,
        out_queue: *mut AudioQueueRef,
    ) -> OSStatus;
    fn AudioQueueAllocateBuffer(
        queue: AudioQueueRef,
        buffer_size: u32,
        out_buffer: *mut AudioQueueBufferRef,
    ) -> OSStatus;
    fn AudioQueueEnqueueBuffer(
        queue: AudioQueueRef,
        buffer: AudioQueueBufferRef,
        num_packets: u32,
        packet_descriptions: *const c_void,
    ) -> OSStatus;
    fn AudioQueueStart(queue: AudioQueueRef, start_time: *const c_void) -> OSStatus;
    fn AudioQueueStop(queue: AudioQueueRef, immediate: bool) -> OSStatus;
    fn AudioQueueDispose(queue: AudioQueueRef, immediate: bool) -> OSStatus;
    fn AudioQueuePrime(
        queue: AudioQueueRef,
        num_packets_to_prime: u32,
        out_num_packets_primed: *mut u32,
    ) -> OSStatus;
}

struct PlayerState {
    queue: AudioQueueRef,
    buffers: [AudioQueueBufferRef; 4],
    /// 与调用线程共享的播放环形队列（已解码 PCM16 字节块）
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
    stop: Arc<AtomicBool>,
    /// 残余不足一帧的样本，由回调跨帧拼接
    pending: std::collections::VecDeque<i16>,
    control: Option<Arc<crate::audio::PlayerControl>>,
    cb_count: u64,
}

unsafe extern "C" fn audio_queue_callback(
    user_data: *mut c_void,
    _queue: AudioQueueRef,
    buffer: AudioQueueBufferRef,
) {
    if user_data.is_null() || buffer.is_null() {
        return;
    }
    let state = &mut *(user_data as *mut PlayerState);
    if state.stop.load(Ordering::Relaxed) {
        (*buffer).audio_data_byte_size = 0;
        return;
    }
    // 从通道拉取已解码的 PCM 块填充本 buffer（48 kHz 立体声 S16，buffer 4800 字节 = 25ms）
    const BUFFER_BYTES: usize = 4800;
    let buf_ptr = (*buffer).audio_data as *mut u8;
    let capacity = (*buffer).audio_data_bytes_capacity as usize;
    let target = BUFFER_BYTES.min(capacity);
    let mut written: usize = 0;
    // 先消耗 pending 残余
    while state.pending.len() >= 2 && written + 4 <= target {
        let l = state.pending.pop_front().unwrap_or(0);
        let r = state.pending.pop_front().unwrap_or(0);
        ptr::copy_nonoverlapping(l.to_le_bytes().as_ptr(), buf_ptr.add(written), 2);
        ptr::copy_nonoverlapping(r.to_le_bytes().as_ptr(), buf_ptr.add(written + 2), 2);
        written += 4;
    }
    // 再尝试批量拉取（非阻塞，拿不到就填静音保持节拍）
    loop {
        if written + 4 > target {
            break;
        }
        match state.rx.try_recv() {
            Ok(pcm_bytes) => {
                let mut idx = 0usize;
                while idx + 4 <= pcm_bytes.len() && written + 4 <= target {
                    ptr::copy_nonoverlapping(pcm_bytes.as_ptr().add(idx), buf_ptr.add(written), 4);
                    idx += 4;
                    written += 4;
                }
                // 尾部不足一帧的字节转为样本残余
                let mut j = idx;
                while j + 1 < pcm_bytes.len() {
                    state
                        .pending
                        .push_back(i16::from_le_bytes([pcm_bytes[j], pcm_bytes[j + 1]]));
                    j += 2;
                }
            }
            Err(_) => break,
        }
    }
    if written < target {
        // 不足部分填静音，避免未初始化噪声
        let zeros = target - written;
        ptr::write_bytes(buf_ptr.add(written), 0, zeros);
        written = target;
    }
    if let Some(ctrl) = &state.control {
        if ctrl.is_muted() {
            ptr::write_bytes(buf_ptr, 0, written);
        } else {
            let vol = ctrl.volume().min(100);
            if vol < 100 {
                let sample_count = written / 2;
                let samples = std::slice::from_raw_parts_mut(buf_ptr as *mut i16, sample_count);
                for s in samples {
                    *s = ((*s as i32 * vol as i32) / 100) as i16;
                }
            }
        }
    }
    (*buffer).audio_data_byte_size = written as u32;
    state.cb_count += 1;
    // 重新入队
    let _ = AudioQueueEnqueueBuffer(state.queue, buffer, 0, ptr::null());
}

/// 启动远程麦克风音频播放线程（macOS）：兼容旧调用入口（无独立音量控制）。
pub fn spawn_mic_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    spawn_audio_player_with_control(stop, rx, None)
}

/// 启动带独立音量/静音控制的 AudioQueue 播放线程（macOS 远程桌面主控听音与麦克风共用）。
pub fn spawn_audio_player_with_control(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    control: Option<Arc<crate::audio::PlayerControl>>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let stop_thread = stop.clone();
    let handle = std::thread::Builder::new()
        .name("mrd-macos-audio-play".into())
        .spawn(move || {
            if let Err(e) = run_mic_playback(stop_thread, rx, ready_tx, control) {
                eprintln!("[rd-macos-audio] playback exited: {e}");
            }
        })
        .map_err(|e| format!("spawn macOS audio player thread failed: {e}"))?;
    match ready_rx.recv_timeout(Duration::from_secs(2)) {
        Ok(Ok(())) => Ok((handle, "audioqueue_render")),
        Ok(Err(e)) => {
            stop.store(true, Ordering::SeqCst);
            let _ = handle.join();
            Err(e)
        }
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            Err("macOS audio playback backend startup timed out".into())
        }
    }
}

fn run_mic_playback(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    ready: std::sync::mpsc::SyncSender<Result<(), String>>,
    control: Option<Arc<crate::audio::PlayerControl>>,
) -> Result<(), String> {
    unsafe {
        let desc = AudioStreamBasicDescription {
            sample_rate: AUDIO_SAMPLE_RATE as f64,
            format_id: K_AUDIO_FORMAT_LINEAR_PCM,
            format_flags: K_AUDIO_FORMAT_FLAG_IS_SIGNED_INTEGER
                | K_AUDIO_FORMAT_FLAG_IS_PACKED
                | K_AUDIO_FORMAT_FLAG_IS_FLOAT,
            bytes_per_packet: 4,
            frames_per_packet: 1,
            bytes_per_frame: 4,
            channels_per_frame: 2,
            bits_per_channel: 16,
            reserved: 0,
        };
        // 解码桥接线程：把 ADPCM 包解码为 PCM16 字节块送入播放通道
        // 有界通道，实时回调来不及时丢弃旧包而不是无界堆积内存。
        let (pcm_tx, pcm_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(8);
        let stop_decode = stop.clone();
        let decode_handle = std::thread::Builder::new()
            .name("mrd-macos-mic-decode".into())
            .spawn(move || {
                let mut decoder = AudioPlaybackDecoder::new();
                loop {
                    if stop_decode.load(Ordering::Relaxed) {
                        break;
                    }
                    match rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(pkt) => {
                            if let Ok(samples) =
                                decoder.decode(&pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                            {
                                let frames = samples.len().min(AUDIO_FRAME_SAMPLES * 2);
                                let mut bytes = Vec::with_capacity(frames * 2);
                                for s in &samples[..frames] {
                                    bytes.extend_from_slice(&s.to_le_bytes());
                                }
                                let _ = pcm_tx.try_send(bytes);
                            }
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
            });

        let mut queue: AudioQueueRef = ptr::null_mut();
        let mut state = Box::new(PlayerState {
            queue: ptr::null_mut(),
            buffers: [ptr::null_mut(); 4],
            rx: pcm_rx,
            stop: stop.clone(),
            pending: std::collections::VecDeque::new(),
            control,
            cb_count: 0,
        });
        let rc = AudioQueueNewOutput(
            &desc,
            Some(audio_queue_callback),
            state.as_mut() as *mut PlayerState as *mut c_void,
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            &mut queue,
        );
        if rc != 0 {
            stop.store(true, Ordering::SeqCst);
            let _ = ready.try_send(Err(format!("AudioQueueNewOutput failed rc={rc}")));
            if let Ok(h) = decode_handle {
                let _ = h.join();
            }
            return Err(format!("AudioQueueNewOutput failed rc={rc}"));
        }
        // 回调自 AudioQueueStart 起才会并发运行：此前一次性把 state 初始化完整（queue + buffers），
        // 避免注册回调后与音频线程并发修改 PlayerState 的数据竞争。
        state.queue = queue;
        // 分配 4 个播放 buffer，并预填 4800 字节静音后入队：
        // 传 0 字节 buffer 会被 AudioQueue 拒绝/永不回调，导致整条播放流静默死流。
        for slot in &mut state.buffers {
            let mut buf: AudioQueueBufferRef = ptr::null_mut();
            let brc = AudioQueueAllocateBuffer(queue, 4800, &mut buf);
            if brc != 0 || buf.is_null() {
                continue;
            }
            let data = (*buf).audio_data as *mut u8;
            if !data.is_null() && (*buf).audio_data_bytes_capacity >= 4800 {
                ptr::write_bytes(data, 0, 4800);
                (*buf).audio_data_byte_size = 4800;
            }
            *slot = buf;
            let _ = AudioQueueEnqueueBuffer(queue, buf, 0, ptr::null());
        }
        if state.buffers.iter().all(|b| b.is_null()) {
            let _ = AudioQueueDispose(queue, true);
            stop.store(true, Ordering::SeqCst);
            let _ = ready.try_send(Err("AudioQueueAllocateBuffer failed for all buffers".into()));
            if let Ok(h) = decode_handle {
                let _ = h.join();
            }
            return Err("AudioQueueAllocateBuffer failed for all buffers".into());
        }
        let prime_rc = AudioQueueStart(queue, ptr::null());
        if prime_rc != 0 {
            let _ = AudioQueueDispose(queue, true);
            stop.store(true, Ordering::SeqCst);
            let _ = ready.try_send(Err(format!("AudioQueueStart failed rc={prime_rc}")));
            if let Ok(h) = decode_handle {
                let _ = h.join();
            }
            return Err(format!("AudioQueueStart failed rc={prime_rc}"));
        }
        let _ = AudioQueuePrime(queue, 4, ptr::null_mut());
        let _ = ready.try_send(Ok(()));

        // 主线程仅等待停止信号（音频帧填充在 AudioQueue 实时回调线程内完成）。
        while !stop.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = AudioQueueStop(queue, false);
        let _ = AudioQueueDispose(queue, true);
        if let Ok(h) = decode_handle {
            let _ = h.join();
        }
        drop(state);
        Ok(())
    }
}

/// 校验 AudioQueue 播放器依赖的系统框架是否可加载（探针用，不实际播放）。
pub fn probe_audioqueue_available() -> bool {
    // 通过 dlopen 探测 AudioToolbox 框架存在（与项目内 macOS dlopen 纪律一致）
    let path = c"/System/Library/Frameworks/AudioToolbox.framework/AudioToolbox";
    let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) };
    if !handle.is_null() {
        unsafe { libc::dlclose(handle) };
        true
    } else {
        false
    }
}
