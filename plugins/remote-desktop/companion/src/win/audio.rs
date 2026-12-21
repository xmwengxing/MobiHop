//! Windows WASAPI Loopback 系统音频采集与被控端扬声器静音控制（纯 `windows` crate，零 GPL 依赖）。

use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use windows::core::{implement, Interface, Ref, Result as WinResult};
use windows::Win32::Media::Audio::Endpoints::IAudioEndpointVolume;
use windows::Win32::Media::Audio::{
    eCapture, eConsole, eRender, ActivateAudioInterfaceAsync,
    IActivateAudioInterfaceAsyncOperation, IActivateAudioInterfaceCompletionHandler,
    IActivateAudioInterfaceCompletionHandler_Impl, IAudioCaptureClient, IAudioClient,
    IAudioRenderClient, IMMDeviceEnumerator, MMDeviceEnumerator, AUDCLNT_SHAREMODE_SHARED,
    AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM, AUDCLNT_STREAMFLAGS_LOOPBACK,
    AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY, AUDIOCLIENT_ACTIVATION_PARAMS,
    AUDIOCLIENT_ACTIVATION_PARAMS_0, AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
    AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS, PROCESS_LOOPBACK_MODE,
    PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE, VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
    WAVEFORMATEX,
};
use windows::Win32::System::Com::StructuredStorage::{
    PROPVARIANT, PROPVARIANT_0, PROPVARIANT_0_0, PROPVARIANT_0_0_0,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, IAgileObject,
    IAgileObject_Impl, BLOB, CLSCTX_ALL, COINIT_MULTITHREADED,
};
use windows::Win32::System::Variant::VT_BLOB;

use crate::audio::{
    encode_stereo_ima_adpcm, is_silent_pcm16, resample_f32_to_stereo_i16, HostMuteGuard,
    MuteBackend, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE,
};

/// 主控端播放音量百分比（0–100，由原生查看器声音页滑杆/静音按钮驱动）。
/// 全局量：同一进程只有一个系统声音播放线程消费它。
pub static PLAYER_VOLUME_PERCENT: AtomicU32 = AtomicU32::new(100);
pub static PLAYER_MUTED: AtomicBool = AtomicBool::new(false);

pub fn set_player_volume(percent: u32) {
    PLAYER_VOLUME_PERCENT.store(percent.min(100), Ordering::Relaxed);
}

pub fn set_player_muted(muted: bool) {
    PLAYER_MUTED.store(muted, Ordering::Relaxed);
}

const WAVE_FORMAT_PCM: u16 = 1;
const WAVE_FORMAT_IEEE_FLOAT: u16 = 3;
const WAVE_FORMAT_EXTENSIBLE: u16 = 0xFFFE;

/// Windows 系统音频采集模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopbackCaptureMode {
    /// Windows 10 2004+ 进程树回环采集（排除本进程）：在物理端点静音之前采样，
    /// 被控端扬声器静音时主控端仍可完整听音。
    ProcessLoopback,
    /// 兼容回退：传统默认渲染端点回环采集。
    EndpointLoopback,
}

impl LoopbackCaptureMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ProcessLoopback => "process_loopback",
            Self::EndpointLoopback => "endpoint_loopback",
        }
    }
}

struct ComInitGuard;
impl ComInitGuard {
    fn init() -> Self {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        }
        Self
    }
}
impl Drop for ComInitGuard {
    fn drop(&mut self) {
        unsafe {
            CoUninitialize();
        }
    }
}

#[implement(IActivateAudioInterfaceCompletionHandler, IAgileObject)]
struct ProcessLoopbackCompletion {
    tx: Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}

impl IAgileObject_Impl for ProcessLoopbackCompletion_Impl {}

impl IActivateAudioInterfaceCompletionHandler_Impl for ProcessLoopbackCompletion_Impl {
    fn ActivateCompleted(
        &self,
        _activateoperation: Ref<IActivateAudioInterfaceAsyncOperation>,
    ) -> WinResult<()> {
        if let Some(tx) = self.tx.lock().unwrap().take() {
            let _ = tx.send(());
        }
        Ok(())
    }
}

/// 激活 Windows 10 2004+ Process Loopback `IAudioClient`。
///
/// 使用 `PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE` + 当前进程 PID，
/// 在音频引擎混音后、物理端点静音（`IAudioEndpointVolume::SetMute`）前采集全部其他进程声音。
unsafe fn activate_process_loopback_client(
    target_pid: u32,
    mode: PROCESS_LOOPBACK_MODE,
) -> Result<IAudioClient, String> {
    let mut params = AUDIOCLIENT_ACTIVATION_PARAMS {
        ActivationType: AUDIOCLIENT_ACTIVATION_TYPE_PROCESS_LOOPBACK,
        Anonymous: AUDIOCLIENT_ACTIVATION_PARAMS_0 {
            ProcessLoopbackParams: AUDIOCLIENT_PROCESS_LOOPBACK_PARAMS {
                TargetProcessId: target_pid,
                ProcessLoopbackMode: mode,
            },
        },
    };
    let propvar = ManuallyDrop::new(PROPVARIANT {
        Anonymous: PROPVARIANT_0 {
            Anonymous: ManuallyDrop::new(PROPVARIANT_0_0 {
                vt: VT_BLOB,
                wReserved1: 0,
                wReserved2: 0,
                wReserved3: 0,
                Anonymous: PROPVARIANT_0_0_0 {
                    blob: BLOB {
                        cbSize: std::mem::size_of::<AUDIOCLIENT_ACTIVATION_PARAMS>() as u32,
                        pBlobData: (&mut params as *mut AUDIOCLIENT_ACTIVATION_PARAMS).cast::<u8>(),
                    },
                },
            }),
        },
    });

    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
    let handler: IActivateAudioInterfaceCompletionHandler = ProcessLoopbackCompletion {
        tx: Mutex::new(Some(tx)),
    }
    .into();
    let op = ActivateAudioInterfaceAsync(
        VIRTUAL_AUDIO_DEVICE_PROCESS_LOOPBACK,
        &IAudioClient::IID,
        Some(&*propvar),
        &handler,
    )
    .map_err(|e| format!("ActivateAudioInterfaceAsync(ProcessLoopback): {e}"))?;

    rx.recv_timeout(Duration::from_secs(2))
        .map_err(|_| "ProcessLoopback activation timed out".to_string())?;

    let mut hr = windows::core::HRESULT(0);
    let mut unk = None;
    op.GetActivateResult(&mut hr, &mut unk)
        .map_err(|e| format!("ProcessLoopback GetActivateResult: {e}"))?;
    hr.ok()
        .map_err(|e| format!("ProcessLoopback GetActivateResult hr: {e}"))?;
    let u = unk.ok_or_else(|| "ProcessLoopback returned null interface".to_string())?;
    u.cast::<IAudioClient>()
        .map_err(|e| format!("ProcessLoopback cast IAudioClient: {e}"))
}

struct InitializedCapture {
    client: IAudioClient,
    capture: IAudioCaptureClient,
    in_rate: u32,
    in_channels: usize,
    bits: u16,
    tag: u16,
    mode: LoopbackCaptureMode,
}

unsafe fn init_process_loopback_capture(
    target_pid: u32,
    mode: PROCESS_LOOPBACK_MODE,
) -> Result<InitializedCapture, String> {
    let client = activate_process_loopback_client(target_pid, mode)?;
    let fmt = WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_PCM,
        nChannels: 2,
        nSamplesPerSec: AUDIO_SAMPLE_RATE,
        nAvgBytesPerSec: AUDIO_SAMPLE_RATE * 4,
        nBlockAlign: 4,
        wBitsPerSample: 16,
        cbSize: 0,
    };
    let hns_buffer: i64 = 500_000;
    client
        .Initialize(
            AUDCLNT_SHAREMODE_SHARED,
            AUDCLNT_STREAMFLAGS_LOOPBACK
                | AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM
                | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
            hns_buffer,
            0,
            &fmt,
            None,
        )
        .map_err(|e| format!("ProcessLoopback IAudioClient::Initialize: {e}"))?;
    let capture: IAudioCaptureClient = client
        .GetService()
        .map_err(|e| format!("ProcessLoopback GetService IAudioCaptureClient: {e}"))?;
    client
        .Start()
        .map_err(|e| format!("ProcessLoopback IAudioClient::Start: {e}"))?;
    Ok(InitializedCapture {
        client,
        capture,
        in_rate: AUDIO_SAMPLE_RATE,
        in_channels: 2,
        bits: 16,
        tag: WAVE_FORMAT_PCM,
        mode: LoopbackCaptureMode::ProcessLoopback,
    })
}

unsafe fn init_endpoint_loopback_capture() -> Result<InitializedCapture, String> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
    let device = enumerator
        .GetDefaultAudioEndpoint(eRender, eConsole)
        .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?;
    let client: IAudioClient = device
        .Activate(CLSCTX_ALL, None)
        .map_err(|e| format!("Activate IAudioClient: {e}"))?;
    let mix_ptr = client
        .GetMixFormat()
        .map_err(|e| format!("GetMixFormat: {e}"))?;
    let fmt: WAVEFORMATEX = *mix_ptr;
    let in_rate = fmt.nSamplesPerSec;
    let in_channels = fmt.nChannels as usize;
    let bits = fmt.wBitsPerSample;
    let tag = fmt.wFormatTag;

    let hns_buffer: i64 = 500_000;
    let init_res = client.Initialize(
        AUDCLNT_SHAREMODE_SHARED,
        AUDCLNT_STREAMFLAGS_LOOPBACK,
        hns_buffer,
        0,
        mix_ptr,
        None,
    );
    CoTaskMemFree(Some(mix_ptr as *const _));
    init_res.map_err(|e| format!("IAudioClient::Initialize: {e}"))?;

    let capture: IAudioCaptureClient = client
        .GetService()
        .map_err(|e| format!("GetService IAudioCaptureClient: {e}"))?;
    client
        .Start()
        .map_err(|e| format!("IAudioClient::Start: {e}"))?;
    Ok(InitializedCapture {
        client,
        capture,
        in_rate,
        in_channels,
        bits,
        tag,
        mode: LoopbackCaptureMode::EndpointLoopback,
    })
}

/// 启动 Windows WASAPI Loopback 后台采集线程，每 20 ms 产出一条 IMA-ADPCM 编码包。
///
/// 优先使用 Windows 10 2004+ Process Loopback（被控端扬声器静音时仍可完整采集系统音频）；
/// 仅在旧版系统或激活失败时回退传统端点 Loopback。
pub fn spawn_loopback_capture(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<(std::thread::JoinHandle<()>, LoopbackCaptureMode), String> {
    let (ready_tx, ready_rx) =
        std::sync::mpsc::sync_channel::<Result<LoopbackCaptureMode, String>>(1);
    let handle = std::thread::Builder::new()
        .name("mrd-win-audio".into())
        .spawn(move || {
            let _ = run_loopback_loop(stop, tx, ready_tx);
        })
        .map_err(|e| format!("spawn audio thread failed: {e}"))?;
    match ready_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(mode)) => Ok((handle, mode)),
        Ok(Err(e)) => {
            let _ = handle.join();
            Err(e)
        }
        Err(_) => Err("audio capture startup timed out".into()),
    }
}

fn run_loopback_loop(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<Vec<u8>>,
    ready_tx: std::sync::mpsc::SyncSender<Result<LoopbackCaptureMode, String>>,
) -> Result<(), String> {
    let _com = ComInitGuard::init();
    unsafe {
        let cap = match init_process_loopback_capture(
            std::process::id(),
            PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
        ) {
            Ok(c) => c,
            Err(_) => match init_endpoint_loopback_capture() {
                Ok(c) => c,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.clone()));
                    return Err(e);
                }
            },
        };
        let _ = ready_tx.send(Ok(cap.mode));

        let mut pcm_accum: Vec<i16> = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 4);
        let mut f32_scratch: Vec<f32> = Vec::new();
        let frame_i16_len = AUDIO_FRAME_SAMPLES * 2;
        let direct_pcm16 = cap.tag == WAVE_FORMAT_PCM
            && cap.bits == 16
            && cap.in_channels == 2
            && cap.in_rate == AUDIO_SAMPLE_RATE;

        while !stop.load(Ordering::Relaxed) {
            let mut packet_len = cap.capture.GetNextPacketSize().unwrap_or(0);
            if packet_len == 0 {
                std::thread::sleep(Duration::from_millis(8));
                continue;
            }
            while packet_len > 0 && !stop.load(Ordering::Relaxed) {
                let mut data_ptr = std::ptr::null_mut();
                let mut num_frames = 0u32;
                let mut flags = 0u32;
                if cap
                    .capture
                    .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                    .is_err()
                {
                    break;
                }
                let total_samples = num_frames as usize * cap.in_channels;
                // AUDCLNT_BUFFERFLAGS_SILENT = 0x2
                if (flags & 0x2) == 0 && !data_ptr.is_null() && total_samples > 0 {
                    if direct_pcm16 {
                        let slice =
                            std::slice::from_raw_parts(data_ptr as *const i16, total_samples);
                        pcm_accum.extend_from_slice(slice);
                    } else {
                        f32_scratch.clear();
                        if (cap.tag == WAVE_FORMAT_IEEE_FLOAT || cap.tag == WAVE_FORMAT_EXTENSIBLE)
                            && cap.bits == 32
                        {
                            let slice =
                                std::slice::from_raw_parts(data_ptr as *const f32, total_samples);
                            f32_scratch.extend_from_slice(slice);
                        } else if (cap.tag == WAVE_FORMAT_PCM || cap.tag == WAVE_FORMAT_EXTENSIBLE)
                            && cap.bits == 16
                        {
                            let slice =
                                std::slice::from_raw_parts(data_ptr as *const i16, total_samples);
                            f32_scratch.extend(slice.iter().map(|&s| s as f32 / 32768.0));
                        }
                        if !f32_scratch.is_empty() {
                            resample_f32_to_stereo_i16(
                                &f32_scratch,
                                cap.in_channels,
                                cap.in_rate,
                                AUDIO_SAMPLE_RATE,
                                &mut pcm_accum,
                            );
                        }
                    }
                }
                let _ = cap.capture.ReleaseBuffer(num_frames);

                while pcm_accum.len() >= frame_i16_len {
                    let chunk: Vec<i16> = pcm_accum.drain(..frame_i16_len).collect();
                    if !is_silent_pcm16(&chunk) {
                        let pkt = encode_stereo_ima_adpcm(&chunk);
                        let _ = tx.try_send(pkt);
                    }
                }
                packet_len = cap.capture.GetNextPacketSize().unwrap_or(0);
            }
        }
        let _ = cap.client.Stop();
    }
    Ok(())
}

pub struct WinEndpointMute;

impl WinEndpointMute {
    fn with_volume<T>(
        f: impl FnOnce(&IAudioEndpointVolume) -> Result<T, String>,
    ) -> Result<T, String> {
        let _com = ComInitGuard::init();
        unsafe {
            let enumerator: IMMDeviceEnumerator =
                CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                    .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
            let device = enumerator
                .GetDefaultAudioEndpoint(eRender, eConsole)
                .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?;
            let vol: IAudioEndpointVolume = device
                .Activate(CLSCTX_ALL, None)
                .map_err(|e| format!("Activate IAudioEndpointVolume: {e}"))?;
            f(&vol)
        }
    }
}

impl MuteBackend for WinEndpointMute {
    fn get_mute(&self) -> Result<bool, String> {
        Self::with_volume(|vol| unsafe {
            vol.GetMute()
                .map(|b| b.as_bool())
                .map_err(|e| format!("GetMute: {e}"))
        })
    }

    fn set_mute(&self, muted: bool) -> Result<(), String> {
        Self::with_volume(|vol| unsafe {
            vol.SetMute(muted, std::ptr::null())
                .map_err(|e| format!("SetMute: {e}"))
        })
    }
}

pub fn engage_host_mute() -> Result<HostMuteGuard<WinEndpointMute>, String> {
    HostMuteGuard::engage(WinEndpointMute)
}

/// 启动远程麦克风音频播放线程（Phase 3）：接收主控端上行的 20 ms IMA-ADPCM 语音帧并在被控端输出。
///
/// 复用共享模式 WASAPI 播放链路（自动重采样至系统混音格式）；若被控端安装了虚拟音频线（如 VB-Cable）
/// 并设为默认播放设备，远端语音即可直接桥接为被控端虚拟麦克风输入，无需捆绑内核驱动。
pub fn spawn_mic_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    let handle = spawn_audio_player(stop, rx)?;
    Ok((handle, "wasapi_render"))
}

/// 启动 Windows WASAPI 共享模式音频播放线程：接收 Host 传来的 IMA-ADPCM 压缩包并解码播放。
///
/// 采用 `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM`，由系统音频引擎自动重采样到当前输出设备混音格式；
/// 当默认音频端点不可用时静默退出，不影响视频与控制通道。
pub fn spawn_audio_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("mrd-win-audio-play".into())
        .spawn(move || {
            let _ = run_audio_playback(stop, rx);
        })
        .map_err(|e| format!("spawn audio player thread failed: {e}"))
}

fn run_audio_playback(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<Vec<u8>>,
) -> Result<(), String> {
    let _com = ComInitGuard::init();
    unsafe {
        let enumerator: IMMDeviceEnumerator =
            CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
                .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
        let device = enumerator
            .GetDefaultAudioEndpoint(eRender, eConsole)
            .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?;
        let client: IAudioClient = device
            .Activate(CLSCTX_ALL, None)
            .map_err(|e| format!("Activate IAudioClient: {e}"))?;

        let fmt = WAVEFORMATEX {
            wFormatTag: WAVE_FORMAT_PCM,
            nChannels: 2,
            nSamplesPerSec: AUDIO_SAMPLE_RATE,
            nAvgBytesPerSec: AUDIO_SAMPLE_RATE * 4,
            nBlockAlign: 4,
            wBitsPerSample: 16,
            cbSize: 0,
        };
        // 80 ms 播放环形缓冲，兼顾低延迟与抗网络抖动
        let hns_buffer: i64 = 800_000;
        client
            .Initialize(
                AUDCLNT_SHAREMODE_SHARED,
                AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
                hns_buffer,
                0,
                &fmt,
                None,
            )
            .map_err(|e| format!("IAudioClient::Initialize(render): {e}"))?;

        let buffer_frames = client
            .GetBufferSize()
            .map_err(|e| format!("GetBufferSize: {e}"))?;
        let render: IAudioRenderClient = client
            .GetService()
            .map_err(|e| format!("GetService IAudioRenderClient: {e}"))?;
        client
            .Start()
            .map_err(|e| format!("IAudioClient::Start(render): {e}"))?;

        while !stop.load(Ordering::Relaxed) {
            let mut packet = match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(p) => p,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            };
            // 若积压超过 4 包（80 ms），丢弃过时包保低延迟
            let mut drained = 0usize;
            while let Ok(newer) = rx.try_recv() {
                packet = newer;
                drained += 1;
                if drained >= 8 {
                    break;
                }
            }
            let Ok(mut pcm) = crate::audio::decode_stereo_ima_adpcm(&packet) else {
                continue;
            };
            let frames = (pcm.len() / 2) as u32;
            if frames == 0 {
                continue;
            }
            let padding = client.GetCurrentPadding().unwrap_or(0);
            let avail = buffer_frames.saturating_sub(padding);
            let to_write = frames.min(avail);
            if to_write == 0 {
                continue;
            }
            if let Ok(dst) = render.GetBuffer(to_write) {
                if PLAYER_MUTED.load(Ordering::Relaxed) {
                    // 静音：写静音帧保持时钟推进（不写包会让环形缓冲欠载爆音恢复慢）。
                    std::ptr::write_bytes(dst.cast::<u8>(), 0, (to_write as usize) * 4);
                } else {
                    let vol = PLAYER_VOLUME_PERCENT.load(Ordering::Relaxed) as i32;
                    if vol != 100 {
                        for s in pcm.iter_mut() {
                            *s = ((*s as i32 * vol) / 100).clamp(-32768, 32767) as i16;
                        }
                    }
                    std::ptr::copy_nonoverlapping(
                        pcm.as_ptr().cast::<u8>(),
                        dst,
                        (to_write as usize) * 4,
                    );
                }
                let _ = render.ReleaseBuffer(to_write, 0);
            }
        }
        let _ = client.Stop();
    }
    Ok(())
}

/// Phase 4：启动 Windows WASAPI 默认麦克风采集线程（eCapture + AUTOCONVERTPCM），
/// 每 20ms 产出一条 48kHz 立体声 IMA-ADPCM 编码包，供原生查看器远程麦克风上行使用。
pub fn spawn_mic_capture(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<Vec<u8>>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let handle = std::thread::Builder::new()
        .name("mrd-win-mic-cap".into())
        .spawn(move || {
            let _com = ComInitGuard::init();
            let init = unsafe { init_mic_capture_client() };
            let (client, capture) = match init {
                Ok(pair) => {
                    let _ = init_tx.send(Ok(()));
                    pair
                }
                Err(e) => {
                    let _ = init_tx.send(Err(e));
                    return;
                }
            };
            let mut pcm_buf: Vec<i16> = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 4);
            let frame_i16s = AUDIO_FRAME_SAMPLES * 2;
            while !stop.load(Ordering::Relaxed) {
                unsafe {
                    let mut packet_len = capture.GetNextPacketSize().unwrap_or(0);
                    if packet_len == 0 {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    while packet_len > 0 && !stop.load(Ordering::Relaxed) {
                        let mut data_ptr = std::ptr::null_mut();
                        let mut num_frames = 0u32;
                        let mut flags = 0u32;
                        if capture
                            .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                            .is_err()
                        {
                            break;
                        }
                        if num_frames > 0 && !data_ptr.is_null() {
                            let samples = std::slice::from_raw_parts(
                                data_ptr.cast::<i16>(),
                                num_frames as usize * 2,
                            );
                            pcm_buf.extend_from_slice(samples);
                        }
                        let _ = capture.ReleaseBuffer(num_frames);
                        while pcm_buf.len() >= frame_i16s {
                            let chunk: Vec<i16> = pcm_buf.drain(..frame_i16s).collect();
                            if !is_silent_pcm16(&chunk) {
                                let encoded = encode_stereo_ima_adpcm(&chunk);
                                let _ = tx.try_send(encoded);
                            }
                        }
                        packet_len = capture.GetNextPacketSize().unwrap_or(0);
                    }
                }
            }
            unsafe {
                let _ = client.Stop();
            }
        })
        .map_err(|e| format!("spawn_mic_capture: {e}"))?;

    init_rx
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| "mic_capture_init_timeout".to_string())??;
    Ok(handle)
}

unsafe fn init_mic_capture_client() -> Result<(IAudioClient, IAudioCaptureClient), String> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
    let device = enumerator
        .GetDefaultAudioEndpoint(eCapture, eConsole)
        .map_err(|e| format!("GetDefaultAudioEndpoint(eCapture): {e}"))?;
    let client: IAudioClient = device
        .Activate(CLSCTX_ALL, None)
        .map_err(|e| format!("Activate IAudioClient(mic): {e}"))?;
    let fmt = WAVEFORMATEX {
        wFormatTag: WAVE_FORMAT_PCM,
        nChannels: 2,
        nSamplesPerSec: AUDIO_SAMPLE_RATE,
        nAvgBytesPerSec: AUDIO_SAMPLE_RATE * 4,
        nBlockAlign: 4,
        wBitsPerSample: 16,
        cbSize: 0,
    };
    let hns_buffer: i64 = 500_000;
    client
        .Initialize(
            AUDCLNT_SHAREMODE_SHARED,
            AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM | AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY,
            hns_buffer,
            0,
            &fmt,
            None,
        )
        .map_err(|e| format!("IAudioClient::Initialize(mic): {e}"))?;
    let capture: IAudioCaptureClient = client
        .GetService()
        .map_err(|e| format!("GetService IAudioCaptureClient(mic): {e}"))?;
    client
        .Start()
        .map_err(|e| format!("IAudioClient::Start(mic): {e}"))?;
    Ok((client, capture))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Media::Audio::PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE;

    /// 真机验证：开启被控端端点静音（`IAudioEndpointVolume::SetMute(true)`）后，
    /// Process Loopback 仍能完整采集到非静音音频（主控端仍可听音，物理扬声器保持静音）。
    #[test]
    #[ignore = "requires interactive Windows audio endpoint"]
    fn process_loopback_captures_audio_while_host_endpoint_is_muted() {
        let _com = ComInitGuard::init();
        let _mute_guard = engage_host_mute().expect("engage_host_mute");
        assert!(
            WinEndpointMute.get_mute().unwrap(),
            "host endpoint should be muted"
        );

        let cap = unsafe {
            init_process_loopback_capture(
                std::process::id(),
                PROCESS_LOOPBACK_MODE_INCLUDE_TARGET_PROCESS_TREE,
            )
        }
        .expect("init_process_loopback_capture");

        // 向默认渲染端点播放 200ms 440Hz 测试音（因物理端点已静音，现场无声）
        let stop_play = Arc::new(AtomicBool::new(false));
        let (play_tx, play_rx) = std::sync::mpsc::channel();
        let play_handle = spawn_audio_player(stop_play.clone(), play_rx).expect("spawn player");

        let mut tone = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 2);
        for i in 0..AUDIO_FRAME_SAMPLES {
            let t = i as f64 / AUDIO_SAMPLE_RATE as f64;
            let s = (f64::sin(2.0 * std::f64::consts::PI * 440.0 * t) * 18000.0) as i16;
            tone.push(s);
            tone.push(s);
        }
        let pkt = encode_stereo_ima_adpcm(&tone);
        for _ in 0..12 {
            let _ = play_tx.send(pkt.clone());
            std::thread::sleep(Duration::from_millis(15));
        }

        let deadline = std::time::Instant::now() + Duration::from_millis(800);
        let mut non_silent_frames = 0usize;
        unsafe {
            while std::time::Instant::now() < deadline && non_silent_frames == 0 {
                let mut packet_len = cap.capture.GetNextPacketSize().unwrap_or(0);
                if packet_len == 0 {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                while packet_len > 0 {
                    let mut data_ptr = std::ptr::null_mut();
                    let mut num_frames = 0u32;
                    let mut flags = 0u32;
                    if cap
                        .capture
                        .GetBuffer(&mut data_ptr, &mut num_frames, &mut flags, None, None)
                        .is_err()
                    {
                        break;
                    }
                    let total = num_frames as usize * cap.in_channels;
                    if (flags & 0x2) == 0 && !data_ptr.is_null() && total > 0 {
                        let slice = std::slice::from_raw_parts(data_ptr as *const i16, total);
                        if !is_silent_pcm16(slice) {
                            non_silent_frames += num_frames as usize;
                        }
                    }
                    let _ = cap.capture.ReleaseBuffer(num_frames);
                    packet_len = cap.capture.GetNextPacketSize().unwrap_or(0);
                }
            }
            let _ = cap.client.Stop();
        }
        stop_play.store(true, Ordering::SeqCst);
        drop(play_tx);
        let _ = play_handle.join();
        assert!(
            non_silent_frames > 0,
            "Process Loopback must capture non-silent audio even when host endpoint is muted"
        );
    }
}
