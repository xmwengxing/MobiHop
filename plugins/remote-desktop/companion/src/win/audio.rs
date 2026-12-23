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
    is_silent_pcm16, resample_f32_to_stereo_i16, AudioPacket, AudioPlaybackDecoder, HostMuteGuard,
    MuteBackend, AUDIO_FRAME_SAMPLES, AUDIO_SAMPLE_RATE,
};

/// 主控端播放音量百分比（0–100，由原生查看器声音页滑杆/静音按钮驱动）。
/// 全局量：同一进程只有一个系统声音播放线程消费它。
pub static PLAYER_VOLUME_PERCENT: AtomicU32 = AtomicU32::new(100);
pub static PLAYER_MUTED: AtomicBool = AtomicBool::new(false);

/// P1-11：按会话实例持有的播放增益状态，避免多个原生查看器窗口互相覆盖音量/静音。
#[derive(Default)]
pub struct PlayerControl {
    volume: AtomicU32,
    muted: AtomicBool,
}
impl PlayerControl {
    pub fn new() -> Self {
        Self {
            volume: AtomicU32::new(100),
            muted: AtomicBool::new(false),
        }
    }
    pub fn set_volume(&self, percent: u32) {
        self.volume.store(percent.min(100), Ordering::Relaxed);
    }
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }
    pub fn volume(&self) -> u32 {
        self.volume.load(Ordering::Relaxed)
    }
    pub fn is_muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }
}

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

struct ComInitGuard {
    should_uninit: bool,
}
impl ComInitGuard {
    fn init() -> Self {
        // P1-14：RPC_E_CHANGED_MODE 表示线程已以其他套间初始化，必须不调用 CoUninitialize，
        // 否则会把 Linux/调用方已有的 STA 套间拆掉。
        let should_uninit = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok();
        Self { should_uninit }
    }
}
impl Drop for ComInitGuard {
    fn drop(&mut self) {
        if self.should_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// P1-14：解析 WAVE_FORMAT_EXTENSIBLE 的真实 SubFormat（PCM / IEEE_FLOAT），
/// 避免把 32-bit 整型 PCM 误当 float 解码产生爆音，支持 24-bit PCM。
unsafe fn effective_wave_tag(fmt: *const WAVEFORMATEX) -> u16 {
    let tag = (*fmt).wFormatTag;
    if tag != WAVE_FORMAT_EXTENSIBLE || (*fmt).cbSize < 22 {
        return tag;
    }
    let total = 18 + (*fmt).cbSize as usize;
    let bytes = std::slice::from_raw_parts(fmt as *const u8, total);
    if bytes.len() < 40 {
        return tag;
    }
    let sub = &bytes[24..40];
    const PCM_GUID: [u8; 16] = [
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b,
        0x71,
    ];
    const FLOAT_GUID: [u8; 16] = [
        0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b,
        0x71,
    ];
    if sub == PCM_GUID {
        WAVE_FORMAT_PCM
    } else if sub == FLOAT_GUID {
        WAVE_FORMAT_IEEE_FLOAT
    } else {
        0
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
    let tag = effective_wave_tag(mix_ptr);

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

/// 启动 Windows WASAPI Loopback 后台采集线程，每 20 ms 产出一条 PCM16 音频包（由 Host 侧决定编码）。
///
/// 优先使用 Windows 10 2004+ Process Loopback（被控端扬声器静音时仍可完整采集系统音频）；
/// 仅在旧版系统或激活失败时回退传统端点 Loopback。
pub fn spawn_loopback_capture(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<AudioPacket>,
) -> Result<(std::thread::JoinHandle<()>, LoopbackCaptureMode), String> {
    let (ready_tx, ready_rx) =
        std::sync::mpsc::sync_channel::<Result<LoopbackCaptureMode, String>>(1);
    let stop_thread = stop.clone();
    let handle = std::thread::Builder::new()
        .name("mrd-win-audio".into())
        .spawn(move || {
            let _ = run_loopback_loop(stop_thread, tx, ready_tx);
        })
        .map_err(|e| format!("spawn audio thread failed: {e}"))?;
    match ready_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(mode)) => Ok((handle, mode)),
        Ok(Err(e)) => {
            let _ = handle.join();
            Err(e)
        }
        Err(_) => {
            // P1-14：启动超时必须置 stop，避免后台线程随后初始化成功变成孤儿线程。
            stop.store(true, Ordering::SeqCst);
            Err("audio capture startup timed out".into())
        }
    }
}

fn run_loopback_loop(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<AudioPacket>,
    ready_tx: std::sync::mpsc::SyncSender<Result<LoopbackCaptureMode, String>>,
) -> Result<(), String> {
    let _com = ComInitGuard::init();
    unsafe {
        let mut cap = match init_process_loopback_capture(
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

        'capture: loop {
            let direct_pcm16 = cap.tag == WAVE_FORMAT_PCM
                && cap.bits == 16
                && cap.in_channels == 2
                && cap.in_rate == AUDIO_SAMPLE_RATE;
            let mut reinit = false;
            while !stop.load(Ordering::Relaxed) {
                let mut packet_len = match cap.capture.GetNextPacketSize() {
                    Ok(n) => n,
                    Err(_) => {
                        reinit = true;
                        break;
                    }
                };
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
                        // P1-14：设备热插拔 / 默认设备切换会让 WASAPI 返回
                        // AUDCLNT_E_DEVICE_INVALIDATED；重建采集客户端而不是永久死流。
                        reinit = true;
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
                            if cap.tag == WAVE_FORMAT_IEEE_FLOAT && cap.bits == 32 {
                                let slice = std::slice::from_raw_parts(
                                    data_ptr as *const f32,
                                    total_samples,
                                );
                                f32_scratch.extend_from_slice(slice);
                            } else if cap.tag == WAVE_FORMAT_PCM && cap.bits == 16 {
                                let slice = std::slice::from_raw_parts(
                                    data_ptr as *const i16,
                                    total_samples,
                                );
                                f32_scratch.extend(slice.iter().map(|&s| s as f32 / 32768.0));
                            } else if cap.tag == WAVE_FORMAT_PCM && cap.bits == 24 {
                                let bytes = std::slice::from_raw_parts(
                                    data_ptr as *const u8,
                                    total_samples * 3,
                                );
                                f32_scratch.reserve(total_samples);
                                for ch in bytes.as_chunks::<3>().0 {
                                    let v = (ch[0] as i32)
                                        | ((ch[1] as i32) << 8)
                                        | ((ch[2] as i8 as i32) << 16);
                                    f32_scratch.push(v as f32 / 8_388_608.0);
                                }
                            } else if cap.tag == WAVE_FORMAT_PCM && cap.bits == 32 {
                                let slice = std::slice::from_raw_parts(
                                    data_ptr as *const i32,
                                    total_samples,
                                );
                                f32_scratch
                                    .extend(slice.iter().map(|&s| s as f32 / 2_147_483_648.0));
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
                            // Wave 4：采集端不再预编码 IMA，直接送 PCM16 由 Host 直编 Opus 或兼容 IMA。
                            let _ = tx.try_send(AudioPacket::Pcm16(chunk));
                        }
                    }
                    packet_len = match cap.capture.GetNextPacketSize() {
                        Ok(n) => n,
                        Err(_) => {
                            reinit = true;
                            break;
                        }
                    };
                }
                if reinit {
                    break;
                }
            }
            let _ = cap.client.Stop();
            if !reinit || stop.load(Ordering::Relaxed) {
                break 'capture;
            }
            // 设备失效：重新选择 Process Loopback / 端点 Loopback 并恢复采集。
            let rebuilt = match init_process_loopback_capture(
                std::process::id(),
                PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
            ) {
                Ok(c) => Ok(c),
                Err(_) => init_endpoint_loopback_capture(),
            };
            match rebuilt {
                Ok(c) => {
                    cap = c;
                    pcm_accum.clear();
                    f32_scratch.clear();
                }
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(300));
                    if stop.load(Ordering::Relaxed) {
                        break 'capture;
                    }
                    if let Ok(c) = init_process_loopback_capture(
                        std::process::id(),
                        PROCESS_LOOPBACK_MODE_EXCLUDE_TARGET_PROCESS_TREE,
                    )
                    .or_else(|_| init_endpoint_loopback_capture())
                    {
                        cap = c;
                    } else {
                        break 'capture;
                    }
                }
            }
        }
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

/// 启动远程麦克风音频播放线程（Phase 3）：接收主控端上行的强类型音频包（Opus / 旧 IMA / PCM）并在被控端输出。
///
/// 复用共享模式 WASAPI 播放链路（自动重采样至系统混音格式）；若被控端安装了虚拟音频线（如 VB-Cable）
/// 并设为默认播放设备，远端语音即可直接桥接为被控端虚拟麦克风输入，无需捆绑内核驱动。
pub fn spawn_mic_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    spawn_mic_player_on_device(stop, rx, None)
}

/// Phase 2：把远程麦克风显式输出到指定 WASAPI render 设备（设备 ID 为空=默认设备）。
pub fn spawn_mic_player_on_device(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    output_device_id: Option<String>,
) -> Result<(std::thread::JoinHandle<()>, &'static str), String> {
    let handle = spawn_audio_player_on_device(stop, rx, None, output_device_id)?;
    Ok((handle, "wasapi_render"))
}

pub fn spawn_audio_player_on_device(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    control: Option<Arc<PlayerControl>>,
    output_device_id: Option<String>,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("mrd-win-audio-play".into())
        .spawn(move || {
            let _ = run_audio_playback(stop, rx, control, output_device_id);
        })
        .map_err(|e| format!("spawn audio player thread failed: {e}"))
}

/// 启动 Windows WASAPI 共享模式音频播放线程：接收强类型音频包（Opus / IMA-ADPCM / PCM）并解码播放。
///
/// 采用 `AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM`，由系统音频引擎自动重采样到当前输出设备混音格式；
/// 输出设备失效（热插拔/默认设备切换）时自动重连，不因一次 WASAPI 错误永久退出。
pub fn spawn_audio_player(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
) -> Result<std::thread::JoinHandle<()>, String> {
    // 兼容旧调用方（Host 麦克风播放）走全局控制量。
    spawn_audio_player_with_control(stop, rx, None)
}

pub fn spawn_audio_player_with_control(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    control: Option<Arc<PlayerControl>>,
) -> Result<std::thread::JoinHandle<()>, String> {
    spawn_audio_player_on_device(stop, rx, control, None)
}

/// Wave 4：初始化一次 WASAPI 共享模式渲染客户端（默认设备或指定设备 ID）。
unsafe fn init_audio_render_client(
    output_device_id: Option<&str>,
) -> Result<(IAudioClient, IAudioRenderClient, u32), String> {
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .map_err(|e| format!("MMDeviceEnumerator: {e}"))?;
    let device = match output_device_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => {
            let wide = windows::core::HSTRING::from(id);
            enumerator
                .GetDevice(windows::core::PCWSTR(wide.as_ptr()))
                .map_err(|e| format!("GetDevice({id}): {e}"))?
        }
        None => enumerator
            .GetDefaultAudioEndpoint(eRender, eConsole)
            .map_err(|e| format!("GetDefaultAudioEndpoint: {e}"))?,
    };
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
    Ok((client, render, buffer_frames))
}

fn run_audio_playback(
    stop: Arc<AtomicBool>,
    rx: std::sync::mpsc::Receiver<AudioPacket>,
    control: Option<Arc<PlayerControl>>,
    output_device_id: Option<String>,
) -> Result<(), String> {
    let _com = ComInitGuard::init();
    // Wave 4：解码器与待播 PCM 队列跨「输出设备重建」保留，设备失效后自动重连不丢队列。
    let mut decoder = AudioPlaybackDecoder::new();
    // P1-14：已解码 PCM 用 VecDeque 排队，按设备真实可用帧数分段写入，
    // 不贪婪丢包、不截断半帧（截断立体声半帧会产生持续咔哒声）。
    let mut pcm_queue: std::collections::VecDeque<i16> = std::collections::VecDeque::new();
    'reconnect: while !stop.load(Ordering::Relaxed) {
        let init = unsafe { init_audio_render_client(output_device_id.as_deref()) };
        let (client, render, buffer_frames) = match init {
            Ok(ready) => ready,
            Err(e) => {
                crate::log_diag(&format!("[rd-audio] render init failed, retrying: {e}"));
                std::thread::sleep(Duration::from_millis(300));
                continue;
            }
        };
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(p) => {
                    if let Ok(samples) =
                        decoder.decode(&p, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                    {
                        pcm_queue.extend(samples);
                    }
                    // 继续排空积压（最多 32 包），全部保留在队列里而不是丢弃旧包。
                    let mut drained = 0usize;
                    while let Ok(newer) = rx.try_recv() {
                        if let Ok(samples) =
                            decoder.decode(&newer, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                        {
                            pcm_queue.extend(samples);
                        }
                        drained += 1;
                        if drained >= 32 {
                            break;
                        }
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break 'reconnect,
            }
            // 队列超过 2 秒（192k 采样）时丢弃最旧数据防延迟累积。
            // Wave 4：上限检查放在每轮解码之后（GetBuffer 成败/avail=0 都要执行），避免失败路径队列无限增长。
            while pcm_queue.len() > AUDIO_SAMPLE_RATE as usize * 2 * 2 {
                pcm_queue.pop_front();
            }
            let padding = match unsafe { client.GetCurrentPadding() } {
                Ok(p) => p,
                Err(_) => {
                    // 输出设备失效：停止并重建渲染客户端。
                    break;
                }
            };
            let avail = buffer_frames.saturating_sub(padding);
            let queued_frames = (pcm_queue.len() / 2) as u32;
            let to_write = queued_frames.min(avail);
            if to_write == 0 {
                if queued_frames == 0 {
                    continue;
                }
                std::thread::sleep(Duration::from_millis(4));
                continue;
            }
            let buffer_res = unsafe { render.GetBuffer(to_write) };
            if let Ok(dst) = buffer_res {
                let (muted, vol) = match &control {
                    Some(c) => (c.is_muted(), c.volume() as i32),
                    None => (
                        PLAYER_MUTED.load(Ordering::Relaxed),
                        PLAYER_VOLUME_PERCENT.load(Ordering::Relaxed) as i32,
                    ),
                };
                if muted {
                    // 静音：写静音帧保持时钟推进（不写包会让环形缓冲欠载爆音恢复慢）。
                    unsafe {
                        std::ptr::write_bytes(dst.cast::<u8>(), 0, (to_write as usize) * 4);
                    }
                    for _ in 0..(to_write as usize * 2) {
                        pcm_queue.pop_front();
                    }
                } else {
                    let dst_slice = unsafe {
                        std::slice::from_raw_parts_mut(dst.cast::<i16>(), (to_write as usize) * 2)
                    };
                    for out in dst_slice.iter_mut() {
                        let s = pcm_queue.pop_front().unwrap_or(0);
                        *out = if vol == 100 {
                            s
                        } else {
                            ((s as i32 * vol) / 100).clamp(-32768, 32767) as i16
                        };
                    }
                }
                if unsafe { render.ReleaseBuffer(to_write, 0) }.is_err() {
                    break;
                }
            } else {
                // GetBuffer 失败同样代表设备失效，跳出内层重建渲染客户端。
                break;
            }
        }
        unsafe {
            let _ = client.Stop();
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        // 设备失效后稍作退避再重建，避免热插拔瞬间忙等。
        std::thread::sleep(Duration::from_millis(300));
    }
    Ok(())
}

/// Phase 4 + Wave 4：启动 Windows WASAPI 默认麦克风采集线程（eCapture + AUTOCONVERTPCM），
/// 每 20ms 产出一条 48kHz 立体声 PCM16 音频包（由发送侧按对端能力直编 Opus 或兼容 IMA）。
///
/// 设备失效（热插拔/默认输入设备切换导致 `GetBuffer`/`GetNextPacketSize` 报错）时自动重建采集客户端。
pub fn spawn_mic_capture(
    stop: Arc<AtomicBool>,
    tx: mpsc::Sender<AudioPacket>,
) -> Result<std::thread::JoinHandle<()>, String> {
    let (init_tx, init_rx) = std::sync::mpsc::sync_channel::<Result<(), String>>(1);
    let stop_thread = stop.clone();
    let handle = std::thread::Builder::new()
        .name("mrd-win-mic-cap".into())
        .spawn(move || {
            let _com = ComInitGuard::init();
            let stop = stop_thread;
            let mut first_init = true;
            while !stop.load(Ordering::Relaxed) {
                let init = unsafe { init_mic_capture_client() };
                let (client, capture) = match init {
                    Ok(pair) => {
                        if first_init {
                            let _ = init_tx.send(Ok(()));
                            first_init = false;
                        }
                        pair
                    }
                    Err(e) => {
                        if first_init {
                            let _ = init_tx.send(Err(e));
                            return;
                        }
                        // 重建失败（设备暂时不可用）：短暂退避后重试，直到停止。
                        std::thread::sleep(Duration::from_millis(300));
                        continue;
                    }
                };
                let mut pcm_buf: Vec<i16> = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 4);
                let frame_i16s = AUDIO_FRAME_SAMPLES * 2;
                let mut device_lost = false;
                'session: while !stop.load(Ordering::Relaxed) {
                    unsafe {
                        let mut packet_len = match capture.GetNextPacketSize() {
                            Ok(n) => n,
                            Err(_) => {
                                device_lost = true;
                                break 'session;
                            }
                        };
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
                                device_lost = true;
                                break;
                            }
                            // P1-14：AUDCLNT_BUFFERFLAGS_SILENT(0x2) 表示缓冲区已静音，
                            // 底层数据未定义，不能当作真实采样编码发送噪声。
                            if num_frames > 0 && !data_ptr.is_null() && (flags & 0x2) == 0 {
                                let samples = std::slice::from_raw_parts(
                                    data_ptr.cast::<i16>(),
                                    num_frames as usize * 2,
                                );
                                pcm_buf.extend_from_slice(samples);
                            }
                            if capture.ReleaseBuffer(num_frames).is_err() {
                                device_lost = true;
                                break;
                            }
                            while pcm_buf.len() >= frame_i16s {
                                let chunk: Vec<i16> = pcm_buf.drain(..frame_i16s).collect();
                                if !is_silent_pcm16(&chunk) {
                                    let _ = tx.try_send(AudioPacket::Pcm16(chunk));
                                }
                            }
                            packet_len = match capture.GetNextPacketSize() {
                                Ok(n) => n,
                                Err(_) => {
                                    device_lost = true;
                                    break;
                                }
                            };
                        }
                    }
                    if device_lost {
                        break 'session;
                    }
                }
                unsafe {
                    let _ = client.Stop();
                }
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                if device_lost {
                    // 设备失效：稍作退避后回到外层重建采集客户端（原实现只 break 内层导致永久空转）。
                    std::thread::sleep(Duration::from_millis(300));
                }
            }
        })
        .map_err(|e| format!("spawn_mic_capture: {e}"))?;

    match init_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(())) => Ok(handle),
        Ok(Err(e)) => {
            stop.store(true, Ordering::SeqCst);
            Err(e)
        }
        Err(_) => {
            stop.store(true, Ordering::SeqCst);
            Err("mic_capture_init_timeout".to_string())
        }
    }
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
        let pkt = AudioPacket::Pcm16(tone);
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
