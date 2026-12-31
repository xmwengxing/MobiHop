//! RD10 远程系统音频编解码（零外部 C 依赖 IMA-ADPCM 4:1 压缩）与静音保护状态机。
//!
//! 帧格式（每包 20 ms，48 kHz 立体声 = 960 samples/ch）：
//! - 每个声道 4 字节头：`predictor(i16 LE) | step_index(u8) | reserved(u8)`；
//! - 后续按字节交错存放 4-bit IMA-ADPCM nibble（低 4 位 = 左声道，高 4 位 = 右声道，单声道则低/高各一采样）；
//! - 48 kHz 立体声 20 ms 仅约 **968 字节**（约 387 kbps），相比原始 PCM 1536 kbps 压缩 4 倍，
//!   无任何 GPL/LGPL 外部库依赖，且浏览器 JS 可在几十行内零延迟解码送入 WebAudio。

pub const AUDIO_SAMPLE_RATE: u32 = 48_000;
pub const AUDIO_CHANNELS: u8 = 2;
/// 20 ms 帧长（每声道采样数）。
pub const AUDIO_FRAME_SAMPLES: usize = 960;
/// 静音抑制阈值（16-bit PCM 峰值低于此值视作静音，不发空包节省带宽）。
pub const SILENCE_PEAK_THRESHOLD: i16 = 8;

const INDEX_TABLE: [i8; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[derive(Debug, Clone, Copy, Default)]
struct ImaState {
    predictor: i32,
    index: i32,
}

impl ImaState {
    fn encode_sample(&mut self, sample: i16) -> u8 {
        let step = STEP_TABLE[self.index as usize];
        let mut diff = sample as i32 - self.predictor;
        let mut code = 0u8;
        if diff < 0 {
            code = 8;
            diff = -diff;
        }
        let mut vpdiff = step >> 3;
        if diff >= step {
            code |= 4;
            diff -= step;
            vpdiff += step;
        }
        if diff >= (step >> 1) {
            code |= 2;
            diff -= step >> 1;
            vpdiff += step >> 1;
        }
        if diff >= (step >> 2) {
            code |= 1;
            vpdiff += step >> 2;
        }
        if code & 8 != 0 {
            self.predictor -= vpdiff;
        } else {
            self.predictor += vpdiff;
        }
        self.predictor = self.predictor.clamp(-32768, 32767);
        self.index = (self.index + INDEX_TABLE[code as usize] as i32).clamp(0, 88);
        code
    }

    fn decode_sample(&mut self, code: u8) -> i16 {
        let step = STEP_TABLE[self.index as usize];
        let mut vpdiff = step >> 3;
        if code & 4 != 0 {
            vpdiff += step;
        }
        if code & 2 != 0 {
            vpdiff += step >> 1;
        }
        if code & 1 != 0 {
            vpdiff += step >> 2;
        }
        if code & 8 != 0 {
            self.predictor -= vpdiff;
        } else {
            self.predictor += vpdiff;
        }
        self.predictor = self.predictor.clamp(-32768, 32767);
        self.index = (self.index + INDEX_TABLE[(code & 0x0f) as usize] as i32).clamp(0, 88);
        self.predictor as i16
    }
}

/// 检查交错 PCM16 帧是否全部静音。
pub fn is_silent_pcm16(samples: &[i16]) -> bool {
    samples
        .iter()
        .all(|&s| s.saturating_abs() < SILENCE_PEAK_THRESHOLD)
}

/// 将立体声交错 PCM16（`[L0, R0, L1, R1, ...]`）编码为自包含 IMA-ADPCM 包。
pub fn encode_stereo_ima_adpcm(pcm_interleaved: &[i16]) -> Vec<u8> {
    let pairs = pcm_interleaved.len() / 2;
    if pairs == 0 {
        return Vec::new();
    }
    let mut left = ImaState {
        predictor: pcm_interleaved[0] as i32,
        index: 0,
    };
    let mut right = ImaState {
        predictor: pcm_interleaved[1] as i32,
        index: 0,
    };
    let mut out = Vec::with_capacity(8 + pairs.saturating_sub(1));
    out.extend_from_slice(&(left.predictor as i16).to_le_bytes());
    out.push(left.index as u8);
    out.push(0);
    out.extend_from_slice(&(right.predictor as i16).to_le_bytes());
    out.push(right.index as u8);
    out.push(0);

    for i in 1..pairs {
        let lc = left.encode_sample(pcm_interleaved[i * 2]);
        let rc = right.encode_sample(pcm_interleaved[i * 2 + 1]);
        out.push((lc & 0x0f) | ((rc & 0x0f) << 4));
    }
    out
}

/// 解码立体声 IMA-ADPCM 包为交错 PCM16。
pub fn decode_stereo_ima_adpcm(packet: &[u8]) -> Result<Vec<i16>, String> {
    if packet.len() < 8 {
        return Err("audio packet shorter than 8-byte header".into());
    }
    let mut left = ImaState {
        predictor: i16::from_le_bytes([packet[0], packet[1]]) as i32,
        index: (packet[2] as i32).clamp(0, 88),
    };
    let mut right = ImaState {
        predictor: i16::from_le_bytes([packet[4], packet[5]]) as i32,
        index: (packet[6] as i32).clamp(0, 88),
    };
    let body = &packet[8..];
    let mut out = Vec::with_capacity((body.len() + 1) * 2);
    out.push(left.predictor as i16);
    out.push(right.predictor as i16);
    for &byte in body {
        let l = left.decode_sample(byte & 0x0f);
        let r = right.decode_sample((byte >> 4) & 0x0f);
        out.push(l);
        out.push(r);
    }
    Ok(out)
}

/// 将任意采样率的立体声 f32 简单线性重采样到 48 kHz i16 交错缓冲。
pub fn resample_f32_to_stereo_i16(
    input: &[f32],
    in_channels: usize,
    in_rate: u32,
    out_rate: u32,
    out: &mut Vec<i16>,
) {
    if in_channels == 0 || in_rate == 0 || input.is_empty() {
        return;
    }
    let in_frames = input.len() / in_channels;
    if in_frames == 0 {
        return;
    }
    let out_frames = ((in_frames as u64 * out_rate as u64) / in_rate as u64).max(1) as usize;
    let ratio = in_frames as f64 / out_frames as f64;
    out.reserve(out_frames * 2);
    for i in 0..out_frames {
        let src_pos = (i as f64 * ratio).min((in_frames - 1) as f64);
        let idx = src_pos as usize;
        let l = input[idx * in_channels];
        let r = if in_channels >= 2 {
            input[idx * in_channels + 1]
        } else {
            l
        };
        out.push((l.clamp(-1.0, 1.0) * 32767.0) as i16);
        out.push((r.clamp(-1.0, 1.0) * 32767.0) as i16);
    }
}

/// 被控端静音保护抽象：开启静音时保存原始状态，Drop 时强制恢复。
pub trait MuteBackend: Send {
    fn get_mute(&self) -> Result<bool, String>;
    fn set_mute(&self, muted: bool) -> Result<(), String>;
}

pub struct HostMuteGuard<B: MuteBackend> {
    backend: B,
    original_muted: bool,
    active: bool,
}

impl<B: MuteBackend> HostMuteGuard<B> {
    pub fn engage(backend: B) -> Result<Self, String> {
        let original_muted = backend.get_mute()?;
        if !original_muted {
            backend.set_mute(true)?;
        }
        Ok(Self {
            backend,
            original_muted,
            active: true,
        })
    }

    pub fn restore_now(&mut self) {
        if self.active {
            self.active = false;
            if !self.original_muted {
                let _ = self.backend.set_mute(false);
            }
        }
    }
}

impl<B: MuteBackend> Drop for HostMuteGuard<B> {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Phase 2：静音保活间隔（毫秒）。
pub const SILENCE_KEEPALIVE_MS: u64 = 100;
/// Phase 2：Opus 每 20ms 默认目标码率（立体声 64 kbps，单声道 32 kbps）。
pub const OPUS_STEREO_BITRATE_BPS: i32 = 64_000;
pub const OPUS_MONO_BITRATE_BPS: i32 = 32_000;

use rusty_opus::multistream::{OpusMSDecoder, OpusMSEncoder};

enum OpusEncInner {
    Channel2(Box<rusty_opus::OpusEncoder>),
    Multi(OpusMSEncoder),
}

/// 有状态 Opus 编码器（支持 1/2 声道与映射族 1 多声道）。
pub struct OpusStreamEncoder {
    inner: OpusEncInner,
    pub sample_rate: u32,
    pub channels: usize,
    out_buf: Vec<u8>,
}

impl OpusStreamEncoder {
    pub fn new(sample_rate: u32, channels: u8, bitrate_bps: Option<i32>) -> Result<Self, String> {
        let channels = channels.max(1) as usize;
        if !(1..=8).contains(&channels) {
            return Err(format!("unsupported audio channel count: {channels}"));
        }
        let rate = sample_rate as i32;
        let bitrate = bitrate_bps.unwrap_or(if channels >= 2 {
            OPUS_STEREO_BITRATE_BPS
        } else {
            OPUS_MONO_BITRATE_BPS
        });
        let inner = if channels <= 2 {
            let mut enc =
                rusty_opus::OpusEncoder::new(rate, channels, rusty_opus::Application::Audio)
                    .map_err(|e| format!("opus encoder init: {e:?}"))?;
            enc.bitrate_bps = bitrate;
            enc.use_inband_fec = true;
            enc.use_dtx = true;
            enc.packet_loss_perc = 10;
            enc.complexity = 5;
            OpusEncInner::Channel2(Box::new(enc))
        } else {
            let mut enc = OpusMSEncoder::new(rate, channels, 1, rusty_opus::Application::Audio)
                .map_err(|e| format!("opus multistream encoder init: {e:?}"))?;
            enc.set_bitrate(bitrate.saturating_mul(channels as i32 / 2).max(32_000));
            OpusEncInner::Multi(enc)
        };
        Ok(Self {
            inner,
            sample_rate,
            channels,
            out_buf: vec![0u8; 4000],
        })
    }

    /// 编码一段交错 PCM16（帧长 = pcm.len() / channels）。
    pub fn encode_pcm16(&mut self, pcm_interleaved: &[i16]) -> Result<Vec<u8>, String> {
        let frame_size = pcm_interleaved.len() / self.channels;
        if frame_size == 0 {
            return Ok(Vec::new());
        }
        let mut f32_buf = Vec::with_capacity(pcm_interleaved.len());
        for &s in pcm_interleaved {
            f32_buf.push(s as f32 / 32768.0);
        }
        match &mut self.inner {
            OpusEncInner::Channel2(enc) => {
                let n = enc
                    .encode(&f32_buf, frame_size, &mut self.out_buf)
                    .map_err(|e| format!("opus encode: {e:?}"))?;
                Ok(self.out_buf[..n].to_vec())
            }
            OpusEncInner::Multi(enc) => enc
                .encode(&f32_buf, frame_size)
                .map_err(|e| format!("opus multistream encode: {e:?}")),
        }
    }

    /// 编码一帧静音作为 DTX/舒适噪声保活包。
    pub fn encode_silence(&mut self, frame_samples: usize) -> Result<Vec<u8>, String> {
        let zeros = vec![0i16; frame_samples * self.channels];
        self.encode_pcm16(&zeros)
    }
}

enum OpusDecInner {
    Channel2(Box<rusty_opus::OpusDecoder>),
    Multi(OpusMSDecoder),
}

/// 有状态 Opus 解码器（空包走 PLC 丢包隐藏）。
pub struct OpusStreamDecoder {
    inner: OpusDecInner,
    pub sample_rate: u32,
    pub channels: usize,
}

impl OpusStreamDecoder {
    pub fn new(sample_rate: u32, channels: u8) -> Result<Self, String> {
        let channels = channels.max(1) as usize;
        if !(1..=8).contains(&channels) {
            return Err(format!("unsupported audio channel count: {channels}"));
        }
        let inner = if channels <= 2 {
            OpusDecInner::Channel2(Box::new(
                rusty_opus::OpusDecoder::new(sample_rate as i32, channels)
                    .map_err(|e| format!("opus decoder init: {e:?}"))?,
            ))
        } else {
            OpusDecInner::Multi(
                OpusMSDecoder::new(sample_rate as i32, channels, 1)
                    .map_err(|e| format!("opus multistream decoder init: {e:?}"))?,
            )
        };
        Ok(Self {
            inner,
            sample_rate,
            channels,
        })
    }

    /// 解码 Opus 包；`packet` 为空表示丢包，调用 PLC 隐藏。
    pub fn decode_pcm16(
        &mut self,
        packet: &[u8],
        frame_samples: usize,
    ) -> Result<Vec<i16>, String> {
        let mut out = vec![0f32; frame_samples * self.channels];
        let n = match &mut self.inner {
            OpusDecInner::Channel2(dec) => dec
                .decode(packet, frame_samples, &mut out)
                .map_err(|e| format!("opus decode: {e:?}"))?,
            OpusDecInner::Multi(dec) => dec
                .decode(packet, frame_samples, &mut out)
                .map_err(|e| format!("opus multistream decode: {e:?}"))?,
        };
        let mut pcm = Vec::with_capacity(n * self.channels);
        for &s in &out[..n * self.channels] {
            pcm.push((s.clamp(-1.0, 1.0) * 32767.0).round() as i16);
        }
        Ok(pcm)
    }
}

/// Wave 4：强类型音频包（采集/播放/传输统一载体）。
///
/// 以前内部管道把 PCM 先编成 IMA-ADPCM，再在 Host 侧解回 PCM 重编 Opus，造成二次有损；
/// 现在采集端直接产出 `Pcm16`，由 Host 视对端能力直编 Opus（或兼容旧端编 IMA），
/// 协议层收到的包用 `from_wire` 还原为强类型，不再依赖魔术前缀嗅探。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AudioPacket {
    /// 交错 PCM16（立体声 `[L0, R0, L1, R1, ...]`）。
    Pcm16(Vec<i16>),
    /// 裸 Opus 包（无内部前缀，可直接上线协议 `codec: "opus"`）。
    Opus(Vec<u8>),
    /// 旧版 IMA-ADPCM 包（自包含 8 字节头 + nibble 本帧）。
    ImaAdpcm(Vec<u8>),
}

impl AudioPacket {
    /// 按协议 `codec` 字段构造音频包：`opus`（忽略大小写）→ Opus，其余/空 → 旧版 IMA 兼容。
    pub fn from_wire(codec: &str, data: Vec<u8>) -> Self {
        if codec.eq_ignore_ascii_case("opus") {
            Self::Opus(data)
        } else {
            Self::ImaAdpcm(data)
        }
    }

    /// 协议上线时使用的 codec 名称。
    pub fn codec_name(&self) -> &'static str {
        match self {
            Self::Pcm16(_) => "pcm16",
            Self::Opus(_) => "opus",
            Self::ImaAdpcm(_) => "ima_adpcm",
        }
    }
}

/// 播放线程内有状态音频解码器：按强类型包分派 Opus / IMA-ADPCM / 直通 PCM。
pub enum AudioPlaybackDecoder {
    Opus {
        decoder: Box<OpusStreamDecoder>,
        channels: u8,
        sample_rate: u32,
    },
    Ima,
}

impl AudioPlaybackDecoder {
    pub fn new() -> Self {
        Self::Ima
    }

    pub fn decode(
        &mut self,
        packet: &AudioPacket,
        frame_samples: usize,
        channels: u8,
        sample_rate: u32,
    ) -> Result<Vec<i16>, String> {
        match packet {
            AudioPacket::Pcm16(pcm) => Ok(pcm.clone()),
            AudioPacket::Opus(data) => {
                let channels = if channels == 0 { 2 } else { channels };
                let need_rebuild = !matches!(
                    self,
                    Self::Opus { decoder, .. }
                        if decoder.channels == channels as usize && decoder.sample_rate == sample_rate
                );
                if need_rebuild {
                    *self = Self::Opus {
                        decoder: Box::new(OpusStreamDecoder::new(sample_rate, channels)?),
                        channels,
                        sample_rate,
                    };
                }
                match self {
                    Self::Opus { decoder, .. } => decoder.decode_pcm16(data, frame_samples),
                    Self::Ima => unreachable!(),
                }
            }
            AudioPacket::ImaAdpcm(data) => decode_stereo_ima_adpcm(data),
        }
    }
}

impl Default for AudioPlaybackDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// 静音保活节拍器：音频开启且长期无采集数据时，每 100ms 提示补发一帧 Opus 静音。
#[derive(Debug, Default)]
pub struct SilenceKeepalive {
    last_emit_ms: u64,
}

impl SilenceKeepalive {
    /// 记录一次真实音频发送时间，静音保活从该时刻重新计时。
    pub fn mark(&mut self, now_ms: u64) {
        self.last_emit_ms = now_ms;
    }

    pub fn due(&mut self, now_ms: u64) -> bool {
        if self.last_emit_ms == 0 {
            self.last_emit_ms = now_ms;
            return false;
        }
        if now_ms.saturating_sub(self.last_emit_ms) >= SILENCE_KEEPALIVE_MS {
            self.last_emit_ms = now_ms;
            true
        } else {
            false
        }
    }
}

/// 按会话实例持有的播放音量/静音控制（跨平台共用，避免多查看器窗口互覆盖）。
#[derive(Debug)]
pub struct PlayerControl {
    volume: std::sync::atomic::AtomicU32,
    muted: std::sync::atomic::AtomicBool,
}

impl Default for PlayerControl {
    fn default() -> Self {
        Self::new()
    }
}

impl PlayerControl {
    pub fn new() -> Self {
        Self {
            volume: std::sync::atomic::AtomicU32::new(100),
            muted: std::sync::atomic::AtomicBool::new(false),
        }
    }
    pub fn set_volume(&self, percent: u32) {
        self.volume
            .store(percent.min(100), std::sync::atomic::Ordering::Relaxed);
    }
    pub fn set_muted(&self, muted: bool) {
        self.muted
            .store(muted, std::sync::atomic::Ordering::Relaxed);
    }
    pub fn volume(&self) -> u32 {
        self.volume.load(std::sync::atomic::Ordering::Relaxed)
    }
    pub fn is_muted(&self) -> bool {
        self.muted.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn ima_adpcm_stereo_roundtrip_preserves_waveform_and_compresses_4x() {
        let mut pcm = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 2);
        for i in 0..AUDIO_FRAME_SAMPLES {
            let t = i as f64 / AUDIO_SAMPLE_RATE as f64;
            let l = (f64::sin(2.0 * std::f64::consts::PI * 440.0 * t) * 20000.0) as i16;
            let r = (f64::sin(2.0 * std::f64::consts::PI * 880.0 * t) * 16000.0) as i16;
            pcm.push(l);
            pcm.push(r);
        }
        assert!(!is_silent_pcm16(&pcm));

        let encoded = encode_stereo_ima_adpcm(&pcm);
        // 原始 3840 B → 压缩后 967 B（~4:1）
        assert_eq!(encoded.len(), 8 + AUDIO_FRAME_SAMPLES - 1);

        let decoded = decode_stereo_ima_adpcm(&encoded).unwrap();
        assert_eq!(decoded.len(), pcm.len());

        let mse: f64 = pcm
            .iter()
            .zip(decoded.iter())
            .map(|(&a, &b)| {
                let d = a as f64 - b as f64;
                d * d
            })
            .sum::<f64>()
            / pcm.len() as f64;
        let rms_err = mse.sqrt();
        // 4-bit IMA-ADPCM 从 step_index=0 起步，880Hz/20000 振幅正弦波典型 SNR ~28-31 dB（RMS < 700）
        assert!(rms_err < 700.0, "ADPCM RMS error too high: {rms_err}");
        // 稳定段（跳过前 16 个步长自适应采样）误差应更低
        let steady_mse: f64 = pcm[32..]
            .iter()
            .zip(decoded[32..].iter())
            .map(|(&a, &b)| {
                let d = a as f64 - b as f64;
                d * d
            })
            .sum::<f64>()
            / (pcm.len() - 32) as f64;
        assert!(
            steady_mse.sqrt() < 350.0,
            "ADPCM steady-state RMS error too high: {}",
            steady_mse.sqrt()
        );
    }

    #[test]
    fn silence_detector_skips_quiet_frames() {
        assert!(is_silent_pcm16(&[0i16; 64]));
        assert!(is_silent_pcm16(&[3, -4, 0, 7, -7]));
        assert!(!is_silent_pcm16(&[0, 0, 120, 0]));
    }

    #[test]
    fn host_mute_guard_always_restores_original_state_on_drop() {
        struct MockMute(Arc<AtomicBool>);
        impl MuteBackend for MockMute {
            fn get_mute(&self) -> Result<bool, String> {
                Ok(self.0.load(Ordering::Acquire))
            }
            fn set_mute(&self, muted: bool) -> Result<(), String> {
                self.0.store(muted, Ordering::Release);
                Ok(())
            }
        }
        let muted = Arc::new(AtomicBool::new(false));
        {
            let _guard = HostMuteGuard::engage(MockMute(muted.clone())).unwrap();
            assert!(muted.load(Ordering::Acquire));
        }
        assert!(
            !muted.load(Ordering::Acquire),
            "must restore unmuted on drop"
        );
    }

    #[test]
    fn opus_stereo_roundtrip_and_plc_fill_frame() {
        let mut pcm = Vec::with_capacity(AUDIO_FRAME_SAMPLES * 2);
        for i in 0..AUDIO_FRAME_SAMPLES {
            let t = i as f64 / AUDIO_SAMPLE_RATE as f64;
            pcm.push((f64::sin(2.0 * std::f64::consts::PI * 440.0 * t) * 16000.0) as i16);
            pcm.push((f64::sin(2.0 * std::f64::consts::PI * 660.0 * t) * 16000.0) as i16);
        }
        let mut enc = OpusStreamEncoder::new(AUDIO_SAMPLE_RATE, 2, None).unwrap();
        let pkt = enc.encode_pcm16(&pcm).unwrap();
        assert!(
            !pkt.is_empty() && pkt.len() < 1500,
            "packet len {}",
            pkt.len()
        );
        let mut dec = OpusStreamDecoder::new(AUDIO_SAMPLE_RATE, 2).unwrap();
        let decoded = dec.decode_pcm16(&pkt, AUDIO_FRAME_SAMPLES).unwrap();
        assert_eq!(decoded.len(), AUDIO_FRAME_SAMPLES * 2);
        assert!(decoded.iter().any(|&s| s.abs() > 100));
        // 空包触发 PLC，仍输出完整 20ms 帧而不报错。
        let concealed = dec.decode_pcm16(&[], AUDIO_FRAME_SAMPLES).unwrap();
        assert_eq!(concealed.len(), AUDIO_FRAME_SAMPLES * 2);
    }

    #[test]
    fn opus_multichannel_roundtrip() {
        let mut pcm = vec![0i16; AUDIO_FRAME_SAMPLES * 6];
        for i in 0..AUDIO_FRAME_SAMPLES {
            pcm[i * 6] = (f64::sin(i as f64 / 20.0) * 12000.0) as i16;
            pcm[i * 6 + 5] = (f64::sin(i as f64 / 35.0) * 9000.0) as i16;
        }
        let mut enc = OpusStreamEncoder::new(AUDIO_SAMPLE_RATE, 6, None).unwrap();
        let pkt = enc.encode_pcm16(&pcm).unwrap();
        let mut dec = OpusStreamDecoder::new(AUDIO_SAMPLE_RATE, 6).unwrap();
        let decoded = dec.decode_pcm16(&pkt, AUDIO_FRAME_SAMPLES).unwrap();
        assert_eq!(decoded.len(), pcm.len());
        assert!(decoded.iter().any(|&s| s.abs() > 50));
    }

    #[test]
    fn playback_decoder_handles_opus_ima_and_pcm_packets() {
        let mut enc = OpusStreamEncoder::new(AUDIO_SAMPLE_RATE, 2, None).unwrap();
        let pcm = vec![0i16; AUDIO_FRAME_SAMPLES * 2];
        let silence = enc.encode_silence(AUDIO_FRAME_SAMPLES).unwrap();
        let opus_pkt = AudioPacket::from_wire("Opus", silence);
        assert_eq!(opus_pkt.codec_name(), "opus");
        let mut decoder = AudioPlaybackDecoder::new();
        let out = decoder
            .decode(&opus_pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
            .unwrap();
        assert_eq!(out.len(), pcm.len());
        // 旧 IMA 包仍按 IMA 解码，保持后向兼容。
        let ima = encode_stereo_ima_adpcm(&pcm);
        let ima_pkt = AudioPacket::from_wire("ima_adpcm", ima);
        assert_eq!(ima_pkt.codec_name(), "ima_adpcm");
        let mut decoder2 = AudioPlaybackDecoder::new();
        let out2 = decoder2
            .decode(&ima_pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
            .unwrap();
        assert_eq!(out2.len(), pcm.len());
        // 未知/空 codec 回落旧 IMA（兼容老版本 Host）。
        assert!(matches!(
            AudioPacket::from_wire("", vec![1, 2, 3]),
            AudioPacket::ImaAdpcm(v) if v == vec![1, 2, 3]
        ));
        // PCM 包直通，不经过有损编解码。
        let pcm_pkt = AudioPacket::Pcm16(vec![123, -456, 0, 7]);
        assert_eq!(
            decoder2
                .decode(&pcm_pkt, AUDIO_FRAME_SAMPLES, 2, AUDIO_SAMPLE_RATE)
                .unwrap(),
            vec![123, -456, 0, 7]
        );
    }

    #[test]
    fn silence_keepalive_emits_once_per_interval() {
        let mut k = SilenceKeepalive::default();
        assert!(!k.due(1_000));
        assert!(!k.due(1_050));
        assert!(k.due(1_100));
        assert!(!k.due(1_150));
        assert!(k.due(1_200));
    }
}
