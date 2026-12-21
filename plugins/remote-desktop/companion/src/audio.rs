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
}
