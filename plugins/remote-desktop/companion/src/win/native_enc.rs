//! Phase 2：原生硬件编码器（运行时动态加载 NVENC / AMF 驱动 DLL，失败回退 MF）。
//!
//! - NVENC：`rusty_nvenc` 运行时加载 `nvEncodeAPI64.dll`，支持 H.264 / HEVC Main10
//!   （P010）、热改码率（`reconfigure`）、强制 IDR、动态 SEI 注入；
//! - AMF：`amffi` 运行时加载 `amfrt64.dll`，这里执行可用性探测，编码主路径当前由
//!   NVENC 承担，AMD 平台探测到 AMF 但未实现编码时会安全回退到 Media Foundation；
//! - YUV 4:4:4：NVENC/AMF 公共 API 不接受 4:4:4 表面，`open_native` 返回不支持，
//!   由调用方回退 MF 的 High 4:4:4 Predictive。

use crate::video::{
    EncodeError, EncodedFrame, Encoder, EncoderConfig, EncoderKind, PixelFormat, VideoCodec,
};
use rusty_nvenc::{
    Config as NvConfig, Encoder as NvEncoder, Frame as NvFrame, PixelFormat as NvPixelFormat,
    Preset, RateControl, Tuning,
};

/// AMF 运行时可用性探测（动态加载 `amfrt64.dll`，不静态链接任何 AMD 专有库）。
pub fn amf_runtime_available() -> bool {
    amffi::amf_init().is_ok()
}

/// 原生编码器是否对当前配置可用（4:4:4 不支持，交由 MF 处理）。
pub fn supports_config(config: &EncoderConfig) -> bool {
    config.pixel_format != PixelFormat::Yuv444
        && matches!(config.codec, VideoCodec::H264 | VideoCodec::Hevc)
        && config.hdr_transfer != crate::video::HdrTransfer::Hlg
}

pub struct NvencEncoder {
    inner: NvEncoder,
    width: u32,
    height: u32,
    pixel_format: PixelFormat,
    codec: VideoCodec,
    bitrate_bps: u32,
    force_keyframe: bool,
    pending_sei: Vec<Vec<u8>>,
    dynamic_hdr_enabled: bool,
    hdr_target_peak_nits: u32,
    drained: bool,
}

impl NvencEncoder {
    pub fn open(config: &EncoderConfig) -> Result<Self, EncodeError> {
        config.validate()?;
        if !supports_config(config) {
            return Err(EncodeError::InvalidConfig(
                "native NVENC does not support this pixel format/codec".into(),
            ));
        }
        let mut c = match config.codec {
            VideoCodec::Hevc => NvConfig::hevc(config.width, config.height),
            _ => NvConfig::h264(config.width, config.height),
        };
        c.pixel_format = if config.pixel_format == PixelFormat::P010 {
            NvPixelFormat::P010
        } else {
            NvPixelFormat::Nv12
        };
        c.frame_rate = (config.fps.max(1), 1);
        c.preset = Preset::P4;
        c.tuning = Tuning::UltraLowLatency;
        c.b_frames = Some(0);
        c.zero_reorder_delay = Some(true);
        c.gop_length = None;
        c.rate_control = RateControl::cbr(config.bitrate_bps.max(500_000));
        let inner = NvEncoder::new(&c)
            .map_err(|e| EncodeError::NoEncoder(format!("NVENC unavailable: {e}")))?;
        Ok(Self {
            inner,
            width: config.width,
            height: config.height,
            pixel_format: config.pixel_format,
            codec: config.codec,
            bitrate_bps: config.bitrate_bps.max(500_000),
            force_keyframe: false,
            pending_sei: Vec::new(),
            dynamic_hdr_enabled: false,
            hdr_target_peak_nits: 0,
            drained: false,
        })
    }

    fn packet_to_frame(&self, pkt: rusty_nvenc::Packet) -> EncodedFrame {
        let mut data = pkt.data;
        if self.codec == VideoCodec::Hevc {
            for sei in &self.pending_sei {
                data = crate::hdr_meta::insert_hevc_prefix_sei(&data, sei);
            }
        }
        EncodedFrame {
            data,
            keyframe: pkt.keyframe,
            pts_100ns: pkt.pts as i64,
        }
    }

    fn inject_parameter_sets(&self, mut data: Vec<u8>) -> Vec<u8> {
        if self.codec == VideoCodec::Hevc {
            if let Ok(ps) = self.inner.parameter_sets() {
                if !ps.is_empty() {
                    let info = crate::annexb::inspect_hevc(&data);
                    if info.has_idr && !info.has_sps {
                        let mut out = Vec::with_capacity(ps.len() + data.len());
                        out.extend_from_slice(&ps);
                        out.append(&mut data);
                        return out;
                    }
                }
            }
        }
        data
    }
}

impl Encoder for NvencEncoder {
    fn kind(&self) -> EncoderKind {
        EncoderKind::Hardware
    }

    fn name(&self) -> &str {
        "NVENC (native, dynamic nvEncodeAPI)"
    }

    fn pixel_format(&self) -> PixelFormat {
        self.pixel_format
    }

    fn encode(&mut self, frame: &[u8], pts_100ns: i64) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.drained {
            return Err(EncodeError::InvalidConfig("NVENC already flushed".into()));
        }
        let expected = self.pixel_format.frame_len(self.width, self.height);
        if frame.len() < expected {
            return Err(EncodeError::InvalidConfig(format!(
                "NVENC input buffer {} bytes, expected at least {expected}",
                frame.len()
            )));
        }
        let pts = (pts_100ns.max(0) as u64) * 100 / 10; // 100ns -> arbitrary ticks
        let result = if self.pixel_format == PixelFormat::P010 {
            let mut buf = Vec::with_capacity(frame.len() / 2);
            for c in frame[..expected].as_chunks::<2>().0 {
                buf.push(u16::from_le_bytes([c[0], c[1]]));
            }
            let mut f = NvFrame::from_p010(&buf, self.width, self.height, pts)
                .map_err(|e| EncodeError::InvalidConfig(format!("NVENC P010 frame: {e}")))?;
            f.force_keyframe = self.force_keyframe;
            self.inner.encode(&f)
        } else {
            let mut f = NvFrame::from_nv12(&frame[..expected], self.width, self.height, pts)
                .map_err(|e| EncodeError::InvalidConfig(format!("NVENC NV12 frame: {e}")))?;
            f.force_keyframe = self.force_keyframe;
            self.inner.encode(&f)
        };
        self.force_keyframe = false;
        match result {
            Ok(Some(pkt)) => {
                let mut encoded = self.packet_to_frame(pkt);
                encoded.data = self.inject_parameter_sets(encoded.data);
                self.pending_sei.clear();
                Ok(vec![encoded])
            }
            Ok(None) => Ok(Vec::new()),
            Err(e) => Err(EncodeError::InvalidConfig(format!("NVENC encode: {e}"))),
        }
    }

    fn request_keyframe(&mut self) -> Result<(), EncodeError> {
        self.force_keyframe = true;
        Ok(())
    }

    fn set_bitrate(&mut self, bitrate_bps: u32) -> Result<(), EncodeError> {
        let rate = bitrate_bps.max(500_000);
        self.inner
            .reconfigure(RateControl::cbr(rate))
            .map_err(|e| EncodeError::InvalidConfig(format!("NVENC reconfigure: {e}")))?;
        self.bitrate_bps = rate;
        Ok(())
    }

    fn flush(&mut self) -> Result<Vec<EncodedFrame>, EncodeError> {
        if self.drained {
            return Ok(Vec::new());
        }
        self.drained = true;
        let _ = self.inner.finish();
        let mut out = Vec::new();
        while let Ok(Some(pkt)) = self.inner.receive_packet() {
            let mut encoded = self.packet_to_frame(pkt);
            encoded.data = self.inject_parameter_sets(encoded.data);
            out.push(encoded);
        }
        self.pending_sei.clear();
        Ok(out)
    }

    fn configure_dynamic_hdr(&mut self, enabled: bool, target_peak_nits: u32) {
        self.dynamic_hdr_enabled = enabled;
        self.hdr_target_peak_nits = target_peak_nits;
    }

    fn push_sei(&mut self, sei_nal: Vec<u8>) {
        if sei_nal.len() <= 4096 {
            self.pending_sei.push(sei_nal);
            if self.pending_sei.len() > 4 {
                self.pending_sei.remove(0);
            }
        }
    }
}

/// 尝试打开原生硬件编码器；无驱动或配置不支持时返回错误，由调用方回退 MF。
pub fn open_native(config: &EncoderConfig) -> Result<Box<dyn Encoder>, EncodeError> {
    if !supports_config(config) {
        return Err(EncodeError::InvalidConfig(
            "native encoder does not support 4:4:4/HLG".into(),
        ));
    }
    match NvencEncoder::open(config) {
        Ok(enc) => Ok(Box::new(enc)),
        Err(nv_err) => {
            if amf_runtime_available() {
                Err(EncodeError::NoEncoder(format!(
                    "NVENC unavailable ({nv_err}); AMF runtime detected but encoder path not enabled"
                )))
            } else {
                Err(nv_err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{EncoderPreference, HdrTransfer};

    fn cfg(pixel: PixelFormat) -> EncoderConfig {
        EncoderConfig {
            width: 640,
            height: 360,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: pixel,
            codec: VideoCodec::Hevc,
            hdr_transfer: if pixel == PixelFormat::P010 {
                HdrTransfer::Pq
            } else {
                HdrTransfer::Sdr
            },
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        }
    }

    #[test]
    fn yuv444_is_rejected_for_native_encoders() {
        assert!(!supports_config(&cfg(PixelFormat::Yuv444)));
        assert!(supports_config(&cfg(PixelFormat::Nv12)));
        assert!(supports_config(&cfg(PixelFormat::P010)));
    }

    #[test]
    fn native_open_falls_back_without_gpu_driver() {
        // 无 NVIDIA 驱动的 CI/开发机应返回可诊断错误而不是崩溃。
        let r = open_native(&cfg(PixelFormat::Nv12));
        if let Ok(enc) = r {
            assert_eq!(enc.kind(), EncoderKind::Hardware);
        }
    }
}
