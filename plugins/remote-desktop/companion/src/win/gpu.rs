//! D3D11 video processor → allocator-owned NV12 surfaces. The MFT may retain
//! input samples after ProcessInput, so only MF decides when to recycle them.
use std::mem::ManuallyDrop;
use windows::core::{Interface, Result};
use windows::Win32::{
    Graphics::{Direct3D11::*, Dxgi::Common::*},
    Media::MediaFoundation::*,
};

pub(super) struct Converter {
    device: ID3D11VideoDevice,
    d3d_context: ID3D11DeviceContext,
    context: ID3D11VideoContext,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    allocator: IMFVideoSampleAllocatorEx,
    _manager: IMFDXGIDeviceManager,
}

impl Converter {
    pub fn bind(
        texture: &ID3D11Texture2D,
        transform: &IMFTransform,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<Self> {
        unsafe {
            let d = texture.GetDevice()?;
            let device: ID3D11VideoDevice = d.cast()?;
            let d3d_context = d.GetImmediateContext()?;
            let context: ID3D11VideoContext = d3d_context.cast()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            texture.GetDesc(&mut desc);
            let rate = DXGI_RATIONAL {
                Numerator: fps,
                Denominator: 1,
            };
            let enumerator =
                device.CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputWidth: desc.Width,
                    InputHeight: desc.Height,
                    OutputWidth: width,
                    OutputHeight: height,
                    InputFrameRate: rate,
                    OutputFrameRate: rate,
                    Usage: D3D11_VIDEO_USAGE_PLAYBACK_NORMAL,
                })?;
            let processor = device.CreateVideoProcessor(&enumerator, 0)?;
            context.VideoProcessorSetStreamAutoProcessingMode(&processor, 0, false);
            // 统一色彩管线为 Full sRGB BGRA -> BT.709 Limited NV12，与编码器 VUI 及解码呈现端完全对齐。
            if let Ok(vc1) = context.cast::<ID3D11VideoContext1>() {
                vc1.VideoProcessorSetStreamColorSpace1(
                    &processor,
                    0,
                    DXGI_COLOR_SPACE_RGB_FULL_G22_NONE_P709,
                );
                vc1.VideoProcessorSetOutputColorSpace1(
                    &processor,
                    DXGI_COLOR_SPACE_YCBCR_STUDIO_G22_LEFT_P709,
                );
            }
            let mut token = 0;
            let mut manager = None;
            MFCreateDXGIDeviceManager(&mut token, &mut manager)?;
            let manager = manager.unwrap();
            manager.ResetDevice(&d, token)?;
            transform.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, manager.as_raw() as usize)?;
            let mut raw = std::ptr::null_mut();
            MFCreateVideoSampleAllocatorEx(&IMFVideoSampleAllocatorEx::IID, &mut raw)?;
            let allocator = IMFVideoSampleAllocatorEx::from_raw(raw);
            allocator.SetDirectXManager(&manager)?;
            let mut attrs = None;
            MFCreateAttributes(&mut attrs, 1)?;
            let attrs = attrs.unwrap();
            attrs.SetUINT32(&MF_SA_D3D11_BINDFLAGS, D3D11_BIND_RENDER_TARGET.0 as u32)?;
            let ty = MFCreateMediaType()?;
            ty.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
            ty.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_NV12)?;
            ty.SetUINT64(&MF_MT_FRAME_SIZE, ((width as u64) << 32) | height as u64)?;
            ty.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
            allocator.InitializeSampleAllocatorEx(3, 12, &attrs, &ty)?;
            Ok(Self {
                device,
                d3d_context,
                context,
                enumerator,
                processor,
                allocator,
                _manager: manager,
            })
        }
    }

    pub fn convert(&self, texture: &ID3D11Texture2D, pts: i64, duration: i64) -> Result<IMFSample> {
        unsafe {
            let sample = self.allocator.AllocateSample()?;
            let buffer = sample.GetBufferByIndex(0)?;
            let surface: IMFDXGIBuffer = buffer.cast()?;
            let mut raw = std::ptr::null_mut();
            surface.GetResource(&ID3D11Texture2D::IID, &mut raw)?;
            let output = ID3D11Texture2D::from_raw(raw);
            let mut input_view = None;
            self.device.CreateVideoProcessorInputView(
                texture,
                &self.enumerator,
                &D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC {
                    ViewDimension: D3D11_VPIV_DIMENSION_TEXTURE2D,
                    ..Default::default()
                },
                Some(&mut input_view),
            )?;
            let mut output_view = None;
            let mut desc = D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC {
                ViewDimension: D3D11_VPOV_DIMENSION_TEXTURE2D,
                ..Default::default()
            };
            let index = surface.GetSubresourceIndex()?;
            let mut td = D3D11_TEXTURE2D_DESC::default();
            output.GetDesc(&mut td);
            if td.ArraySize > 1 {
                desc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2DARRAY;
                desc.Anonymous.Texture2DArray = D3D11_TEX2D_ARRAY_VPOV {
                    MipSlice: index % td.MipLevels,
                    FirstArraySlice: index / td.MipLevels,
                    ArraySize: 1,
                };
            } else {
                desc.Anonymous.Texture2D.MipSlice = index;
            }
            self.device.CreateVideoProcessorOutputView(
                &output,
                &self.enumerator,
                &desc,
                Some(&mut output_view),
            )?;
            let mut stream = D3D11_VIDEO_PROCESSOR_STREAM {
                Enable: true.into(),
                pInputSurface: ManuallyDrop::new(input_view),
                ..Default::default()
            };
            let result = self.context.VideoProcessorBlt(
                &self.processor,
                output_view.as_ref().unwrap(),
                0,
                std::slice::from_ref(&stream),
            );
            ManuallyDrop::drop(&mut stream.pInputSurface);
            result?;
            // 立即 Flush GPU 命令队列，保证硬件编码器无需等待批提交即可读取已转换的 NV12 表面。
            self.d3d_context.Flush();
            sample.SetSampleTime(pts)?;
            sample.SetSampleDuration(duration)?;
            Ok(sample)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{BgraFrame, CaptureError, FrameSource, FrameStatus};
    use crate::video::{EncoderConfig, EncoderPreference, PixelFormat};
    use std::result::Result;
    use std::sync::Arc;
    use windows::Win32::{Foundation::HMODULE, Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE};

    fn test_texture(bind: u32) -> ID3D11Texture2D {
        let mut device = None;
        let mut context = None;
        let mut texture = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .unwrap();
            let device = device.unwrap();
            let context = context.unwrap();
            let _ = context
                .cast::<ID3D11Multithread>()
                .unwrap()
                .SetMultithreadProtected(true);
            let desc = D3D11_TEXTURE2D_DESC {
                Width: 1920,
                Height: 1080,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                MipLevels: 1,
                ArraySize: 1,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                BindFlags: bind,
                ..Default::default()
            };
            let pixels = vec![0xff3399ccu32; 1920 * 1080];
            let data = D3D11_SUBRESOURCE_DATA {
                pSysMem: pixels.as_ptr().cast(),
                SysMemPitch: 1920 * 4,
                SysMemSlicePitch: 0,
            };
            device
                .CreateTexture2D(&desc, Some(&data), Some(&mut texture))
                .unwrap();
        }
        texture.unwrap()
    }

    struct TextureSource {
        frame: BgraFrame,
        texture: Arc<ID3D11Texture2D>,
        enabled: bool,
    }
    impl FrameSource for TextureSource {
        fn frame(&self) -> &BgraFrame {
            &self.frame
        }
        fn has_frame(&self) -> bool {
            true
        }
        fn next_frame(&mut self, _: u32) -> Result<FrameStatus, CaptureError> {
            Ok(FrameStatus::Fresh)
        }
        fn gpu_mode(&mut self, enabled: bool) -> Result<(), CaptureError> {
            self.enabled = enabled;
            Ok(())
        }
        fn texture(&self) -> Option<Arc<ID3D11Texture2D>> {
            self.enabled.then(|| self.texture.clone())
        }
    }
    #[test]
    #[ignore = "requires Windows hardware encoding"]
    fn hardware_pipeline_and_fallback() {
        use crate::pipeline::{self, PipelineConfig};
        for (bind, compatible) in [
            (D3D11_BIND_RENDER_TARGET, true),
            (D3D11_BIND_SHADER_RESOURCE, false),
        ] {
            let texture = Arc::new(test_texture(bind.0 as u32));
            let cfg = PipelineConfig {
                fps: 60,
                max_width: 1920,
                max_height: 1080,
                bitrate_bps: 12_000_000,
                gop: 120,
                preference: EncoderPreference::Auto,
                pixel_format: PixelFormat::Nv12,
                codec: crate::video::VideoCodec::H264,
            };
            let stats = pipeline::run(
                cfg,
                Box::new(move || {
                    Ok(Box::new(TextureSource {
                        frame: BgraFrame::new(1920, 1080),
                        texture: texture.clone(),
                        enabled: false,
                    }))
                }),
                Box::new(super::super::mf::open_encoder),
                Box::new(|_| Ok(())),
                std::time::Duration::from_secs(3),
                Arc::default(),
            )
            .unwrap();
            eprintln!(
                "pipeline {compatible}: {} frames, gpu={}, fallback={:?}",
                stats.encoded_frames, stats.gpu_inputs, stats.gpu_fallback
            );
            assert!(stats.encoded_frames > 0 && stats.keyframes > 0);
            if compatible {
                assert!(stats.gpu_inputs > 0 && stats.gpu_fallback.is_none());
                assert_eq!(stats.conversion_p95_ms, 0.0);
            } else {
                assert!(stats.gpu_fallback.is_some() || stats.gpu_inputs > 0);
            }
        }
    }

    #[test]
    #[ignore = "requires a D3D11 GPU and a hardware H.264 MFT"]
    fn hardware_texture_roundtrip() {
        let texture = test_texture(D3D11_BIND_RENDER_TARGET.0 as u32);
        for (width, height, fps) in [(1280, 720, 60), (1920, 1080, 120), (3840, 2160, 60)] {
            let config = EncoderConfig {
                width,
                height,
                fps,
                bitrate_bps: 25_000_000,
                gop: 240,
                preference: EncoderPreference::Hardware,
                pixel_format: PixelFormat::Nv12,
                codec: crate::video::VideoCodec::H264,
            };
            let mut encoder = super::super::mf::open_gpu(&config, &texture).unwrap();
            let mut frames = Vec::new();
            let start = std::time::Instant::now();
            for i in 0..120 {
                if i == 50 {
                    encoder.request_keyframe().unwrap();
                }
                frames.extend(
                    encoder
                        .encode_texture(&texture, i * 10_000_000 / i64::from(fps))
                        .unwrap(),
                );
            }
            frames.extend(encoder.flush().unwrap());
            let keys = frames
                .iter()
                .filter(|f| f.keyframe && !f.data.is_empty())
                .count();
            eprintln!(
                "{}: {width}x{height} {} frames, {keys} keys in {:?}",
                encoder.name(),
                frames.len(),
                start.elapsed()
            );
            assert!(frames.len() >= 115 && keys >= 2);
            let first = &frames[0].data;
            let info = crate::annexb::inspect(first);
            assert!(info.has_idr && info.has_sps && info.has_pps);
            assert_eq!(
                crate::annexb::nal_units(first)
                    .into_iter()
                    .find_map(|range| crate::annexb::sps_dimensions(&first[range])),
                Some((width, height))
            );
            assert!(frames
                .iter()
                .skip(50)
                .take(5)
                .any(|f| crate::annexb::inspect(&f.data).has_idr));
        }
    }
}
