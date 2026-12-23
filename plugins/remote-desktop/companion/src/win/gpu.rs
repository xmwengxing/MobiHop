//! D3D11 纹理 → 编码器输入表面（NV12 / P010）。
//!
//! - BGRA8 + NV12：保留 D3D11 VideoProcessor 路径（零着色器、驱动色彩矩阵）；
//! - scRGB FP16 / P010 / HDR 色调映射：运行时动态加载 `d3dcompiler_47.dll` 编译
//!   Compute Shader，把源纹理直接转换为 BT.709 SDR NV12 或 BT.2020 PQ/HLG P010，
//!   避免 Session 0 / 缺 D3DCompiler 环境的加载期依赖。编译或设备能力不可用时返回
//!   明确错误，由流水线回落到 CPU 转换路径。
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::OnceLock;
use windows::core::{w, Interface, Result};
use windows::Win32::{
    Foundation::HMODULE,
    Graphics::{Direct3D11::*, Dxgi::Common::*},
    Media::MediaFoundation::*,
    System::LibraryLoader::{GetProcAddress, LoadLibraryW},
};

use crate::video::{DirtyRect, HdrTransfer, PixelFormat};

/// 32×16 tile 精确变化检测：每线程比较 2 个像素（横向跨度 32），
/// 任一像素 RGB 变化即对该 tile 的脏标记做 InterlockedOr。
const CHANGE_SHADER: &str = r#"
Texture2D<float4> cur_tex : register(t0);
Texture2D<float4> prev_tex : register(t1);
RWStructuredBuffer<uint> tile_flags : register(u0);

[numthreads(16, 16, 1)]
void main(uint3 gid : SV_GroupID, uint3 tid : SV_GroupThreadID) {
    uint w, h;
    cur_tex.GetDimensions(w, h);
    uint x0 = gid.x * 32 + tid.x;
    uint y = gid.y * 16 + tid.y;
    bool changed = false;
    if (y < h) {
        if (x0 < w) {
            if (any(cur_tex.Load(int3((int)x0, (int)y, 0)) != prev_tex.Load(int3((int)x0, (int)y, 0)))) {
                changed = true;
            }
        }
        uint x1 = x0 + 16;
        if (x1 < w) {
            if (any(cur_tex.Load(int3((int)x1, (int)y, 0)) != prev_tex.Load(int3((int)x1, (int)y, 0)))) {
                changed = true;
            }
        }
    }
    if (changed) {
        uint tiles_x = (w + 31) / 32;
        InterlockedOr(tile_flags[gid.y * tiles_x + gid.x], 1u);
    }
}
"#;

const COMPUTE_SHADER: &str = r#"
cbuffer Params : register(b0) {
    // x=srcW, y=srcH, z=dstW, w=dstH
    float4 src_dst;
    // x=sdr_white_nits, y=peak_nits, z=src_kind(0=srgb bgra,1=scrgb fp16), w=target_kind(0=sdr709,1=pq,2=hlg)
    float4 color;
};
Texture2D<float4> src_tex : register(t0);
SamplerState lin_sampler : register(s0);
RWTexture2D<float> y_out : register(u0);
RWTexture2D<float2> uv_out : register(u1);

float3 linearize_srgb(float3 c) {
    float3 lo = c / 12.92;
    float3 hi = pow((max(c, 0.0) + 0.055) / 1.055, 2.4);
    return float3(c.r <= 0.04045 ? lo.r : hi.r,
                  c.g <= 0.04045 ? lo.g : hi.g,
                  c.b <= 0.04045 ? lo.b : hi.b);
}
float3 linear_to_srgb(float3 c) {
    c = max(c, 0.0);
    float3 lo = c * 12.92;
    float3 hi = 1.055 * pow(c, 1.0 / 2.4) - 0.055;
    return float3(c.r <= 0.0031308 ? lo.r : hi.r,
                  c.g <= 0.0031308 ? lo.g : hi.g,
                  c.b <= 0.0031308 ? lo.b : hi.b);
}
float pq_oetf(float x) {
    x = clamp(x, 0.0, 1.0);
    float m1 = 0.1593017578125;
    float m2 = 78.84375;
    float c1 = 0.8359375;
    float c2 = 18.8515625;
    float c3 = 18.6875;
    float l = pow(x, m1);
    return pow((c1 + c2 * l) / (1.0 + c3 * l), m2);
}
float3 pq_oetf_rgb(float3 nits) {
    float3 x = max(nits, 0.0) / 10000.0;
    return float3(pq_oetf(x.r), pq_oetf(x.g), pq_oetf(x.b));
}
float soft_shoulder_ch(float x) {
    x = max(x, 0.0);
    const float knee = 0.9;
    if (x <= knee) return x;
    float t = (x - knee) / (1.0 - knee);
    return knee + (1.0 - knee) * (t / (1.0 + t));
}
float3 compress_sdr(float3 lin) {
    return float3(soft_shoulder_ch(lin.r), soft_shoulder_ch(lin.g), soft_shoulder_ch(lin.b));
}
float hlg_oetf(float x) {
    x = clamp(x, 0.0, 1.0);
    float a = 0.17883277;
    float b = 0.28466892;
    float c = 0.55991073;
    if (x <= 0.0833333333) return sqrt(3.0 * x);
    return a * log(12.0 * x - b) + c;
}
float3 hlg_oetf_rgb(float3 nits) {
    // BT.2100：显示线性光 → 场景线性光（逆 OOTF），钳位到 [0,1000] nits。
    float3 x = pow(clamp(nits, 0.0, 1000.0) / 1000.0, 1.0 / 1.2);
    return float3(hlg_oetf(x.r), hlg_oetf(x.g), hlg_oetf(x.b));
}
float3 rec709_to_2020(float3 c) {
    return float3(
        dot(c, float3(0.6274039, 0.3292830, 0.0433131)),
        dot(c, float3(0.0690973, 0.9195404, 0.0113623)),
        dot(c, float3(0.0163914, 0.0880133, 0.8955953)));
}
float3 eval_yuv(float2 uv) {
    float4 s = src_tex.SampleLevel(lin_sampler, uv, 0.0);
    float3 rgb = s.rgb;
    bool is_scrgb = color.z > 0.5;
    if (color.w < 0.5) {
        // SDR BT.709 limited：仅 scRGB 高光需要肩部压向 SDR 白；BGRA 本身已是 SDR，保持标准 0..1 映射。
        float3 lin = is_scrgb
            ? compress_sdr(rgb * (80.0 / max(color.x, 80.0)))
            : linearize_srgb(rgb);
        float3 enc = linear_to_srgb(clamp(lin, 0.0, 1.0));
        float y = clamp(dot(enc, float3(0.2126, 0.7152, 0.0722)), 0.0, 1.0);
        float cb = (enc.b - y) / 1.8556;
        float cr = (enc.r - y) / 1.5748;
        return float3(clamp(16.0 + 219.0 * y, 16.0, 235.0),
                      clamp(128.0 + 224.0 * cb, 16.0, 240.0),
                      clamp(128.0 + 224.0 * cr, 16.0, 240.0)) / 255.0;
    }
    // HDR10 / HLG：scRGB 线性 1.0 = 80 nits；先在 Rec.709 线性域转 Rec.2020 再裁负值，
    // 避免 scRGB 负通道表示的 P3/2020 广色域颜色被提前截断回 Rec.709。
    float3 nits709 = is_scrgb ? rgb * 80.0 : linearize_srgb(rgb) * 80.0;
    float3 lin2020 = max(rec709_to_2020(nits709), 0.0);
    float3 enc = (color.w < 1.5) ? pq_oetf_rgb(lin2020) : hlg_oetf_rgb(lin2020);
    float y = clamp(dot(enc, float3(0.2627, 0.6780, 0.0593)), 0.0, 1.0);
    float cb = (enc.b - y) / 1.8814;
    float cr = (enc.r - y) / 1.4746;
    return float3(clamp(64.0 + 876.0 * y, 64.0, 940.0),
                  clamp(512.0 + 896.0 * cb, 64.0, 960.0),
                  clamp(512.0 + 896.0 * cr, 64.0, 960.0));
}
[numthreads(8, 8, 1)]
void main(uint3 id : SV_DispatchThreadID) {
    uint2 cid = uint2(id.x, id.y);
    uint w = (uint)src_dst.z;
    uint h = (uint)src_dst.w;
    uint2 base = cid * 2;
    if (base.x >= w || base.y >= h) return;
    float inv_w = 1.0 / src_dst.z;
    float inv_h = 1.0 / src_dst.w;
    float3 acc = float3(0.0, 0.0, 0.0);
    float cnt = 0.0;
    for (uint oy = 0; oy < 2; ++oy) {
        for (uint ox = 0; ox < 2; ++ox) {
            uint2 p = base + uint2(ox, oy);
            if (p.x < w && p.y < h) {
                float3 c = eval_yuv((float2(p) + 0.5) * float2(inv_w, inv_h));
                acc += c;
                cnt += 1.0;
                uint2 dst = p;
                if (color.w < 0.5) {
                    y_out[dst] = c.x;
                } else {
                    y_out[dst] = (c.x * 64.0) / 65535.0;
                }
            }
        }
    }
    float3 avg = acc / max(cnt, 1.0);
    float2 uv = float2(avg.y, avg.z);
    if (color.w < 0.5) {
        uv_out[cid] = uv;
    } else {
        uv_out[cid] = (uv * 64.0) / 65535.0;
    }
}
"#;

/// BGRA / scRGB FP16 → AYUV 4:4:4（DXGI_FORMAT_AYUV）打包输出。
///
/// 目标纹理以 DXGI_FORMAT_R8G8B8A8_UINT 视图写入，因此每个 uint4 直接对应
/// DXGI_FORMAT_AYUV 的四个连续字节。按 Direct3D 小端打包语义（A 在高字节、
/// V 在低字节），内存顺序为 V、U、Y、A。NVENC 通过 NV_ENC_BUFFER_FORMAT_AYUV
/// 直接消费该纹理，避免 4:4:4 的 CPU 回读与平面转换。
const YUV444_SHADER: &str = r#"
cbuffer Params : register(b0) {
    float4 src_dst;
    // x=sdr_white_nits, y=peak_nits, z=src_kind(0=srgb bgra,1=scrgb fp16), w=reserved
    float4 color;
};
Texture2D<float4> src_tex : register(t0);
SamplerState lin_sampler : register(s0);
RWTexture2D<uint4> ayuv_out : register(u0);

float3 linearize_srgb(float3 c) {
    float3 lo = c / 12.92;
    float3 hi = pow((max(c, 0.0) + 0.055) / 1.055, 2.4);
    return float3(c.r <= 0.04045 ? lo.r : hi.r,
                  c.g <= 0.04045 ? lo.g : hi.g,
                  c.b <= 0.04045 ? lo.b : hi.b);
}
float3 linear_to_srgb(float3 c) {
    c = max(c, 0.0);
    float3 lo = c * 12.92;
    float3 hi = 1.055 * pow(c, 1.0 / 2.4) - 0.055;
    return float3(c.r <= 0.0031308 ? lo.r : hi.r,
                  c.g <= 0.0031308 ? lo.g : hi.g,
                  c.b <= 0.0031308 ? lo.b : hi.b);
}
float soft_shoulder_ch(float x) {
    x = max(x, 0.0);
    const float knee = 0.9;
    if (x <= knee) return x;
    float t = (x - knee) / (1.0 - knee);
    return knee + (1.0 - knee) * (t / (1.0 + t));
}
float3 compress_sdr(float3 lin) {
    return float3(soft_shoulder_ch(lin.r), soft_shoulder_ch(lin.g), soft_shoulder_ch(lin.b));
}
float3 eval_sdr(float2 uv) {
    float4 s = src_tex.SampleLevel(lin_sampler, uv, 0.0);
    float3 rgb = s.rgb;
    bool is_scrgb = color.z > 0.5;
    // BGRA 是标准 SDR 输入，不套用 HDR 高光肩部；scRGB 才需要压向 SDR 白。
    float3 lin = is_scrgb
        ? compress_sdr(rgb * (80.0 / max(color.x, 80.0)))
        : linearize_srgb(rgb);
    float3 enc = linear_to_srgb(clamp(lin, 0.0, 1.0));
    float y = clamp(dot(enc, float3(0.2126, 0.7152, 0.0722)), 0.0, 1.0);
    float cb = (enc.b - y) / 1.8556;
    float cr = (enc.r - y) / 1.5748;
    return float3(clamp(16.0 + 219.0 * y, 16.0, 235.0),
                  clamp(128.0 + 224.0 * cb, 16.0, 240.0),
                  clamp(128.0 + 224.0 * cr, 16.0, 240.0));
}
[numthreads(8, 8, 1)]
void main(uint3 id : SV_DispatchThreadID) {
    uint2 dst = uint2(id.x, id.y);
    uint w = (uint)src_dst.z;
    uint h = (uint)src_dst.w;
    if (dst.x >= w || dst.y >= h) return;
    float inv_w = 1.0 / src_dst.z;
    float inv_h = 1.0 / src_dst.w;
    float3 c = eval_sdr((float2(dst) + 0.5) * float2(inv_w, inv_h));
    uint y = (uint)floor(c.x + 0.5);
    uint u = (uint)floor(c.y + 0.5);
    uint v = (uint)floor(c.z + 0.5);
    ayuv_out[dst] = uint4(v, u, y, 255u);
}
"#;

/// Phase 2：GPU 亮度直方图（256 桶，0..1000 nits 线性映射；原子累加）。
const HISTOGRAM_SHADER: &str = r#"
cbuffer Params : register(b0) {
    float4 src_dst;
    float4 color;
};
Texture2D<float4> src_tex : register(t0);
SamplerState lin_sampler : register(s0);
RWStructuredBuffer<uint> hist : register(u0);

float3 linearize_srgb(float3 c) {
    float3 lo = c / 12.92;
    float3 hi = pow((max(c, 0.0) + 0.055) / 1.055, 2.4);
    return float3(c.r <= 0.04045 ? lo.r : hi.r,
                  c.g <= 0.04045 ? lo.g : hi.g,
                  c.b <= 0.04045 ? lo.b : hi.b);
}
[numthreads(16, 16, 1)]
void main(uint3 id : SV_DispatchThreadID) {
    uint w = (uint)src_dst.x;
    uint h = (uint)src_dst.y;
    if (id.x >= w || id.y >= h) return;
    float2 uv = (float2(id.xy) + 0.5) / src_dst.xy;
    float3 rgb = src_tex.SampleLevel(lin_sampler, uv, 0.0).rgb;
    float3 lin = color.z > 0.5 ? max(rgb, 0.0) : linearize_srgb(rgb);
    float nits = dot(lin, float3(0.2126, 0.7152, 0.0722)) * 80.0;
    // 0..10,000 nits 对数映射，避免高光截断并保留暗部细节。
    uint bucket = (uint)clamp((log2(1.0 + nits) / log2(10001.0)) * 255.0, 0.0, 255.0);
    InterlockedAdd(hist[bucket], 1u);
}
"#;

pub struct HistogramCache {
    analyzer: Option<HistogramAnalyzer>,
}

impl HistogramCache {
    pub fn new() -> Self {
        Self { analyzer: None }
    }

    /// 按纹理所属设备惰性创建并复用直方图分析器，避免每帧重编译着色器与重建资源。
    pub fn analyze(
        &mut self,
        texture: &ID3D11Texture2D,
    ) -> Option<crate::hdr_meta::HistogramStats> {
        if self.analyzer.is_none() {
            let device = unsafe { texture.GetDevice() }.ok()?;
            self.analyzer = HistogramAnalyzer::new(&device).ok();
        }
        self.analyzer.as_ref()?.analyze(texture).ok()
    }
}

struct HistogramAnalyzer {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    shader: ID3D11ComputeShader,
    sampler: ID3D11SamplerState,
    cbuffer: ID3D11Buffer,
    hist_buf: ID3D11Buffer,
    hist_uav: ID3D11UnorderedAccessView,
    hist_stage: ID3D11Buffer,
}

impl HistogramAnalyzer {
    fn new(d: &ID3D11Device) -> Result<Self> {
        unsafe {
            let context = d.GetImmediateContext()?;
            static HISTOGRAM_CACHE: ShaderCache = OnceLock::new();
            let code = compile_hlsl_cached(&HISTOGRAM_CACHE, HISTOGRAM_SHADER, "main", "cs_5_0")
                .map_err(|e| windows::core::Error::new(windows::Win32::Foundation::E_FAIL, e))?;
            let mut shader = None;
            d.CreateComputeShader(code, None, Some(&mut shader))?;
            let shader = shader.ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "CreateComputeShader(hist) null",
                )
            })?;
            let mut sampler = None;
            d.CreateSamplerState(
                &D3D11_SAMPLER_DESC {
                    Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
                    AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
                    AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
                    ComparisonFunc: D3D11_COMPARISON_NEVER,
                    MinLOD: 0.0,
                    MaxLOD: f32::MAX,
                    ..Default::default()
                },
                Some(&mut sampler),
            )?;
            let mut cbuffer = None;
            d.CreateBuffer(
                &D3D11_BUFFER_DESC {
                    ByteWidth: 32,
                    Usage: D3D11_USAGE_DYNAMIC,
                    BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
                    CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                    ..Default::default()
                },
                None,
                Some(&mut cbuffer),
            )?;
            let mut hist_buf = None;
            d.CreateBuffer(
                &D3D11_BUFFER_DESC {
                    ByteWidth: 256 * 4,
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: D3D11_BIND_UNORDERED_ACCESS.0 as u32,
                    MiscFlags: D3D11_RESOURCE_MISC_BUFFER_STRUCTURED.0 as u32,
                    StructureByteStride: 4,
                    ..Default::default()
                },
                None,
                Some(&mut hist_buf),
            )?;
            let mut hist_stage = None;
            d.CreateBuffer(
                &D3D11_BUFFER_DESC {
                    ByteWidth: 256 * 4,
                    Usage: D3D11_USAGE_STAGING,
                    CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                    ..Default::default()
                },
                None,
                Some(&mut hist_stage),
            )?;
            let mut hist_uav = None;
            d.CreateUnorderedAccessView(
                hist_buf.as_ref().unwrap(),
                Some(&D3D11_UNORDERED_ACCESS_VIEW_DESC {
                    Format: DXGI_FORMAT_UNKNOWN,
                    ViewDimension: D3D11_UAV_DIMENSION_BUFFER,
                    Anonymous: D3D11_UNORDERED_ACCESS_VIEW_DESC_0 {
                        Buffer: D3D11_BUFFER_UAV {
                            FirstElement: 0,
                            NumElements: 256,
                            Flags: 0,
                        },
                    },
                }),
                Some(&mut hist_uav),
            )?;
            Ok(Self {
                device: d.clone(),
                context,
                shader,
                sampler: sampler.ok_or_else(|| {
                    windows::core::Error::from(windows::Win32::Foundation::E_FAIL)
                })?,
                cbuffer: cbuffer.ok_or_else(|| {
                    windows::core::Error::from(windows::Win32::Foundation::E_FAIL)
                })?,
                hist_buf: hist_buf.unwrap(),
                hist_uav: hist_uav.unwrap(),
                hist_stage: hist_stage.unwrap(),
            })
        }
    }

    fn analyze(&self, texture: &ID3D11Texture2D) -> Result<crate::hdr_meta::HistogramStats> {
        unsafe {
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            texture.GetDesc(&mut desc);
            let mut srv = None;
            self.device
                .CreateShaderResourceView(texture, None, Some(&mut srv))?;
            let srv =
                srv.ok_or_else(|| windows::core::Error::from(windows::Win32::Foundation::E_FAIL))?;
            let params: [f32; 8] = [
                desc.Width as f32,
                desc.Height as f32,
                0.0,
                0.0,
                80.0,
                1000.0,
                if desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT {
                    1.0
                } else {
                    0.0
                },
                0.0,
            ];
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context.Map(
                &self.cbuffer,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped),
            )?;
            std::ptr::copy_nonoverlapping(
                params.as_ptr().cast::<u8>(),
                mapped.pData.cast::<u8>(),
                32,
            );
            self.context.Unmap(&self.cbuffer, 0);
            // 清零：用 UAV clear 的方式写入 256 个 0（先拷贝清零源不需要）。
            self.context
                .ClearUnorderedAccessViewUint(&self.hist_uav, &[0u32; 4]);
            self.context.CSSetShader(&self.shader, None);
            let cbs = [Some(self.cbuffer.clone())];
            self.context.CSSetConstantBuffers(0, Some(&cbs));
            let srvs = [Some(srv)];
            self.context.CSSetShaderResources(0, Some(&srvs));
            let samplers = [Some(self.sampler.clone())];
            self.context.CSSetSamplers(0, Some(&samplers));
            let uavs = [Some(self.hist_uav.clone())];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(uavs.as_ptr()), None);
            self.context
                .Dispatch(desc.Width.div_ceil(16), desc.Height.div_ceil(16), 1);
            let null_uav: [Option<ID3D11UnorderedAccessView>; 1] = [None];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(null_uav.as_ptr()), None);
            let null_srv: [Option<ID3D11ShaderResourceView>; 1] = [None];
            self.context.CSSetShaderResources(0, Some(&null_srv));
            self.context.CopyResource(&self.hist_stage, &self.hist_buf);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&self.hist_stage, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;
            let mut bins = [0u32; 256];
            std::ptr::copy_nonoverlapping(mapped.pData.cast::<u32>(), bins.as_mut_ptr(), 256);
            self.context.Unmap(&self.hist_stage, 0);
            let total: u64 = bins.iter().map(|&v| v as u64).sum();
            if total == 0 {
                return Ok(crate::hdr_meta::HistogramStats {
                    max_nits: 0.0,
                    avg_nits: 0.0,
                    samples: 0,
                });
            }
            let bucket_nits = |i: usize| -> f64 {
                (2f64.powf((i as f64 + 0.5) / 256.0 * 10001f64.log2()) - 1.0).min(10_000.0)
            };
            let top = bins.iter().rposition(|&v| v > 0).unwrap_or(0);
            let weighted: f64 = bins
                .iter()
                .enumerate()
                .map(|(i, &v)| bucket_nits(i) * v as f64)
                .sum();
            Ok(crate::hdr_meta::HistogramStats {
                max_nits: bucket_nits(top) as f32,
                avg_nits: (weighted / total as f64) as f32,
                samples: total.min(u32::MAX as u64) as u32,
            })
        }
    }
}

type D3dCompileFn = unsafe extern "system" fn(
    *const c_void,
    usize,
    *const i8,
    *const c_void,
    *const c_void,
    *const i8,
    *const i8,
    u32,
    u32,
    *mut *mut c_void,
    *mut *mut c_void,
) -> i32;

struct D3dCompiler {
    _module: HMODULE,
    compile: D3dCompileFn,
}

// SAFETY: d3dcompiler_47.dll 的 D3DCompile 是线程安全的纯函数入口；模块句柄不释放。
unsafe impl Send for D3dCompiler {}
unsafe impl Sync for D3dCompiler {}

fn d3d_compiler() -> Result<&'static D3dCompiler> {
    static COMPILER: OnceLock<std::result::Result<D3dCompiler, String>> = OnceLock::new();
    match COMPILER.get_or_init(|| unsafe {
        let module = LoadLibraryW(w!("d3dcompiler_47.dll"))
            .map_err(|e| format!("LoadLibraryW(d3dcompiler_47.dll): {e}"))?;
        let sym = GetProcAddress(module, windows::core::s!("D3DCompile"))
            .ok_or_else(|| "GetProcAddress(D3DCompile) failed".to_string())?;
        let compile: D3dCompileFn = std::mem::transmute(sym);
        Ok(D3dCompiler {
            _module: module,
            compile,
        })
    }) {
        Ok(c) => Ok(c),
        Err(e) => Err(windows::core::Error::new(
            windows::Win32::Foundation::E_FAIL,
            e.clone(),
        )),
    }
}

/// Wave 5：进程内 DXBC 缓存。HLSL 源全部是静态常量，编译一次后在会话/设备重建时复用。
pub(crate) type ShaderCache = OnceLock<std::result::Result<Vec<u8>, String>>;

pub(crate) fn compile_hlsl_cached(
    cache: &'static ShaderCache,
    source: &str,
    entry: &str,
    profile: &str,
) -> std::result::Result<&'static [u8], String> {
    match cache.get_or_init(|| compile_hlsl(source, entry, profile)) {
        Ok(bytes) => Ok(bytes.as_slice()),
        Err(e) => Err(e.clone()),
    }
}

pub(crate) fn compile_hlsl(
    source: &str,
    entry: &str,
    profile: &str,
) -> std::result::Result<Vec<u8>, String> {
    let compiler = d3d_compiler().map_err(|e| e.to_string())?;
    let mut code: *mut c_void = std::ptr::null_mut();
    let mut errors: *mut c_void = std::ptr::null_mut();
    let entry_c = std::ffi::CString::new(entry).map_err(|e| e.to_string())?;
    let profile_c = std::ffi::CString::new(profile).map_err(|e| e.to_string())?;
    let hr = unsafe {
        (compiler.compile)(
            source.as_ptr().cast(),
            source.len(),
            c"remote_desktop_present.hlsl".as_ptr().cast(),
            std::ptr::null(),
            std::ptr::null(),
            entry_c.as_ptr(),
            profile_c.as_ptr(),
            0x8000, // D3DCOMPILE_OPTIMIZATION_LEVEL3
            0,
            &mut code,
            &mut errors,
        )
    };
    let err_msg = if !errors.is_null() {
        let blob = unsafe { windows::Win32::Graphics::Direct3D::ID3DBlob::from_raw(errors) };
        unsafe {
            let ptr = blob.GetBufferPointer().cast::<u8>();
            let len = blob.GetBufferSize();
            String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).to_string()
        }
    } else {
        String::new()
    };
    if hr < 0 || code.is_null() {
        if !code.is_null() {
            let _ = unsafe { windows::Win32::Graphics::Direct3D::ID3DBlob::from_raw(code) };
        }
        return Err(format!(
            "D3DCompile {entry}/{profile} failed (0x{hr:08x}): {err_msg}"
        ));
    }
    let blob = unsafe { windows::Win32::Graphics::Direct3D::ID3DBlob::from_raw(code) };
    let bytes = unsafe {
        let ptr = blob.GetBufferPointer().cast::<u8>();
        let len = blob.GetBufferSize();
        std::slice::from_raw_parts(ptr, len).to_vec()
    };
    Ok(bytes)
}

fn compile_compute_shader() -> Result<&'static [u8]> {
    static CACHE: ShaderCache = OnceLock::new();
    compile_hlsl_cached(&CACHE, COMPUTE_SHADER, "main", "cs_5_0")
        .map_err(|e| windows::core::Error::new(windows::Win32::Foundation::E_FAIL, e))
}

fn compile_yuv444_shader() -> Result<&'static [u8]> {
    static CACHE: ShaderCache = OnceLock::new();
    compile_hlsl_cached(&CACHE, YUV444_SHADER, "main", "cs_5_0")
        .map_err(|e| windows::core::Error::new(windows::Win32::Foundation::E_FAIL, e))
}

struct VpConverter {
    device: ID3D11VideoDevice,
    d3d_context: ID3D11DeviceContext,
    context: ID3D11VideoContext,
    enumerator: ID3D11VideoProcessorEnumerator,
    processor: ID3D11VideoProcessor,
    allocator: IMFVideoSampleAllocatorEx,
    _manager: IMFDXGIDeviceManager,
}

struct ComputeConverter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    shader: ID3D11ComputeShader,
    sampler: ID3D11SamplerState,
    cbuffer: ID3D11Buffer,
    y_uav: ID3D11UnorderedAccessView,
    uv_uav: ID3D11UnorderedAccessView,
    out_tex: ID3D11Texture2D,
    allocator: Option<IMFVideoSampleAllocatorEx>,
    _manager: Option<IMFDXGIDeviceManager>,
    width: u32,
    height: u32,
    dst_w: u32,
    dst_h: u32,
    src_is_scrgb: bool,
    target_kind: u32,
    sdr_white_nits: f32,
    peak_nits: f32,
}

/// NVENC 4:4:4 专用转换器：输出 DXGI_FORMAT_AYUV 纹理供 NVENC D3D11 直接消费。
struct AyuvConverter {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    shader: ID3D11ComputeShader,
    sampler: ID3D11SamplerState,
    cbuffer: ID3D11Buffer,
    uav: ID3D11UnorderedAccessView,
    out_tex: ID3D11Texture2D,
    width: u32,
    height: u32,
    dst_w: u32,
    dst_h: u32,
    src_is_scrgb: bool,
    sdr_white_nits: f32,
    peak_nits: f32,
}

enum ConverterMode {
    Vp(VpConverter),
    Compute(ComputeConverter),
    Ayuv(AyuvConverter),
}

fn gpu_err(step: &str, e: windows::core::Error) -> windows::core::Error {
    windows::core::Error::new(
        windows::Win32::Foundation::E_FAIL,
        format!("gpu {step}: {e} (0x{:08x})", e.code().0),
    )
}

/// 一次 GPU 变化检测的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChangeResult {
    pub rect: Option<DirtyRect>,
    pub changed_tiles: u32,
    pub total_tiles: u32,
    pub full: bool,
}

/// D3D11 compute shader 变化检测器：与上一帧逐像素比较，返回 32×16 tile 脏包围盒。
pub(crate) struct ChangeDetector {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    shader: ID3D11ComputeShader,
    prev: ID3D11Texture2D,
    prev_srv: ID3D11ShaderResourceView,
    tile_buf: ID3D11Buffer,
    tile_uav: ID3D11UnorderedAccessView,
    tile_stage: ID3D11Buffer,
    width: u32,
    height: u32,
    tiles_x: u32,
    tiles_y: u32,
    has_prev: bool,
    scratch: Vec<u32>,
}

impl ChangeDetector {
    pub(crate) fn new(
        device: &ID3D11Device,
        source_texture: &ID3D11Texture2D,
    ) -> std::result::Result<Self, String> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { source_texture.GetDesc(&mut desc) };
        if desc.Width < 2 || desc.Height < 2 {
            return Err("change detector: empty texture".into());
        }
        if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM {
            return Err(format!(
                "change detector: unsupported format {:?}",
                desc.Format
            ));
        }
        let width = desc.Width;
        let height = desc.Height;
        let tiles_x = width.div_ceil(32);
        let tiles_y = height.div_ceil(16);
        let total_tiles = (tiles_x * tiles_y) as usize;
        let context = unsafe { device.GetImmediateContext() }
            .map_err(|e| format!("change detector: GetImmediateContext: {e}"))?;
        static CHANGE_CACHE: ShaderCache = OnceLock::new();
        let code = compile_hlsl_cached(&CHANGE_CACHE, CHANGE_SHADER, "main", "cs_5_0")?;
        let shader = unsafe {
            let mut shader = None;
            device
                .CreateComputeShader(code, None, Some(&mut shader))
                .map_err(|e| format!("change detector: CreateComputeShader: {e}"))?;
            shader.ok_or_else(|| "change detector: null compute shader".to_string())?
        };
        let prev_desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let prev = unsafe {
            let mut prev = None;
            device
                .CreateTexture2D(&prev_desc, None, Some(&mut prev))
                .map_err(|e| format!("change detector: CreateTexture2D(prev): {e}"))?;
            prev.ok_or_else(|| "change detector: null previous texture".to_string())?
        };
        let prev_srv = unsafe {
            let mut srv = None;
            device
                .CreateShaderResourceView(&prev, None, Some(&mut srv))
                .map_err(|e| format!("change detector: CreateSRV(prev): {e}"))?;
            srv.ok_or_else(|| "change detector: null previous SRV".to_string())?
        };
        let byte_width = (total_tiles * 4) as u32;
        let tile_buf = unsafe {
            let mut buf = None;
            device
                .CreateBuffer(
                    &D3D11_BUFFER_DESC {
                        ByteWidth: byte_width,
                        Usage: D3D11_USAGE_DEFAULT,
                        BindFlags: D3D11_BIND_UNORDERED_ACCESS.0 as u32,
                        MiscFlags: D3D11_RESOURCE_MISC_BUFFER_STRUCTURED.0 as u32,
                        StructureByteStride: 4,
                        ..Default::default()
                    },
                    None,
                    Some(&mut buf),
                )
                .map_err(|e| format!("change detector: CreateBuffer(tiles): {e}"))?;
            buf.ok_or_else(|| "change detector: null tile buffer".to_string())?
        };
        let tile_uav = unsafe {
            let mut uav = None;
            device
                .CreateUnorderedAccessView(
                    &tile_buf,
                    Some(&D3D11_UNORDERED_ACCESS_VIEW_DESC {
                        Format: DXGI_FORMAT_UNKNOWN,
                        ViewDimension: D3D11_UAV_DIMENSION_BUFFER,
                        Anonymous: D3D11_UNORDERED_ACCESS_VIEW_DESC_0 {
                            Buffer: D3D11_BUFFER_UAV {
                                FirstElement: 0,
                                NumElements: total_tiles as u32,
                                Flags: 0,
                            },
                        },
                    }),
                    Some(&mut uav),
                )
                .map_err(|e| format!("change detector: CreateUAV(tiles): {e}"))?;
            uav.ok_or_else(|| "change detector: null tile UAV".to_string())?
        };
        let tile_stage = unsafe {
            let mut stage = None;
            device
                .CreateBuffer(
                    &D3D11_BUFFER_DESC {
                        ByteWidth: byte_width,
                        Usage: D3D11_USAGE_STAGING,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        ..Default::default()
                    },
                    None,
                    Some(&mut stage),
                )
                .map_err(|e| format!("change detector: CreateBuffer(stage): {e}"))?;
            stage.ok_or_else(|| "change detector: null staging buffer".to_string())?
        };
        Ok(Self {
            device: device.clone(),
            context,
            shader,
            prev,
            prev_srv,
            tile_buf,
            tile_uav,
            tile_stage,
            width,
            height,
            tiles_x,
            tiles_y,
            has_prev: false,
            scratch: vec![0u32; total_tiles],
        })
    }

    /// 比较 `texture` 与上一帧；首次调用或检测失败按整帧脏处理。
    pub(crate) fn detect(
        &mut self,
        texture: &ID3D11Texture2D,
    ) -> std::result::Result<ChangeResult, String> {
        let total_tiles = (self.tiles_x * self.tiles_y) as usize;
        let full = || ChangeResult {
            rect: Some(DirtyRect::full(self.width, self.height)),
            changed_tiles: total_tiles as u32,
            total_tiles: total_tiles as u32,
            full: true,
        };
        if !self.has_prev {
            unsafe { self.context.CopyResource(&self.prev, texture) };
            self.has_prev = true;
            return Ok(full());
        }
        unsafe {
            let mut srv = None;
            self.device
                .CreateShaderResourceView(texture, None, Some(&mut srv))
                .map_err(|e| format!("change detector: CreateSRV(cur): {e}"))?;
            let srv = srv.ok_or_else(|| "change detector: null current SRV".to_string())?;
            self.context
                .ClearUnorderedAccessViewUint(&self.tile_uav, &[0u32; 4]);
            self.context.CSSetShader(&self.shader, None);
            let srvs = [Some(srv), Some(self.prev_srv.clone())];
            self.context.CSSetShaderResources(0, Some(&srvs));
            let uavs = [Some(self.tile_uav.clone())];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(uavs.as_ptr()), None);
            self.context.Dispatch(self.tiles_x, self.tiles_y, 1);
            let null_uav: [Option<ID3D11UnorderedAccessView>; 1] = [None];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(null_uav.as_ptr()), None);
            let null_srvs: [Option<ID3D11ShaderResourceView>; 2] = [None, None];
            self.context.CSSetShaderResources(0, Some(&null_srvs));
            self.context.CopyResource(&self.tile_stage, &self.tile_buf);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&self.tile_stage, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("change detector: Map: {e}"))?;
            std::ptr::copy_nonoverlapping(
                mapped.pData.cast::<u32>(),
                self.scratch.as_mut_ptr(),
                total_tiles,
            );
            self.context.Unmap(&self.tile_stage, 0);
        }
        let mut min_tx = u32::MAX;
        let mut min_ty = u32::MAX;
        let mut max_tx = 0u32;
        let mut max_ty = 0u32;
        let mut changed_tiles = 0u32;
        for ty in 0..self.tiles_y {
            for tx in 0..self.tiles_x {
                let idx = (ty * self.tiles_x + tx) as usize;
                if self.scratch[idx] != 0 {
                    changed_tiles += 1;
                    min_tx = min_tx.min(tx);
                    min_ty = min_ty.min(ty);
                    max_tx = max_tx.max(tx);
                    max_ty = max_ty.max(ty);
                }
            }
        }
        if changed_tiles == 0 {
            return Ok(ChangeResult {
                rect: None,
                changed_tiles: 0,
                total_tiles: total_tiles as u32,
                full: false,
            });
        }
        unsafe { self.context.CopyResource(&self.prev, texture) };
        let x = min_tx * 32;
        let y = min_ty * 16;
        let x2 = ((max_tx + 1) * 32).min(self.width);
        let y2 = ((max_ty + 1) * 16).min(self.height);
        Ok(ChangeResult {
            rect: Some(DirtyRect {
                x,
                y,
                width: x2.saturating_sub(x),
                height: y2.saturating_sub(y),
            }),
            changed_tiles,
            total_tiles: total_tiles as u32,
            full: false,
        })
    }
}

pub(super) struct Converter {
    mode: ConverterMode,
    hist: Option<HistogramAnalyzer>,
}

impl Converter {
    pub fn bind(
        texture: &ID3D11Texture2D,
        transform: &IMFTransform,
        config: &crate::video::EncoderConfig,
    ) -> Result<Self> {
        unsafe {
            let d = texture.GetDevice()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            texture.GetDesc(&mut desc);
            let src_supported = desc.Format == DXGI_FORMAT_B8G8R8A8_UNORM
                || desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT;
            let need_compute = config.pixel_format == PixelFormat::P010
                || desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT;
            if need_compute {
                if !src_supported {
                    return Err(windows::core::Error::new(
                        windows::Win32::Foundation::E_FAIL,
                        format!(
                            "unsupported GPU source format for HDR conversion: {:?}",
                            desc.Format
                        ),
                    ));
                }
                let mode = Self::bind_compute(&d, texture, Some(transform), config, desc)?;
                return Ok(Self {
                    mode: ConverterMode::Compute(mode),
                    hist: HistogramAnalyzer::new(&d).ok(),
                });
            }
            let device: ID3D11VideoDevice = d.cast()?;
            let d3d_context = d.GetImmediateContext()?;
            let context: ID3D11VideoContext = d3d_context.cast()?;
            let rate = DXGI_RATIONAL {
                Numerator: config.fps,
                Denominator: 1,
            };
            let enumerator =
                device.CreateVideoProcessorEnumerator(&D3D11_VIDEO_PROCESSOR_CONTENT_DESC {
                    InputFrameFormat: D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE,
                    InputWidth: desc.Width,
                    InputHeight: desc.Height,
                    OutputWidth: config.width,
                    OutputHeight: config.height,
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
            let (manager, allocator) = create_manager_and_allocator(
                &d,
                transform,
                config.width,
                config.height,
                MFVideoFormat_NV12,
            )?;
            Ok(Self {
                mode: ConverterMode::Vp(VpConverter {
                    device,
                    d3d_context,
                    context,
                    enumerator,
                    processor,
                    allocator,
                    _manager: manager,
                }),
                hist: HistogramAnalyzer::new(&d).ok(),
            })
        }
    }

    unsafe fn bind_compute(
        d: &ID3D11Device,
        _texture: &ID3D11Texture2D,
        transform: Option<&IMFTransform>,
        config: &crate::video::EncoderConfig,
        desc: D3D11_TEXTURE2D_DESC,
    ) -> Result<ComputeConverter> {
        let context = d.GetImmediateContext()?;
        let code = compile_compute_shader()?;
        let mut shader = None;
        d.CreateComputeShader(code, None, Some(&mut shader))?;
        let shader = shader.ok_or_else(|| {
            windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "CreateComputeShader returned null",
            )
        })?;
        let sampler_desc = D3D11_SAMPLER_DESC {
            Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
            AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
            ComparisonFunc: D3D11_COMPARISON_NEVER,
            MinLOD: 0.0,
            MaxLOD: f32::MAX,
            ..Default::default()
        };
        let mut sampler = None;
        d.CreateSamplerState(&sampler_desc, Some(&mut sampler))?;
        let cb_desc = D3D11_BUFFER_DESC {
            ByteWidth: 32,
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            ..Default::default()
        };
        let mut cbuffer = None;
        d.CreateBuffer(&cb_desc, None, Some(&mut cbuffer))?;
        let make_tex = |w: u32, h: u32, fmt: DXGI_FORMAT| -> Result<ID3D11Texture2D> {
            let mut t = None;
            d.CreateTexture2D(
                &D3D11_TEXTURE2D_DESC {
                    Width: w,
                    Height: h,
                    MipLevels: 1,
                    ArraySize: 1,
                    Format: fmt,
                    SampleDesc: DXGI_SAMPLE_DESC {
                        Count: 1,
                        Quality: 0,
                    },
                    Usage: D3D11_USAGE_DEFAULT,
                    BindFlags: (D3D11_BIND_UNORDERED_ACCESS.0
                        | D3D11_BIND_SHADER_RESOURCE.0
                        | D3D11_BIND_RENDER_TARGET.0) as u32,
                    ..Default::default()
                },
                None,
                Some(&mut t),
            )?;
            t.ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "compute texture null",
                )
            })
        };
        let is_p010 = config.pixel_format == PixelFormat::P010;
        let out_tex = make_tex(
            config.width,
            config.height,
            if is_p010 {
                DXGI_FORMAT_P010
            } else {
                DXGI_FORMAT_NV12
            },
        )?;
        // D3D11.1 Video UAV：直接在 P010/NV12 输出纹理的平面 0（Y）/平面 1（UV）
        // 创建 UAV，由 Compute Shader 原地写入，避免跨格式 CopySubresourceRegion 丢弃。
        let make_plane_uav = |t: &ID3D11Texture2D,
                              fmt: DXGI_FORMAT,
                              plane: u32|
         -> Result<ID3D11UnorderedAccessView> {
            let device3: ID3D11Device3 = d.cast()?;
            let mut uav1 = None;
            device3.CreateUnorderedAccessView1(
                t,
                Some(&D3D11_UNORDERED_ACCESS_VIEW_DESC1 {
                    Format: fmt,
                    ViewDimension: D3D11_UAV_DIMENSION_TEXTURE2DARRAY,
                    Anonymous: D3D11_UNORDERED_ACCESS_VIEW_DESC1_0 {
                        Texture2DArray: D3D11_TEX2D_ARRAY_UAV1 {
                            MipSlice: 0,
                            FirstArraySlice: 0,
                            ArraySize: 1,
                            PlaneSlice: plane,
                        },
                    },
                }),
                Some(&mut uav1),
            )?;
            let uav1 = uav1.ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "CreateUnorderedAccessView1 null",
                )
            })?;
            uav1.cast()
        };
        let (y_uav, uv_uav) = if is_p010 {
            (
                make_plane_uav(&out_tex, DXGI_FORMAT_R16_UNORM, 0)?,
                make_plane_uav(&out_tex, DXGI_FORMAT_R16G16_UNORM, 1)?,
            )
        } else {
            (
                make_plane_uav(&out_tex, DXGI_FORMAT_R8_UNORM, 0)?,
                make_plane_uav(&out_tex, DXGI_FORMAT_R8G8_UNORM, 1)?,
            )
        };
        let (manager, allocator) = match transform {
            Some(transform) => {
                let (m, a) = create_manager_and_allocator(
                    d,
                    transform,
                    config.width,
                    config.height,
                    if is_p010 {
                        MFVideoFormat_P010
                    } else {
                        MFVideoFormat_NV12
                    },
                )?;
                (Some(m), Some(a))
            }
            None => (None, None),
        };
        let target_kind = if is_p010 {
            if config.hdr_transfer == HdrTransfer::Hlg {
                2
            } else {
                1
            }
        } else {
            0
        };
        Ok(ComputeConverter {
            device: d.clone(),
            context,
            shader,
            sampler: sampler.ok_or_else(|| {
                windows::core::Error::new(windows::Win32::Foundation::E_FAIL, "sampler null")
            })?,
            cbuffer: cbuffer.ok_or_else(|| {
                windows::core::Error::new(windows::Win32::Foundation::E_FAIL, "cbuffer null")
            })?,
            y_uav,
            uv_uav,
            out_tex,
            allocator,
            _manager: manager,
            width: desc.Width,
            height: desc.Height,
            dst_w: config.width,
            dst_h: config.height,
            src_is_scrgb: desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT,
            target_kind,
            sdr_white_nits: config.sdr_white_nits.max(80.0),
            peak_nits: config.max_display_nits.max(80.0),
        })
    }

    /// Phase 2：为 NVENC 纹理直输建立纯 GPU 转换器（不依赖 Media Foundation）。
    pub fn bind_surface(
        texture: &ID3D11Texture2D,
        config: &crate::video::EncoderConfig,
    ) -> Result<Self> {
        unsafe {
            let d = texture.GetDevice()?;
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            texture.GetDesc(&mut desc);
            if desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM
                && desc.Format != DXGI_FORMAT_R16G16B16A16_FLOAT
            {
                return Err(windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    format!("unsupported GPU surface format: {:?}", desc.Format),
                ));
            }
            let mode = if config.pixel_format == PixelFormat::Yuv444 {
                ConverterMode::Ayuv(Self::bind_ayuv(&d, config, desc)?)
            } else {
                ConverterMode::Compute(Self::bind_compute(&d, texture, None, config, desc)?)
            };
            Ok(Self {
                mode,
                hist: HistogramAnalyzer::new(&d).ok(),
            })
        }
    }

    unsafe fn bind_ayuv(
        d: &ID3D11Device,
        config: &crate::video::EncoderConfig,
        desc: D3D11_TEXTURE2D_DESC,
    ) -> Result<AyuvConverter> {
        let context = d.GetImmediateContext()?;
        let code = compile_yuv444_shader()?;
        let mut shader = None;
        d.CreateComputeShader(code, None, Some(&mut shader))?;
        let shader = shader.ok_or_else(|| {
            windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "CreateComputeShader(yuv444) returned null",
            )
        })?;
        let sampler_desc = D3D11_SAMPLER_DESC {
            Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
            AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
            ComparisonFunc: D3D11_COMPARISON_NEVER,
            MinLOD: 0.0,
            MaxLOD: f32::MAX,
            ..Default::default()
        };
        let mut sampler = None;
        d.CreateSamplerState(&sampler_desc, Some(&mut sampler))?;
        let cb_desc = D3D11_BUFFER_DESC {
            ByteWidth: 32,
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            ..Default::default()
        };
        let mut cbuffer = None;
        d.CreateBuffer(&cb_desc, None, Some(&mut cbuffer))?;
        let mut out_tex = None;
        d.CreateTexture2D(
            &D3D11_TEXTURE2D_DESC {
                Width: config.width,
                Height: config.height,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_AYUV,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: (D3D11_BIND_UNORDERED_ACCESS.0
                    | D3D11_BIND_RENDER_TARGET.0
                    | D3D11_BIND_SHADER_RESOURCE.0) as u32,
                ..Default::default()
            },
            None,
            Some(&mut out_tex),
        )?;
        let out_tex = out_tex.ok_or_else(|| {
            windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "CreateTexture2D(AYUV) returned null",
            )
        })?;
        // AYUV 不支持原生 typed UAV 格式；借用 R8G8B8A8_UINT 视图写入四个连续字节
        // （V、U、Y、A），GPU 内存布局与 DXGI_FORMAT_AYUV 完全一致。
        let mut uav = None;
        d.CreateUnorderedAccessView(
            &out_tex,
            Some(&D3D11_UNORDERED_ACCESS_VIEW_DESC {
                Format: DXGI_FORMAT_R8G8B8A8_UINT,
                ViewDimension: D3D11_UAV_DIMENSION_TEXTURE2D,
                Anonymous: D3D11_UNORDERED_ACCESS_VIEW_DESC_0 {
                    Texture2D: D3D11_TEX2D_UAV { MipSlice: 0 },
                },
            }),
            Some(&mut uav),
        )?;
        let uav = uav.ok_or_else(|| {
            windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "CreateUnorderedAccessView(AYUV) returned null",
            )
        })?;
        Ok(AyuvConverter {
            device: d.clone(),
            context,
            shader,
            sampler: sampler.ok_or_else(|| {
                windows::core::Error::new(windows::Win32::Foundation::E_FAIL, "sampler null")
            })?,
            cbuffer: cbuffer.ok_or_else(|| {
                windows::core::Error::new(windows::Win32::Foundation::E_FAIL, "cbuffer null")
            })?,
            uav,
            out_tex,
            width: desc.Width,
            height: desc.Height,
            dst_w: config.width,
            dst_h: config.height,
            src_is_scrgb: desc.Format == DXGI_FORMAT_R16G16B16A16_FLOAT,
            sdr_white_nits: config.sdr_white_nits.max(80.0),
            peak_nits: config.max_display_nits.max(80.0),
        })
    }

    /// Phase 2：把任意采集纹理转换为编码器可直接消费的 NV12/P010/AYUV D3D11 纹理。
    pub fn convert_surface(&self, texture: &ID3D11Texture2D) -> Result<ID3D11Texture2D> {
        match &self.mode {
            ConverterMode::Compute(c) => c.convert_surface(texture),
            ConverterMode::Ayuv(a) => a.convert_surface(texture),
            ConverterMode::Vp(_) => Err(windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "surface converter requires compute mode",
            )),
        }
    }

    pub fn convert(&self, texture: &ID3D11Texture2D, pts: i64, duration: i64) -> Result<IMFSample> {
        match &self.mode {
            ConverterMode::Vp(v) => v.convert(texture, pts, duration),
            ConverterMode::Compute(c) => c.convert(texture, pts, duration),
            ConverterMode::Ayuv(_) => Err(windows::core::Error::new(
                windows::Win32::Foundation::E_FAIL,
                "AYUV converter has no Media Foundation sample output",
            )),
        }
    }

    /// Phase 2：读取 GPU 亮度直方图。
    pub fn analyze_texture(
        &self,
        texture: &ID3D11Texture2D,
    ) -> Option<crate::hdr_meta::HistogramStats> {
        self.hist.as_ref()?.analyze(texture).ok()
    }
}

/// 独立亮度直方图分析（供 NVENC 等非 MF 编码器逐帧调用）。
pub fn analyze_texture(texture: &ID3D11Texture2D) -> Option<crate::hdr_meta::HistogramStats> {
    let debug = std::env::var_os("MRD_GPU_DEBUG").is_some();
    let device = match unsafe { texture.GetDevice() } {
        Ok(d) => d,
        Err(e) => {
            if debug {
                eprintln!("[gpu-hist] GetDevice: {e}");
            }
            return None;
        }
    };
    let analyzer = match HistogramAnalyzer::new(&device) {
        Ok(a) => a,
        Err(e) => {
            if debug {
                eprintln!("[gpu-hist] init: {e}");
            }
            return None;
        }
    };
    match analyzer.analyze(texture) {
        Ok(s) => Some(s),
        Err(e) => {
            if debug {
                eprintln!("[gpu-hist] analyze: {e}");
            }
            None
        }
    }
}

unsafe fn create_manager_and_allocator(
    d: &ID3D11Device,
    transform: &IMFTransform,
    width: u32,
    height: u32,
    subtype: windows::core::GUID,
) -> Result<(IMFDXGIDeviceManager, IMFVideoSampleAllocatorEx)> {
    let mut token = 0;
    let mut manager = None;
    MFCreateDXGIDeviceManager(&mut token, &mut manager)?;
    let manager = manager.unwrap();
    manager.ResetDevice(d, token)?;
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
    ty.SetGUID(&MF_MT_SUBTYPE, &subtype)?;
    ty.SetUINT64(&MF_MT_FRAME_SIZE, ((width as u64) << 32) | height as u64)?;
    ty.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
    allocator.InitializeSampleAllocatorEx(3, 12, &attrs, &ty)?;
    Ok((manager, allocator))
}

impl VpConverter {
    fn convert(&self, texture: &ID3D11Texture2D, pts: i64, duration: i64) -> Result<IMFSample> {
        unsafe {
            let sample = self
                .allocator
                .AllocateSample()
                .map_err(|e| gpu_err("AllocateSample", e))?;
            let buffer = sample
                .GetBufferByIndex(0)
                .map_err(|e| gpu_err("GetBufferByIndex", e))?;
            let surface: IMFDXGIBuffer = buffer
                .cast()
                .map_err(|e| gpu_err("cast IMFDXGIBuffer", e))?;
            let mut raw = std::ptr::null_mut();
            surface
                .GetResource(&ID3D11Texture2D::IID, &mut raw)
                .map_err(|e| gpu_err("GetResource", e))?;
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
            let index = surface
                .GetSubresourceIndex()
                .map_err(|e| gpu_err("GetSubresourceIndex", e))?;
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

impl AyuvConverter {
    fn convert_surface(&self, texture: &ID3D11Texture2D) -> Result<ID3D11Texture2D> {
        unsafe {
            let mut srv = None;
            self.device
                .CreateShaderResourceView(texture, None, Some(&mut srv))?;
            let srv = srv.ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "CreateShaderResourceView null",
                )
            })?;
            let params: [f32; 8] = [
                self.width as f32,
                self.height as f32,
                self.dst_w as f32,
                self.dst_h as f32,
                self.sdr_white_nits,
                self.peak_nits,
                if self.src_is_scrgb { 1.0 } else { 0.0 },
                0.0,
            ];
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context.Map(
                &self.cbuffer,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped),
            )?;
            std::ptr::copy_nonoverlapping(
                params.as_ptr().cast::<u8>(),
                mapped.pData.cast::<u8>(),
                std::mem::size_of::<[f32; 8]>(),
            );
            self.context.Unmap(&self.cbuffer, 0);

            self.context.CSSetShader(&self.shader, None);
            let cbs = [Some(self.cbuffer.clone())];
            self.context.CSSetConstantBuffers(0, Some(&cbs));
            let srvs = [Some(srv)];
            self.context.CSSetShaderResources(0, Some(&srvs));
            let samplers = [Some(self.sampler.clone())];
            self.context.CSSetSamplers(0, Some(&samplers));
            let uavs = [Some(self.uav.clone())];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(uavs.as_ptr()), None);
            self.context
                .Dispatch(self.dst_w.div_ceil(8), self.dst_h.div_ceil(8), 1);
            let null_uav: [Option<ID3D11UnorderedAccessView>; 1] = [None];
            self.context
                .CSSetUnorderedAccessViews(0, 1, Some(null_uav.as_ptr()), None);
            let null_srv: [Option<ID3D11ShaderResourceView>; 1] = [None];
            self.context.CSSetShaderResources(0, Some(&null_srv));
            self.context.Flush();
        }
        Ok(self.out_tex.clone())
    }
}

impl ComputeConverter {
    fn dispatch(&self, texture: &ID3D11Texture2D) -> Result<()> {
        unsafe {
            let mut srv = None;
            self.device
                .CreateShaderResourceView(texture, None, Some(&mut srv))?;
            let srv = srv.ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "CreateShaderResourceView null",
                )
            })?;
            let params: [f32; 8] = [
                self.width as f32,
                self.height as f32,
                self.dst_w as f32,
                self.dst_h as f32,
                self.sdr_white_nits,
                self.peak_nits,
                if self.src_is_scrgb { 1.0 } else { 0.0 },
                self.target_kind as f32,
            ];
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context.Map(
                &self.cbuffer,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped),
            )?;
            std::ptr::copy_nonoverlapping(
                params.as_ptr().cast::<u8>(),
                mapped.pData.cast::<u8>(),
                std::mem::size_of::<[f32; 8]>(),
            );
            self.context.Unmap(&self.cbuffer, 0);

            self.context.CSSetShader(&self.shader, None);
            let cbs = [Some(self.cbuffer.clone())];
            self.context.CSSetConstantBuffers(0, Some(&cbs));
            let srvs = [Some(srv)];
            self.context.CSSetShaderResources(0, Some(&srvs));
            let samplers = [Some(self.sampler.clone())];
            self.context.CSSetSamplers(0, Some(&samplers));
            let uavs = [Some(self.y_uav.clone()), Some(self.uv_uav.clone())];
            self.context
                .CSSetUnorderedAccessViews(0, 2, Some(uavs.as_ptr()), None);
            // 色度平面尺寸为全尺寸的一半，每线程块处理 2x2 亮度像素 + 1 个色度样本。
            self.context
                .Dispatch(self.dst_w.div_ceil(16), self.dst_h.div_ceil(16), 1);
            let null_uavs: [Option<ID3D11UnorderedAccessView>; 2] = [None, None];
            self.context
                .CSSetUnorderedAccessViews(0, 2, Some(null_uavs.as_ptr()), None);
            let null_srvs: [Option<ID3D11ShaderResourceView>; 1] = [None];
            self.context.CSSetShaderResources(0, Some(&null_srvs));
            Ok(())
        }
    }

    fn convert_surface(&self, texture: &ID3D11Texture2D) -> Result<ID3D11Texture2D> {
        self.dispatch(texture)?;
        unsafe {
            self.context.Flush();
        }
        Ok(self.out_tex.clone())
    }

    fn convert(&self, texture: &ID3D11Texture2D, pts: i64, duration: i64) -> Result<IMFSample> {
        self.dispatch(texture)?;
        unsafe {
            let allocator = self.allocator.as_ref().ok_or_else(|| {
                windows::core::Error::new(
                    windows::Win32::Foundation::E_FAIL,
                    "compute converter has no MF allocator",
                )
            })?;
            let sample = allocator
                .AllocateSample()
                .map_err(|e| gpu_err("AllocateSample", e))?;
            let buffer = sample
                .GetBufferByIndex(0)
                .map_err(|e| gpu_err("GetBufferByIndex", e))?;
            let surface: IMFDXGIBuffer = buffer
                .cast()
                .map_err(|e| gpu_err("cast IMFDXGIBuffer", e))?;
            let mut raw = std::ptr::null_mut();
            surface
                .GetResource(&ID3D11Texture2D::IID, &mut raw)
                .map_err(|e| gpu_err("GetResource", e))?;
            let output = ID3D11Texture2D::from_raw(raw);
            let index = surface
                .GetSubresourceIndex()
                .map_err(|e| gpu_err("GetSubresourceIndex", e))?;
            let mut td = D3D11_TEXTURE2D_DESC::default();
            output.GetDesc(&mut td);
            if td.ArraySize > 1 {
                self.context
                    .CopySubresourceRegion(&output, index, 0, 0, 0, &self.out_tex, 0, None);
            } else {
                self.context.CopyResource(&output, &self.out_tex);
            }
            self.context.Flush();
            sample.SetSampleTime(pts)?;
            sample.SetSampleDuration(duration)?;
            Ok(sample)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::{
        BgraFrame, CaptureError, EncoderConfig, EncoderPreference, FrameSource, FrameStatus,
    };
    use std::result::Result;
    use std::sync::Arc;
    use windows::Win32::{Foundation::HMODULE, Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE};

    fn test_texture_with(
        fmt: DXGI_FORMAT,
        width: u32,
        height: u32,
        bind: u32,
        data: Option<&[u8]>,
        pitch: u32,
    ) -> ID3D11Texture2D {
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
                Width: width,
                Height: height,
                Format: fmt,
                MipLevels: 1,
                ArraySize: 1,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                BindFlags: bind,
                ..Default::default()
            };
            if let Some(bytes) = data {
                let init = D3D11_SUBRESOURCE_DATA {
                    pSysMem: bytes.as_ptr().cast(),
                    SysMemPitch: pitch,
                    SysMemSlicePitch: 0,
                };
                device
                    .CreateTexture2D(&desc, Some(&init), Some(&mut texture))
                    .unwrap();
            } else {
                device
                    .CreateTexture2D(&desc, None, Some(&mut texture))
                    .unwrap();
            }
        }
        texture.unwrap()
    }

    fn test_texture(bind: u32) -> ID3D11Texture2D {
        let pixels = vec![0xff3399ccu32; 1920 * 1080];
        test_texture_with(
            DXGI_FORMAT_B8G8R8A8_UNORM,
            1920,
            1080,
            bind,
            Some(unsafe {
                std::slice::from_raw_parts(pixels.as_ptr().cast::<u8>(), pixels.len() * 4)
            }),
            1920 * 4,
        )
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
    fn compute_shader_compiles_on_windows() {
        let code = compile_compute_shader().expect("D3DCompile cs_5_0");
        assert!(!code.is_empty());
    }

    #[test]
    fn change_shader_compiles_on_windows() {
        let code = compile_hlsl(CHANGE_SHADER, "main", "cs_5_0").expect("D3DCompile change cs");
        assert!(!code.is_empty());
    }

    #[test]
    fn yuv444_shader_compiles_on_windows() {
        let code = compile_yuv444_shader().expect("D3DCompile yuv444 cs");
        assert!(!code.is_empty());
    }

    #[test]
    #[ignore = "requires a D3D11 GPU"]
    fn change_detector_reports_full_then_dirty_rect_and_unchanged() {
        let w = 128u32;
        let h = 96u32;
        let base = vec![0xff204060u32; (w * h) as usize];
        let tex = test_texture_with(
            DXGI_FORMAT_B8G8R8A8_UNORM,
            w,
            h,
            (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE).0 as u32,
            Some(unsafe { std::slice::from_raw_parts(base.as_ptr().cast::<u8>(), base.len() * 4) }),
            w * 4,
        );
        let device = unsafe { tex.GetDevice().unwrap() };
        let make = |pixels: &[u32]| -> ID3D11Texture2D {
            let mut out = None;
            let init = D3D11_SUBRESOURCE_DATA {
                pSysMem: pixels.as_ptr().cast(),
                SysMemPitch: w * 4,
                SysMemSlicePitch: 0,
            };
            unsafe {
                device
                    .CreateTexture2D(
                        &D3D11_TEXTURE2D_DESC {
                            Width: w,
                            Height: h,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                            SampleDesc: DXGI_SAMPLE_DESC {
                                Count: 1,
                                Quality: 0,
                            },
                            Usage: D3D11_USAGE_DEFAULT,
                            BindFlags: (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE).0
                                as u32,
                            ..Default::default()
                        },
                        Some(&init),
                        Some(&mut out),
                    )
                    .unwrap();
            }
            out.unwrap()
        };
        let mut detector = ChangeDetector::new(&device, &tex).unwrap();
        let first = detector.detect(&make(&base)).unwrap();
        assert!(first.full && first.rect == Some(DirtyRect::full(w, h)));
        let same = detector.detect(&make(&base)).unwrap();
        assert_eq!(same.changed_tiles, 0);
        assert!(same.rect.is_none());

        let mut changed = base.clone();
        changed[50 * w as usize + 70] ^= 0x00ff00; // tile (2,3) => x=64,y=48
        let one = detector.detect(&make(&changed)).unwrap();
        assert_eq!(one.changed_tiles, 1);
        assert_eq!(
            one.rect,
            Some(DirtyRect {
                x: 64,
                y: 48,
                width: 32,
                height: 16
            })
        );

        let mut edge = changed.clone();
        edge[95 * w as usize + 127] ^= 0x00ff00; // 右下角 tile (3,5)
        let corner = detector.detect(&make(&edge)).unwrap();
        assert_eq!(corner.changed_tiles, 1);
        assert_eq!(
            corner.rect,
            Some(DirtyRect {
                x: 96,
                y: 80,
                width: 32,
                height: 16
            })
        );
    }

    #[test]
    #[ignore = "requires Windows hardware H.264 encoding"]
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
        for (width, height, fps) in [(1280, 720, 60), (1920, 1080, 120), (3840, 2160, 60)] {
            let pixels = vec![0xff3399ccu32; (width * height) as usize];
            let texture = test_texture_with(
                DXGI_FORMAT_B8G8R8A8_UNORM,
                width,
                height,
                (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE).0 as u32,
                Some(unsafe {
                    std::slice::from_raw_parts(pixels.as_ptr().cast::<u8>(), pixels.len() * 4)
                }),
                width * 4,
            );
            let config = EncoderConfig {
                width,
                height,
                fps,
                bitrate_bps: 25_000_000,
                gop: 240,
                preference: EncoderPreference::Hardware,
                pixel_format: PixelFormat::Nv12,
                codec: crate::video::VideoCodec::H264,
                hdr_transfer: crate::video::HdrTransfer::Sdr,
                sdr_white_nits: 80.0,
                max_display_nits: 1000.0,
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

    #[test]
    #[ignore = "requires a D3D11 GPU and a hardware HEVC Main10 MFT"]
    fn hardware_scrgb_to_p010_texture_roundtrip() {
        // 1080p scRGB 3.0（SDR 白电平 240 → 桌面白）转 P010，校验 GPU compute 路径能完成编码。
        let w = 1920u32;
        let h = 1080u32;
        let mut half = vec![0u8; (w * h * 8) as usize];
        let h3 = 0x4200u16; // half 3.0
        for px in half.as_chunks_mut::<8>().0 {
            px[0..2].copy_from_slice(&h3.to_le_bytes());
            px[2..4].copy_from_slice(&h3.to_le_bytes());
            px[4..6].copy_from_slice(&h3.to_le_bytes());
            px[6..8].copy_from_slice(&0x3c00u16.to_le_bytes());
        }
        let texture = test_texture_with(
            DXGI_FORMAT_R16G16B16A16_FLOAT,
            w,
            h,
            (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE).0 as u32,
            Some(&half),
            w * 8,
        );
        let config = EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 8_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::P010,
            codec: crate::video::VideoCodec::Hevc,
            hdr_transfer: crate::video::HdrTransfer::Pq,
            sdr_white_nits: 240.0,
            max_display_nits: 1000.0,
        };
        let mut encoder = super::super::mf::open_gpu(&config, &texture).unwrap();
        assert_eq!(encoder.pixel_format(), PixelFormat::P010);
        let mut frames = Vec::new();
        for i in 0..8 {
            frames.extend(
                encoder
                    .encode_texture(&texture, i * 10_000_000 / 30)
                    .unwrap(),
            );
        }
        frames.extend(encoder.flush().unwrap());
        assert!(!frames.is_empty());
        assert!(frames
            .iter()
            .any(|f| crate::annexb::inspect_hevc(&f.data).has_idr));
    }

    #[test]
    #[ignore = "requires a D3D11 GPU and NVENC HEVC 4:4:4"]
    fn hardware_bgra_to_ayuv_converter_and_nvenc_roundtrip() {
        let w = 128u32;
        let h = 96u32;
        let mut bgra = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            for x in 0..w {
                let i = ((y * w + x) * 4) as usize;
                let (r, g, b) = match (x < w / 2, y < h / 2) {
                    (true, true) => (255u8, 0, 0),
                    (false, true) => (0, 255, 0),
                    (true, false) => (0, 0, 255),
                    (false, false) => (255, 255, 255),
                };
                bgra[i] = b;
                bgra[i + 1] = g;
                bgra[i + 2] = r;
                bgra[i + 3] = 255;
            }
        }
        let texture = test_texture_with(
            DXGI_FORMAT_B8G8R8A8_UNORM,
            w,
            h,
            (D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE).0 as u32,
            Some(&bgra),
            w * 4,
        );
        let config = EncoderConfig {
            width: w,
            height: h,
            fps: 30,
            bitrate_bps: 2_000_000,
            gop: 30,
            preference: EncoderPreference::Hardware,
            pixel_format: PixelFormat::Yuv444,
            codec: crate::video::VideoCodec::Hevc,
            hdr_transfer: crate::video::HdrTransfer::Sdr,
            sdr_white_nits: 80.0,
            max_display_nits: 1000.0,
        };
        let converter = Converter::bind_surface(&texture, &config).unwrap();
        let ayuv = converter.convert_surface(&texture).unwrap();
        let device = unsafe { texture.GetDevice().unwrap() };
        let context = unsafe { device.GetImmediateContext().unwrap() };
        let mut staging = None;
        unsafe {
            device
                .CreateTexture2D(
                    &D3D11_TEXTURE2D_DESC {
                        Width: w,
                        Height: h,
                        MipLevels: 1,
                        ArraySize: 1,
                        Format: DXGI_FORMAT_AYUV,
                        SampleDesc: DXGI_SAMPLE_DESC {
                            Count: 1,
                            Quality: 0,
                        },
                        Usage: D3D11_USAGE_STAGING,
                        BindFlags: 0,
                        CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                        MiscFlags: 0,
                    },
                    None,
                    Some(&mut staging),
                )
                .unwrap()
        };
        let staging = staging.unwrap();
        unsafe { context.CopyResource(&staging, &ayuv) };
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        unsafe { context.Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped)) }.unwrap();
        let ptr = mapped.pData.cast::<u8>();
        let pitch = mapped.RowPitch as usize;
        // DXGI_FORMAT_AYUV 小端内存顺序为 [V, U, Y, A]，BT.709 limited 期望值。
        let expected = [
            ("red", w / 4, h / 4, [240u8, 102, 63, 255]),
            ("green", 3 * w / 4, h / 4, [26, 42, 173, 255]),
            ("blue", w / 4, 3 * h / 4, [118, 240, 32, 255]),
            ("white", 3 * w / 4, 3 * h / 4, [128, 128, 235, 255]),
        ];
        for (name, x, y, want) in expected {
            let off = y as usize * pitch + x as usize * 4;
            let px = unsafe { std::slice::from_raw_parts(ptr.add(off), 4) };
            eprintln!("{name}: {px:?}");
            for (got, want) in px.iter().zip(want.iter()) {
                assert!(
                    (*got as i16 - *want as i16).abs() <= 3,
                    "{name}: got {px:?}, want {want:?}"
                );
            }
        }
        unsafe { context.Unmap(&staging, 0) };

        let mut encoder = super::super::mf::open_gpu(&config, &texture).unwrap();
        assert_eq!(encoder.pixel_format(), PixelFormat::Yuv444);
        assert_eq!(encoder.sps_chroma_format(), Some(3));
        let mut frames = Vec::new();
        for i in 0..5 {
            frames.extend(
                encoder
                    .encode_texture(&texture, i * 10_000_000 / 30)
                    .unwrap(),
            );
        }
        frames.extend(encoder.flush().unwrap());
        assert!(!frames.is_empty());
        assert!(frames
            .iter()
            .any(|f| crate::annexb::inspect_hevc(&f.data).has_idr));
        assert!(frames[0].data.len() < 4096);
    }
}
