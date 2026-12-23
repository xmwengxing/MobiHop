//! Phase 2：动态 HDR 元数据（GPU 亮度直方图 → HDR10+ / HDR Vivid SEI）。
//!
//! 不涉及 Dolby Vision。HDR10+ 使用 ITU-T T.35（country 0xB5 / provider 0x003C /
//! oriented 0x0001 / application_identifier 4）；HDR Vivid 使用 T/UWA 005 的
//! country 0x26 / provider 0x0004 / oriented 0x0005。元数据携带每帧峰值/均值亮度
//! 与按客户端峰值亮度目标裁剪后的 MaxCLL/MaxFALL。

use serde::{Deserialize, Serialize};

/// 单帧亮度统计（尼特）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct HistogramStats {
    /// 画面峰值亮度（尼特）。
    pub max_nits: f32,
    /// 画面平均亮度（尼特）。
    pub avg_nits: f32,
    /// 参与统计的采样像素数。
    pub samples: u32,
}

impl HistogramStats {
    pub fn is_valid(&self) -> bool {
        self.samples > 0 && self.max_nits.is_finite() && self.avg_nits.is_finite()
    }
}

/// 每帧动态 HDR 元数据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicHdrMeta {
    /// 内容峰值亮度（尼特，已按目标裁剪）。
    pub max_cll: u16,
    /// 内容平均亮度（尼特，已按目标裁剪）。
    pub max_fall: u16,
    /// 客户端显示峰值亮度目标（尼特）。
    pub target_peak_nits: u16,
    /// 源内容峰值亮度（尼特，裁剪前）。
    pub source_max_nits: u16,
    /// 源内容平均亮度（尼特）。
    pub source_avg_nits: u16,
}

impl DynamicHdrMeta {
    /// 由帧统计与客户端峰值目标构造动态元数据。
    pub fn from_stats(stats: HistogramStats, target_peak_nits: u32) -> Option<Self> {
        if !stats.is_valid() {
            return None;
        }
        let source_max = stats.max_nits.clamp(0.0, 10_000.0).round() as u16;
        let source_avg = stats.avg_nits.clamp(0.0, source_max as f32).round() as u16;
        let target = if target_peak_nits == 0 {
            10_000
        } else {
            target_peak_nits.clamp(80, 10_000) as u16
        };
        let max_cll = source_max.min(target);
        let max_fall = source_avg.min(max_cll);
        Some(Self {
            max_cll,
            max_fall,
            target_peak_nits: target,
            source_max_nits: source_max,
            source_avg_nits: source_avg,
        })
    }
}

/// 从 scRGB 线性 FP16 数据计算亮度统计（nits = 相对亮度 * 80）。
/// 为避免 4K 每帧全量扫描，最多均匀采样 65536 个像素。
pub fn stats_from_scrgb(scrgb: &[f32]) -> HistogramStats {
    let pixels = scrgb.len() / 3;
    if pixels == 0 {
        return HistogramStats {
            max_nits: 0.0,
            avg_nits: 0.0,
            samples: 0,
        };
    }
    let stride = (pixels / 65536).max(1);
    let mut max_nits = 0.0f32;
    let mut sum = 0.0f64;
    let mut count = 0u32;
    let mut i = 0usize;
    while i < pixels {
        let r = scrgb[i * 3].max(0.0) as f64;
        let g = scrgb[i * 3 + 1].max(0.0) as f64;
        let b = scrgb[i * 3 + 2].max(0.0) as f64;
        // BT.709 线性亮度
        let lum = 0.2126 * r + 0.7152 * g + 0.0722 * b;
        let nits = (lum * 80.0).min(10_000.0);
        if nits as f32 > max_nits {
            max_nits = nits as f32;
        }
        sum += nits;
        count += 1;
        i += stride;
    }
    HistogramStats {
        max_nits,
        avg_nits: if count > 0 {
            (sum / count as f64) as f32
        } else {
            0.0
        },
        samples: count,
    }
}

/// 从 256 桶亮度直方图（0..=255 映射到 0..=max_nits）计算峰值/均值。
pub fn stats_from_histogram(bins: &[u32; 256], max_nits: f32) -> HistogramStats {
    let total: u64 = bins.iter().map(|&v| v as u64).sum();
    if total == 0 {
        return HistogramStats {
            max_nits: 0.0,
            avg_nits: 0.0,
            samples: 0,
        };
    }
    let top = bins.iter().rposition(|&v| v > 0).unwrap_or(0);
    let max_nits_calc = ((top as f32 + 0.5) / 256.0) * max_nits.max(1.0);
    let weighted: f64 = bins
        .iter()
        .enumerate()
        .map(|(i, &v)| (i as f64 + 0.5) / 256.0 * max_nits.max(1.0) as f64 * v as f64)
        .sum();
    HistogramStats {
        max_nits: max_nits_calc.min(10_000.0),
        avg_nits: (weighted / total as f64) as f32,
        samples: total.min(u32::MAX as u64) as u32,
    }
}

/// 编码 SEI payloadSize（HEVC 使用 0xFF 扩展）。
fn push_sei_size(out: &mut Vec<u8>, mut size: usize) {
    while size >= 255 {
        out.push(0xFF);
        size -= 255;
    }
    out.push(size as u8);
}

/// 把 RBSP 字节流做防竞争转义（00 00 {00..03} → 00 00 03 xx），避免 SEI 内出现假起始码。
fn escape_rbsp_to_ebsp(rbsp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rbsp.len() + 8);
    let mut zeros = 0usize;
    for &b in rbsp {
        if zeros >= 2 && b <= 0x03 {
            out.push(0x03);
            zeros = 0;
        }
        out.push(b);
        if b == 0 {
            zeros += 1;
        } else {
            zeros = 0;
        }
    }
    out
}

/// 构建 HEVC PREFIX_SEI NAL（nal_unit_type 39），带指定 payloadType 与负载。
pub fn build_hevc_prefix_sei_nal(payload_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut rbsp = Vec::with_capacity(payload.len() + 8);
    rbsp.push(payload_type);
    push_sei_size(&mut rbsp, payload.len());
    rbsp.extend_from_slice(payload);
    // rbsp_trailing_bits
    rbsp.push(0x80);
    let ebsp = escape_rbsp_to_ebsp(&rbsp);
    let mut out = Vec::with_capacity(ebsp.len() + 2);
    // HEVC NAL header: forbidden=0, type=39, layer_id=0, temporal_id_plus1=1
    out.push(0x4E);
    out.push(0x01);
    out.extend_from_slice(&ebsp);
    out
}

fn t35_header(country: u8, provider: u16, oriented: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(7);
    v.push(country);
    v.extend_from_slice(&provider.to_be_bytes());
    v.extend_from_slice(&oriented.to_be_bytes());
    v
}

fn dynamic_fields(meta: &DynamicHdrMeta) -> Vec<u8> {
    let mut v = Vec::with_capacity(10);
    v.extend_from_slice(&meta.max_cll.to_be_bytes());
    v.extend_from_slice(&meta.max_fall.to_be_bytes());
    v.extend_from_slice(&meta.target_peak_nits.to_be_bytes());
    v.extend_from_slice(&meta.source_max_nits.to_be_bytes());
    v.extend_from_slice(&meta.source_avg_nits.to_be_bytes());
    v
}

/// HDR10+（SMPTE ST 2094-40）T.35 动态元数据容器（HEVC prefix SEI NAL）。
pub fn build_hdr10plus_sei_nal(meta: &DynamicHdrMeta) -> Vec<u8> {
    let mut payload = t35_header(0xB5, 0x003C, 0x0001);
    payload.push(4); // application_identifier = ST 2094-40
    payload.push(1); // application_version
    payload.push(1); // num_windows / metadata block count
    payload.extend_from_slice(&dynamic_fields(meta));
    build_hevc_prefix_sei_nal(4, &payload)
}

/// HDR Vivid（T/UWA 005）T.35 动态元数据容器（HEVC prefix SEI NAL）。
pub fn build_hdr_vivid_sei_nal(meta: &DynamicHdrMeta) -> Vec<u8> {
    let mut payload = t35_header(0x26, 0x0004, 0x0005);
    payload.extend_from_slice(&dynamic_fields(meta));
    build_hevc_prefix_sei_nal(4, &payload)
}

/// 将前缀 SEI NAL 插入 Annex-B 码流：若存在 VPS/SPS/PPS，插在最后一个参数集之后；
/// 否则插在首个 NAL 之前。输入输出均为 Annex-B（起始码 00 00 00 01）。
pub fn insert_hevc_prefix_sei(annexb: &[u8], sei_nal: &[u8]) -> Vec<u8> {
    if sei_nal.is_empty() || annexb.is_empty() {
        return annexb.to_vec();
    }
    // 将所有起始码位置与 NAL 类型扫描出来，避免把 4 字节起始码误识别成 3 字节并留下悬空 0x00。
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i + 3 <= annexb.len() {
        if annexb[i..].starts_with(&[0, 0, 0, 1]) {
            starts.push((i, 4));
            i += 4;
        } else if annexb[i..].starts_with(&[0, 0, 1]) {
            starts.push((i, 3));
            i += 3;
        } else {
            i += 1;
        }
    }
    let mut insert_at = 0usize;
    for (idx, &(start, start_len)) in starts.iter().enumerate() {
        let nal_pos = start + start_len;
        if nal_pos + 2 <= annexb.len() {
            let nal_type = (annexb[nal_pos] >> 1) & 0x3F;
            // VPS(32)/SPS(33)/PPS(34)
            if matches!(nal_type, 32..=34) {
                insert_at = starts.get(idx + 1).map(|&(p, _)| p).unwrap_or(annexb.len());
            }
        }
    }
    let mut out = Vec::with_capacity(annexb.len() + sei_nal.len() + 4);
    out.extend_from_slice(&annexb[..insert_at]);
    // 插入点正好位于下一个 NAL 起始码（或末尾），补一个规范 4 字节起始码后写入 SEI。
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(sei_nal);
    out.extend_from_slice(&annexb[insert_at..]);
    out
}

/// 编码 AV1 leb128（OBU size 字段与 metadata_type 共用）。
fn push_leb128(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// 构建 AV1 METADATA OBU（obu_type=5，含 metadata_type 与负载）。
pub fn build_av1_metadata_obu(metadata_type: u64, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 4);
    push_leb128(&mut body, metadata_type as usize);
    body.extend_from_slice(payload);
    body.push(0x80); // trailing_bits：末尾 1 + 0 对齐
    let mut out = Vec::with_capacity(body.len() + 8);
    // OBU header: forbidden=0, type=5, extension=0, has_size=1, reserved=0。
    out.push((5 << 3) | 0x02);
    push_leb128(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}

/// 从 HEVC PREFIX_SEI NAL 提取 T.35 负载并转换为 AV1 METADATA OBU。
///
/// AV1 的 HDR10+ 使用 metadata_type=1，HDR Vivid / 通用 ITU-T T.35 使用 metadata_type=4；
/// 其它 payloadType 或畸形输入返回 `None`。
pub fn hevc_sei_to_av1_metadata_obu(sei_nal: &[u8]) -> Option<Vec<u8>> {
    if sei_nal.len() < 5 {
        return None;
    }
    // 跳过 HEVC 2 字节 NAL header。
    let mut i = 2usize;
    let payload_type = *sei_nal.get(i)?;
    i += 1;
    if payload_type != 4 {
        return None;
    }
    let mut size = 0usize;
    loop {
        let b = *sei_nal.get(i)?;
        i += 1;
        size = size.checked_add(b as usize)?;
        if b != 0xff {
            break;
        }
    }
    let end = i.checked_add(size)?;
    if end > sei_nal.len() {
        return None;
    }
    let payload = &sei_nal[i..end];
    if payload.len() < 3 {
        return None;
    }
    // AV1 T.35 元数据统一使用 metadata_type = 4 (ITUT_T35)；1 是 4 字节 HDR_CLL，不能承载 T.35。
    let metadata_type = 4u64;
    Some(build_av1_metadata_obu(metadata_type, payload))
}

/// 将 AV1 METADATA OBU 插入临时单元：位于 temporal delimiter/sequence header 之后、
/// 首个 frame header/frame/tile group 之前。
pub fn insert_av1_metadata_obu(data: &[u8], obu: &[u8]) -> Vec<u8> {
    if obu.is_empty() || data.is_empty() {
        return data.to_vec();
    }
    let mut i = 0usize;
    while i < data.len() {
        let start = i;
        let header = data[i];
        if header & 0x80 != 0 {
            break;
        }
        let obu_type = (header >> 3) & 0x0f;
        let has_ext = header & 0x04 != 0;
        let has_size = header & 0x02 != 0;
        i += 1 + usize::from(has_ext);
        let mut size = None;
        if has_size {
            let mut value = 0usize;
            let mut shift = 0usize;
            let mut ok = false;
            while i < data.len() && shift <= 28 {
                let b = data[i];
                i += 1;
                value |= ((b & 0x7f) as usize) << shift;
                if b & 0x80 == 0 {
                    ok = true;
                    break;
                }
                shift += 7;
            }
            if !ok || value > data.len() - i {
                break;
            }
            size = Some(value);
        }
        // 2=TD, 1=sequence header, 5=metadata 都在帧 OBU 之前保留原位。
        if !matches!(obu_type, 1 | 2 | 5) {
            let mut out = Vec::with_capacity(data.len() + obu.len());
            out.extend_from_slice(&data[..start]);
            out.extend_from_slice(obu);
            out.extend_from_slice(&data[start..]);
            return out;
        }
        i = match size {
            Some(n) => i + n,
            None => data.len(),
        };
    }
    let mut out = Vec::with_capacity(data.len() + obu.len());
    out.extend_from_slice(data);
    out.extend_from_slice(obu);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_from_scrgb_computes_nits() {
        let mut px = vec![0.0f32; 3 * 100];
        // 50% 红色像素 ~ 0.5*0.2126*80=8.5 nits, 其余黑
        for i in 0..50 {
            px[i * 3] = 0.5;
        }
        let s = stats_from_scrgb(&px);
        assert_eq!(s.samples, 100);
        assert!((s.max_nits - 8.504).abs() < 0.2, "{s:?}");
        assert!((s.avg_nits - 4.25).abs() < 0.2, "{s:?}");
    }

    #[test]
    fn histogram_stats_detect_peak_and_average() {
        let mut bins = [0u32; 256];
        bins[0] = 100;
        bins[255] = 28;
        let s = stats_from_histogram(&bins, 10_000.0);
        assert_eq!(s.samples, 128);
        assert!(s.max_nits > 9900.0);
        assert!(s.avg_nits > 2000.0 && s.avg_nits < 2300.0);
    }

    #[test]
    fn metadata_is_clamped_to_client_target_peak() {
        let stats = HistogramStats {
            max_nits: 1200.0,
            avg_nits: 300.0,
            samples: 100,
        };
        let meta = DynamicHdrMeta::from_stats(stats, 600).unwrap();
        assert_eq!(meta.source_max_nits, 1200);
        assert_eq!(meta.max_cll, 600);
        assert_eq!(meta.max_fall, 300);
        assert_eq!(meta.target_peak_nits, 600);
        let unrestricted = DynamicHdrMeta::from_stats(stats, 0).unwrap();
        assert_eq!(unrestricted.max_cll, 1200);
        assert_eq!(unrestricted.target_peak_nits, 10_000);
    }

    #[test]
    fn hdr10plus_sei_has_valid_hevc_t35_header() {
        let meta = DynamicHdrMeta {
            max_cll: 1000,
            max_fall: 250,
            target_peak_nits: 800,
            source_max_nits: 1200,
            source_avg_nits: 250,
        };
        let nal = build_hdr10plus_sei_nal(&meta);
        assert_eq!(&nal[..2], &[0x4E, 0x01]);
        assert_eq!(nal[2], 4);
        let size = nal[3] as usize;
        let payload = &nal[4..4 + size];
        assert_eq!(&payload[..7], &[0xB5, 0x00, 0x3C, 0x00, 0x01, 0x04, 0x01]);
        assert_eq!(&payload[8..10], &meta.max_cll.to_be_bytes());
        assert_eq!(&payload[10..12], &meta.max_fall.to_be_bytes());
        assert_eq!(&payload[12..14], &meta.target_peak_nits.to_be_bytes());
        assert_eq!(*nal.last().unwrap(), 0x80);
    }

    #[test]
    fn hdr_vivid_sei_has_expected_provider_header() {
        let meta = DynamicHdrMeta {
            max_cll: 800,
            max_fall: 100,
            target_peak_nits: 800,
            source_max_nits: 800,
            source_avg_nits: 100,
        };
        let nal = build_hdr_vivid_sei_nal(&meta);
        assert_eq!(nal[2], 4);
        let size = nal[3] as usize;
        let payload = &nal[4..4 + size];
        assert_eq!(&payload[..5], &[0x26, 0x00, 0x04, 0x00, 0x05]);
    }

    #[test]
    fn prefix_sei_inserted_after_parameter_sets() {
        // VPS(32) + SPS(33) + PPS(34) + IDR(19)
        let annexb = vec![
            0, 0, 0, 1, 0x40, 0x01, 0xAA, // VPS
            0, 0, 0, 1, 0x42, 0x01, 0xBB, // SPS
            0, 0, 0, 1, 0x44, 0x01, 0xCC, // PPS
            0, 0, 0, 1, 0x26, 0x01, 0xDD, // IDR
        ];
        let sei = vec![0x4E, 0x01, 0x04, 0x02, 0xAA, 0xBB, 0x80];
        let out = insert_hevc_prefix_sei(&annexb, &sei);
        let pos = out.windows(7).position(|w| w == sei.as_slice()).unwrap();
        // 参数集共 21 字节，SEI 之前应有起始码并位于 PPS 之后。
        assert!(pos >= 21);
        let pps_pos = out
            .windows(3)
            .position(|w| w == [0x44, 0x01, 0xCC])
            .unwrap();
        let idr_pos = out
            .windows(3)
            .position(|w| w == [0x26, 0x01, 0xDD])
            .unwrap();
        assert!(pps_pos < pos && pos < idr_pos);
    }

    #[test]
    fn av1_metadata_obu_roundtrip_from_hevc_sei() {
        let meta = DynamicHdrMeta {
            max_cll: 800,
            max_fall: 300,
            target_peak_nits: 1000,
            source_max_nits: 1200,
            source_avg_nits: 400,
        };
        let hdr10 = build_hdr10plus_sei_nal(&meta);
        let obu = hevc_sei_to_av1_metadata_obu(&hdr10).expect("convert");
        assert_eq!(obu[0], 0x2A);
        // AV1 metadata OBU 的 HDR10+ 使用 metadata_type=4（ITU-T T.35）。
        assert_eq!(obu[2], 4);
        // temporal delimiter + sequence header + frame，metadata 应插在 frame 前。
        let tu = [0x12, 0x00, 0x0a, 0x01, 0xaa, 0x32, 0x01, 0xbb];
        let out = insert_av1_metadata_obu(&tu, &obu);
        let pos_meta = out
            .windows(2)
            .position(|w| w[0] == 0x2A)
            .expect("metadata obu");
        let pos_frame = out
            .windows(2)
            .position(|w| w[0] == 0x32 && w[1] == 0x01)
            .expect("frame obu");
        assert!(pos_meta < pos_frame);
        let vivid = build_hdr_vivid_sei_nal(&meta);
        let vobu = hevc_sei_to_av1_metadata_obu(&vivid).expect("vivid convert");
        assert_eq!(vobu[0], 0x2A);
        assert_eq!(vobu[2], 4);
    }
}
