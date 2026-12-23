//! Annex-B H.264 码流工具：NAL 切分、关键帧/参数集检测。平台无关。

pub const NAL_SLICE: u8 = 1;
pub const NAL_IDR: u8 = 5;
pub const NAL_SPS: u8 = 7;
pub const NAL_PPS: u8 = 8;

/// HEVC (H.265) Annex-B NAL unit types（位于 2 字节 NAL header 的 `(b0 >> 1) & 0x3f`）。
pub const HEVC_NAL_TRAIL_N: u8 = 0;
pub const HEVC_NAL_RASL_R: u8 = 9;
pub const HEVC_NAL_BLA_W_LP: u8 = 16;
pub const HEVC_NAL_IDR_W_RADL: u8 = 19;
pub const HEVC_NAL_IDR_N_LP: u8 = 20;
pub const HEVC_NAL_CRA_NUT: u8 = 21;
pub const HEVC_NAL_VPS: u8 = 32;
pub const HEVC_NAL_SPS: u8 = 33;
pub const HEVC_NAL_PPS: u8 = 34;
pub const HEVC_NAL_SEI: u8 = 39;

/// 返回每个 NAL 单元（不含起始码）的字节范围。
pub fn nal_units(data: &[u8]) -> Vec<std::ops::Range<usize>> {
    let mut starts: Vec<(usize, usize)> = Vec::new(); // (起始码位置, NAL 数据起点)
    let mut i = 0;
    while i + 3 <= data.len() {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 1 {
                starts.push((i, i + 3));
                i += 3;
                continue;
            }
            if i + 4 <= data.len() && data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, i + 4));
                i += 4;
                continue;
            }
        }
        i += 1;
    }
    let mut out = Vec::with_capacity(starts.len());
    for (n, &(_, begin)) in starts.iter().enumerate() {
        let end = starts.get(n + 1).map(|s| s.0).unwrap_or(data.len());
        if begin < end {
            out.push(begin..end);
        }
    }
    out
}

pub fn nal_type(nal: &[u8]) -> Option<u8> {
    nal.first().map(|b| b & 0x1f)
}

/// HEVC NAL 类型：2 字节 NAL 头首字节 `(b0 >> 1) & 0x3f`。
pub fn hevc_nal_type(nal: &[u8]) -> Option<u8> {
    if nal.len() < 2 {
        return None;
    }
    Some((nal[0] >> 1) & 0x3f)
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StreamInfo {
    pub has_sps: bool,
    pub has_pps: bool,
    pub has_idr: bool,
    pub slices: usize,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HevcStreamInfo {
    pub has_vps: bool,
    pub has_sps: bool,
    pub has_pps: bool,
    pub has_idr: bool,
    pub slices: usize,
}

pub fn inspect_hevc(data: &[u8]) -> HevcStreamInfo {
    let mut info = HevcStreamInfo::default();
    for range in nal_units(data) {
        match hevc_nal_type(&data[range]) {
            Some(HEVC_NAL_VPS) => info.has_vps = true,
            Some(HEVC_NAL_SPS) => info.has_sps = true,
            Some(HEVC_NAL_PPS) => info.has_pps = true,
            Some(t) if (HEVC_NAL_BLA_W_LP..=HEVC_NAL_CRA_NUT).contains(&t) => {
                info.has_idr = true;
                info.slices += 1;
            }
            Some(t) if (HEVC_NAL_TRAIL_N..=HEVC_NAL_RASL_R).contains(&t) => {
                info.slices += 1;
            }
            _ => {}
        }
    }
    info
}

/// 按编码格式统一检测关键帧与切片（供参考链保护与解码门禁复用）。
pub fn inspect_for_codec(codec: crate::video::VideoCodec, data: &[u8]) -> StreamInfo {
    match codec {
        crate::video::VideoCodec::H264 => inspect(data),
        crate::video::VideoCodec::Hevc => {
            let h = inspect_hevc(data);
            StreamInfo {
                has_sps: h.has_vps && h.has_sps,
                has_pps: h.has_pps,
                has_idr: h.has_idr,
                slices: h.slices,
            }
        }
        crate::video::VideoCodec::Av1 => inspect_av1(data),
    }
}

/// 检查 AV1 低开销 OBU 临时单元：关键帧以随帧重复的 sequence header 判断。
pub fn inspect_av1(data: &[u8]) -> StreamInfo {
    let mut info = StreamInfo::default();
    let mut i = 0usize;
    while i < data.len() {
        let b = data[i];
        if b & 0x80 != 0 {
            break;
        }
        let obu_type = (b >> 3) & 0x0f;
        let has_ext = b & 0x04 != 0;
        let has_size = b & 0x02 != 0;
        i += 1 + usize::from(has_ext);
        let mut size = None;
        if has_size {
            let mut value = 0usize;
            let mut shift = 0;
            let mut ok = false;
            while i < data.len() && shift <= 28 {
                let byte = data[i];
                i += 1;
                value |= ((byte & 0x7f) as usize) << shift;
                if byte & 0x80 == 0 {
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
        let payload_end = match size {
            Some(n) => i + n,
            None => data.len(),
        };
        match obu_type {
            1 => {
                info.has_sps = true;
                info.has_pps = true;
            }
            3 | 6 => info.slices += 1,
            _ => {}
        }
        i = payload_end;
    }
    info.has_idr = info.has_sps && info.slices > 0;
    info
}

pub fn inspect(data: &[u8]) -> StreamInfo {
    let mut info = StreamInfo::default();
    for range in nal_units(data) {
        match nal_type(&data[range]) {
            Some(NAL_SPS) => info.has_sps = true,
            Some(NAL_PPS) => info.has_pps = true,
            Some(NAL_IDR) => {
                info.has_idr = true;
                info.slices += 1;
            }
            Some(NAL_SLICE) => info.slices += 1,
            _ => {}
        }
    }
    info
}

/// 从 SPS 中读取 `profile_idc` 与 `chroma_format_idc`（`4:2:0` = 1，`4:4:4` = 3）。
///
/// 与 `sps_dimensions` 共用同一个位读取器，用于如实上报编码器真实输出格式
/// （例如 x264 在 `high-4:4:4` 不受支持时会静默降级到 4:2:0）。
pub fn sps_facts(sps_nal: &[u8]) -> Option<(u8, u32)> {
    if sps_nal.len() < 4 || nal_type(sps_nal)? != NAL_SPS {
        return None;
    }
    let rbsp = unescape(&sps_nal[1..]);
    let mut r = BitReader::new(&rbsp);
    let profile = r.bits(8)? as u8;
    r.bits(8)?; // constraint flags + reserved
    r.bits(8)?; // level
    r.ue()?; // sps id
    let chroma = match profile {
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135 => r.ue()?,
        // Baseline / Main / Extended 固定为 4:2:0。
        _ => 1,
    };
    Some((profile, chroma))
}

/// 从 HEVC SPS 读取 `(general_profile_idc, bit_depth_luma)`。
/// Main10 应为 `(2, 10)`；用于验证硬件 MFT 是否真的协商出了 10 位输出而不是静默降级。
pub fn hevc_sps_facts(sps_nal: &[u8]) -> Option<(u8, u32)> {
    if sps_nal.len() < 4 || hevc_nal_type(sps_nal)? != HEVC_NAL_SPS {
        return None;
    }
    let rbsp = unescape(&sps_nal[2..]);
    let mut r = BitReader::new(&rbsp);
    r.bits(4)?; // sps_video_parameter_set_id
    let max_sub_layers_minus1 = r.bits(3)? as usize;
    r.bits(1)?; // sps_temporal_id_nesting_flag
    let profile_byte = r.bits(8)? as u8;
    let profile_idc = profile_byte & 0x1f;
    r.bits(32)?; // general_profile_compatibility_flags
    r.bits(48)?; // general_constraint_indicator_flags
    r.bits(8)?; // general_level_idc
    let mut sub_profile_present = [false; 8];
    let mut sub_level_present = [false; 8];
    for i in 0..max_sub_layers_minus1 {
        sub_profile_present[i] = r.bits(1)? == 1;
        sub_level_present[i] = r.bits(1)? == 1;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.bits(2)?;
        }
    }
    for i in 0..max_sub_layers_minus1 {
        if sub_profile_present[i] {
            // 2+1+5 profile + 32 compat + 48 constraint = 88 bits
            r.bits(88)?;
        }
        if sub_level_present[i] {
            r.bits(8)?;
        }
    }
    r.ue()?; // sps_seq_parameter_set_id
    let chroma = r.ue()?;
    if chroma == 3 {
        r.bits(1)?; // separate_colour_plane_flag
    }
    r.ue()?; // pic_width_in_luma_samples
    r.ue()?; // pic_height_in_luma_samples
    if r.bits(1)? == 1 {
        r.ue()?;
        r.ue()?;
        r.ue()?;
        r.ue()?;
    }
    let bit_depth_luma = r.ue()? + 8;
    let _bit_depth_chroma = r.ue()? + 8;
    Some((profile_idc, bit_depth_luma))
}

/// 从 HEVC SPS 读取 `chroma_format_idc`（4:2:0 = 1，4:4:4 = 3）。
pub fn hevc_sps_chroma_format(sps_nal: &[u8]) -> Option<u32> {
    if sps_nal.len() < 4 || hevc_nal_type(sps_nal)? != HEVC_NAL_SPS {
        return None;
    }
    let rbsp = unescape(&sps_nal[2..]);
    let mut r = BitReader::new(&rbsp);
    r.bits(4)?;
    let max_sub_layers_minus1 = r.bits(3)? as usize;
    r.bits(1)?;
    r.bits(8)?;
    r.bits(32)?;
    r.bits(48)?;
    r.bits(8)?;
    let mut sub_profile_present = [false; 8];
    let mut sub_level_present = [false; 8];
    for i in 0..max_sub_layers_minus1 {
        sub_profile_present[i] = r.bits(1)? == 1;
        sub_level_present[i] = r.bits(1)? == 1;
    }
    if max_sub_layers_minus1 > 0 {
        for _ in max_sub_layers_minus1..8 {
            r.bits(2)?;
        }
    }
    for i in 0..max_sub_layers_minus1 {
        if sub_profile_present[i] {
            r.bits(88)?;
        }
        if sub_level_present[i] {
            r.bits(8)?;
        }
    }
    r.ue()?;
    r.ue()
}

/// 从 SPS 中解析宽高（仅支持 baseline/main/high 常见子集，不处理缩放表以外的特殊 profile 分支）。
/// 解析失败返回 `None`。用于验收时校验编码器真实输出尺寸。
pub fn sps_dimensions(sps_nal: &[u8]) -> Option<(u32, u32)> {
    if sps_nal.len() < 4 || nal_type(sps_nal)? != NAL_SPS {
        return None;
    }
    let rbsp = unescape(&sps_nal[1..]);
    let mut r = BitReader::new(&rbsp);
    let profile = r.bits(8)?;
    r.bits(8)?; // constraint flags + reserved
    r.bits(8)?; // level
    r.ue()?; // sps id
    if matches!(
        profile,
        100 | 110 | 122 | 244 | 44 | 83 | 86 | 118 | 128 | 138 | 139 | 134 | 135
    ) {
        let chroma = r.ue()?;
        if chroma == 3 {
            r.bits(1)?;
        }
        r.ue()?; // bit depth luma
        r.ue()?; // bit depth chroma
        r.bits(1)?; // qpprime
        if r.bits(1)? == 1 {
            let lists = if chroma != 3 { 8 } else { 12 };
            for i in 0..lists {
                if r.bits(1)? == 1 {
                    let size = if i < 6 { 16 } else { 64 };
                    let (mut last, mut next) = (8i64, 8i64);
                    for _ in 0..size {
                        if next != 0 {
                            let delta = r.se()?;
                            next = (last + delta + 256) % 256;
                        }
                        last = if next == 0 { last } else { next };
                    }
                }
            }
        }
    }
    r.ue()?; // log2_max_frame_num_minus4
    let poc_type = r.ue()?;
    if poc_type == 0 {
        r.ue()?;
    } else if poc_type == 1 {
        r.bits(1)?;
        r.se()?;
        r.se()?;
        let n = r.ue()?;
        for _ in 0..n {
            r.se()?;
        }
    }
    r.ue()?; // max_num_ref_frames
    r.bits(1)?; // gaps
    let width_mbs = r.ue()? + 1;
    let height_map_units = r.ue()? + 1;
    let frame_mbs_only = r.bits(1)?;
    if frame_mbs_only == 0 {
        r.bits(1)?;
    }
    r.bits(1)?; // direct_8x8
    let (mut crop_l, mut crop_r, mut crop_t, mut crop_b) = (0, 0, 0, 0);
    if r.bits(1)? == 1 {
        crop_l = r.ue()?;
        crop_r = r.ue()?;
        crop_t = r.ue()?;
        crop_b = r.ue()?;
    }
    let height_mul = if frame_mbs_only == 1 { 1 } else { 2 };
    let width = width_mbs * 16 - (crop_l + crop_r) * 2;
    let height = height_map_units * 16 * height_mul - (crop_t + crop_b) * 2 * height_mul;
    Some((width, height))
}

fn unescape(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut zeros = 0;
    for &b in data {
        if zeros >= 2 && b == 3 {
            zeros = 0;
            continue;
        }
        zeros = if b == 0 { zeros + 1 } else { 0 };
        out.push(b);
    }
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.pos / 8)?;
        let bit = (byte >> (7 - self.pos % 8)) & 1;
        self.pos += 1;
        Some(bit as u32)
    }
    fn bits(&mut self, n: u32) -> Option<u32> {
        let mut v = 0;
        for _ in 0..n {
            v = (v << 1) | self.bit()?;
        }
        Some(v)
    }
    fn ue(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while self.bit()? == 0 {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        Some((1u32 << zeros) - 1 + self.bits(zeros)?)
    }
    fn se(&mut self) -> Option<i64> {
        let k = self.ue()? as i64;
        Some(if k % 2 == 1 { (k + 1) / 2 } else { -(k / 2) })
    }
}

/// 在码流前拼接参数集（`sps`/`pps` 为不含起始码的 NAL）。
pub fn prepend_parameter_sets(sps: &[u8], pps: &[u8], frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + sps.len() + pps.len() + 8);
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(sps);
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(pps);
    out.extend_from_slice(frame);
    out
}

/// 在 HEVC 码流前拼接 VPS/SPS/PPS 参数集（不含起始码的 NAL）。
pub fn prepend_hevc_parameter_sets(vps: &[u8], sps: &[u8], pps: &[u8], frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(frame.len() + vps.len() + sps.len() + pps.len() + 12);
    if !vps.is_empty() {
        out.extend_from_slice(&[0, 0, 0, 1]);
        out.extend_from_slice(vps);
    }
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(sps);
    out.extend_from_slice(&[0, 0, 0, 1]);
    out.extend_from_slice(pps);
    out.extend_from_slice(frame);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // 来自 x264 的 320x240 baseline SPS。
    const SPS_320_240: [u8; 10] = [0x67, 0x42, 0xc0, 0x1e, 0xd9, 0x01, 0x41, 0xf2, 0xe0, 0x20];

    #[test]
    fn splits_three_and_four_byte_start_codes() {
        let data = [
            0, 0, 0, 1, 0x67, 1, 2, 0, 0, 1, 0x68, 3, 0, 0, 0, 1, 0x65, 9, 9, 9,
        ];
        let units = nal_units(&data);
        assert_eq!(units.len(), 3);
        assert_eq!(&data[units[0].clone()], &[0x67, 1, 2]);
        assert_eq!(&data[units[1].clone()], &[0x68, 3]);
        assert_eq!(&data[units[2].clone()], &[0x65, 9, 9, 9]);
    }

    #[test]
    fn sps_facts_reports_baseline_420_and_rejects_garbage() {
        assert_eq!(sps_facts(&SPS_320_240), Some((0x42, 1)));
        assert_eq!(sps_facts(&[0x68, 1, 2, 3]), None);
        assert_eq!(sps_facts(&[]), None);
    }

    #[test]
    fn sps_facts_reads_chroma_format_idc_three() {
        // High 4:4:4 Predictive（profile_idc = 0xF4，level 51）：sps_id=1、chroma_format_idc=3、
        // separate_colour_plane_flag=0、8bit、qpprime=0、无缩放矩阵，其余补零。
        let sps = [
            0x67, 0xF4, 0x00, 0x33, 0x44, 0x60, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(sps_facts(&sps), Some((0xF4, 3)));
    }

    #[test]
    fn sps_facts_reads_chroma_format_from_high_profile() {
        // 本机 NVENC 真实输出（High 4:2:2 profile_idc，实际 4:2:0）。
        let sps = [
            0x67, 0x4D, 0x40, 0x1F, 0x95, 0xA0, 0x14, 0x01, 0x6E, 0xC0, 0x44, 0x00, 0x00, 0x03,
            0x00, 0x0F, 0xA0, 0x00, 0x03, 0xA9, 0x80, 0x3C, 0x70, 0xAA, 0x80,
        ];
        assert_eq!(sps_facts(&sps), Some((0x4D, 1)));
    }
    #[test]
    fn inspect_detects_keyframe_and_parameter_sets() {
        let mut data = vec![0, 0, 0, 1];
        data.extend_from_slice(&SPS_320_240);
        data.extend_from_slice(&[0, 0, 0, 1, 0x68, 0xce, 0x06]);
        data.extend_from_slice(&[0, 0, 1, 0x65, 0x88]);
        let info = inspect(&data);
        assert!(info.has_sps && info.has_pps && info.has_idr);
        assert_eq!(info.slices, 1);

        let p = inspect(&[0, 0, 1, 0x41, 0x9a]);
        assert!(!p.has_idr && p.slices == 1);
    }

    #[test]
    fn empty_and_garbage_input_is_safe() {
        assert!(nal_units(&[]).is_empty());
        assert!(nal_units(&[1, 2, 3, 4, 5]).is_empty());
        assert_eq!(inspect(&[0, 0, 1]), StreamInfo::default());
    }

    #[test]
    fn parses_sps_dimensions() {
        assert_eq!(sps_dimensions(&SPS_320_240), Some((320, 240)));
        assert_eq!(sps_dimensions(&[0x68, 1, 2, 3]), None);
        assert_eq!(sps_dimensions(&[0x67]), None);
    }

    #[test]
    fn prepend_adds_start_codes() {
        let out = prepend_parameter_sets(&[0x67, 1], &[0x68, 2], &[0, 0, 0, 1, 0x65, 3]);
        let info = inspect(&out);
        assert!(info.has_sps && info.has_pps && info.has_idr);
    }

    #[test]
    fn hevc_inspect_and_prepend_detect_vps_sps_pps_idr_and_trail() {
        // HEVC NAL header: (nal_type << 1), 0x01
        let vps = [HEVC_NAL_VPS << 1, 0x01, 0xaa];
        let sps = [HEVC_NAL_SPS << 1, 0x01, 0xbb];
        let pps = [HEVC_NAL_PPS << 1, 0x01, 0xcc];
        let idr = [0, 0, 0, 1, HEVC_NAL_IDR_W_RADL << 1, 0x01, 0xdd];
        let full = prepend_hevc_parameter_sets(&vps, &sps, &pps, &idr);
        let info = inspect_hevc(&full);
        assert!(info.has_vps && info.has_sps && info.has_pps && info.has_idr);
        assert_eq!(info.slices, 1);

        let unified = inspect_for_codec(crate::video::VideoCodec::Hevc, &full);
        assert!(unified.has_sps && unified.has_pps && unified.has_idr);
        assert_eq!(unified.slices, 1);

        let p_frame = [0, 0, 1, (1 << 1), 0x01, 0xee]; // TRAIL_R (1)
        let p_info = inspect_hevc(&p_frame);
        assert!(!p_info.has_idr && p_info.slices == 1);
    }

    #[test]
    fn av1_inspect_detects_sequence_header_and_frame_obus() {
        // OBU header: type<<3 | has_size(0x02)；keyframe 临时单元含 seq(1)+frame(6)。
        let key = [0x0a, 0x02, 0xaa, 0xbb, 0x32, 0x01, 0xcc];
        let info = inspect_for_codec(crate::video::VideoCodec::Av1, &key);
        assert!(info.has_sps && info.has_pps && info.has_idr);
        assert_eq!(info.slices, 1);
        // P 帧只有 frame OBU，不带 sequence header。
        let p = [0x32, 0x01, 0xdd];
        let p_info = inspect_for_codec(crate::video::VideoCodec::Av1, &p);
        assert!(!p_info.has_idr);
        assert_eq!(p_info.slices, 1);
    }
}
