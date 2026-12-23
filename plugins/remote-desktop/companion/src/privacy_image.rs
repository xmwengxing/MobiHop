//! Phase 3：隐私遮罩自定义本地图片解码（BMP / PNG → 32bpp BGRA）。
//!
//! 仅用于本机被控端隐私屏保海报绘制，不涉及远端输入；所有输入均做尺寸、像素数与
//! 格式校验，解码失败由调用方回退到内置默认屏保卡片。

use std::fs;
use std::io::Read;
use std::path::Path;

pub const MAX_PRIVACY_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PRIVACY_IMAGE_PIXELS: u64 = 33_554_432;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    /// 32bpp BGRA，top-down（首行位于文件开头）。
    pub bgra: Vec<u8>,
}

impl DecodedImage {
    fn validate_dims(width: u32, height: u32) -> Result<(), String> {
        if width == 0 || height == 0 {
            return Err("privacy image dimensions must be non-zero".into());
        }
        let pixels = width as u64 * height as u64;
        if pixels > MAX_PRIVACY_IMAGE_PIXELS {
            return Err(format!(
                "privacy image too large ({width}x{height}, max {MAX_PRIVACY_IMAGE_PIXELS} pixels)"
            ));
        }
        Ok(())
    }
}

/// 从磁盘读取并解码隐私遮罩图片（仅 BMP/PNG）。
pub fn load_privacy_image(path: &Path) -> Result<DecodedImage, String> {
    let meta = fs::metadata(path).map_err(|e| format!("privacy image stat failed: {e}"))?;
    if !meta.is_file() {
        return Err("privacy image is not a regular file".into());
    }
    if meta.len() > MAX_PRIVACY_IMAGE_BYTES {
        return Err("privacy image file exceeds 64 MiB".into());
    }
    let bytes = fs::read(path).map_err(|e| format!("privacy image read failed: {e}"))?;
    decode_image_bytes(&bytes)
}

pub fn decode_image_bytes(bytes: &[u8]) -> Result<DecodedImage, String> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        decode_png(bytes)
    } else if bytes.starts_with(b"BM") {
        decode_bmp(bytes)
    } else {
        Err("unsupported privacy image format (only BMP and PNG are supported)".into())
    }
}

fn decode_bmp(bytes: &[u8]) -> Result<DecodedImage, String> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err("invalid BMP header".into());
    }
    let pixel_offset = u32::from_le_bytes(bytes[10..14].try_into().unwrap()) as usize;
    let dib_size = u32::from_le_bytes(bytes[14..18].try_into().unwrap());
    if dib_size < 40 || bytes.len() < 14 + dib_size as usize {
        return Err("unsupported BMP DIB header".into());
    }
    let width = i32::from_le_bytes(bytes[18..22].try_into().unwrap());
    let height_raw = i32::from_le_bytes(bytes[22..26].try_into().unwrap());
    let bpp = u16::from_le_bytes(bytes[28..30].try_into().unwrap());
    let compression = u32::from_le_bytes(bytes[30..34].try_into().unwrap());
    if width <= 0 || height_raw == 0 {
        return Err("invalid BMP dimensions".into());
    }
    let top_down = height_raw < 0;
    let height = height_raw.unsigned_abs();
    DecodedImage::validate_dims(width as u32, height)?;
    if compression != 0 {
        return Err("unsupported BMP compression (only uncompressed BI_RGB supported)".into());
    }
    if bpp != 24 && bpp != 32 {
        return Err("unsupported BMP bit depth (only 24/32bpp supported)".into());
    }
    let src_bpp = (bpp / 8) as usize;
    let row_stride = (width as usize * src_bpp).div_ceil(4) * 4;
    let needed = pixel_offset
        .checked_add(row_stride.saturating_mul(height as usize))
        .ok_or_else(|| "BMP size overflow".to_string())?;
    if needed > bytes.len() {
        return Err("BMP pixel data is truncated".into());
    }
    let mut bgra = vec![0u8; width as usize * height as usize * 4];
    for y in 0..height as usize {
        let src_row = if top_down { y } else { height as usize - 1 - y };
        let src = &bytes[pixel_offset + src_row * row_stride..];
        let dst = &mut bgra[y * width as usize * 4..(y + 1) * width as usize * 4];
        for x in 0..width as usize {
            let s = &src[x * src_bpp..x * src_bpp + src_bpp];
            let d = &mut dst[x * 4..x * 4 + 4];
            d[0] = s[0];
            d[1] = s[1];
            d[2] = s[2];
            d[3] = 255;
        }
    }
    Ok(DecodedImage {
        width: width as u32,
        height,
        bgra,
    })
}

fn decode_png(bytes: &[u8]) -> Result<DecodedImage, String> {
    if bytes.len() < 33 {
        return Err("PNG file is too short".into());
    }
    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut idat = Vec::new();
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        let kind = &bytes[pos + 4..pos + 8];
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or_else(|| "PNG chunk length overflow".to_string())?;
        if data_end + 4 > bytes.len() {
            return Err("PNG chunk is truncated".into());
        }
        let data = &bytes[data_start..data_end];
        match kind {
            b"IHDR" => {
                if len != 13 {
                    return Err("invalid PNG IHDR length".into());
                }
                width = u32::from_be_bytes(data[0..4].try_into().unwrap());
                height = u32::from_be_bytes(data[4..8].try_into().unwrap());
                let bit_depth = data[8];
                color_type = data[9];
                let interlace = data[12];
                if bit_depth != 8 || (color_type != 2 && color_type != 6) {
                    return Err(
                        "unsupported PNG format (only 8-bit RGB/RGBA non-interlaced supported)"
                            .into(),
                    );
                }
                if interlace != 0 {
                    return Err("interlaced PNG is not supported".into());
                }
                DecodedImage::validate_dims(width, height)?;
                saw_ihdr = true;
            }
            b"IDAT" => idat.extend_from_slice(data),
            b"IEND" => break,
            _ => {}
        }
        pos = data_end + 4;
    }
    if !saw_ihdr || idat.is_empty() {
        return Err("PNG missing IHDR/IDAT".into());
    }
    let channels = if color_type == 6 { 4usize } else { 3usize };
    let stride = width as usize * channels;
    let expected = (stride + 1) * height as usize;
    let mut decoder =
        flate2::read::ZlibDecoder::new(idat.as_slice()).take(expected.saturating_add(1) as u64);
    let mut raw = Vec::with_capacity(expected.min(16 * 1024 * 1024));
    decoder
        .read_to_end(&mut raw)
        .map_err(|e| format!("PNG zlib decode failed: {e}"))?;
    if raw.len() != expected {
        return Err(format!(
            "PNG decoded size mismatch (got {}, expected {expected})",
            raw.len()
        ));
    }
    let mut prev = vec![0u8; stride];
    let mut cur = vec![0u8; stride];
    let mut bgra = vec![0u8; width as usize * height as usize * 4];
    for y in 0..height as usize {
        let row = &raw[y * (stride + 1)..(y + 1) * (stride + 1)];
        let filter = row[0];
        let src = &row[1..];
        for i in 0..stride {
            let left = if i >= channels { cur[i - channels] } else { 0 };
            let up = prev[i];
            let up_left = if i >= channels { prev[i - channels] } else { 0 };
            let val = match filter {
                0 => src[i],
                1 => src[i].wrapping_add(left),
                2 => src[i].wrapping_add(up),
                3 => src[i].wrapping_add(((left as u16 + up as u16) / 2) as u8),
                4 => {
                    let p = left as i16 + up as i16 - up_left as i16;
                    let pa = (p - left as i16).abs();
                    let pb = (p - up as i16).abs();
                    let pc = (p - up_left as i16).abs();
                    let pred = if pa <= pb && pa <= pc {
                        left
                    } else if pb <= pc {
                        up
                    } else {
                        up_left
                    };
                    src[i].wrapping_add(pred)
                }
                _ => return Err(format!("unsupported PNG filter type {filter}")),
            };
            cur[i] = val;
        }
        let dst_row = &mut bgra[y * width as usize * 4..(y + 1) * width as usize * 4];
        for x in 0..width as usize {
            let s = &cur[x * channels..x * channels + channels];
            let d = &mut dst_row[x * 4..x * 4 + 4];
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = if channels == 4 { s[3] } else { 255 };
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    Ok(DecodedImage {
        width,
        height,
        bgra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_uncompressed_24bpp_bottom_up_bmp() {
        // 2x2 BMP: bottom row (0,255,0), top row (255,0,0) in BGR memory order.
        let mut bytes = Vec::new();
        bytes.extend_from_slice(b"BM");
        bytes.extend_from_slice(&54u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&54u32.to_le_bytes());
        bytes.extend_from_slice(&40u32.to_le_bytes());
        bytes.extend_from_slice(&2i32.to_le_bytes());
        bytes.extend_from_slice(&2i32.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&24u16.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        for _ in 0..4 {
            bytes.extend_from_slice(&0i32.to_le_bytes());
        }
        // row stride = 8; bottom row first
        bytes.extend_from_slice(&[0, 255, 0, 0, 255, 0, 0, 0]);
        bytes.extend_from_slice(&[0, 0, 255, 0, 0, 255, 0, 0]);
        let img = decode_image_bytes(&bytes).unwrap();
        assert_eq!((img.width, img.height), (2, 2));
        // top-left = red (R=255 -> BGRA B=0,G=0,R=255)
        assert_eq!(&img.bgra[0..4], &[0, 0, 255, 255]);
        // bottom-left = green (B=0,G=255,R=0)
        assert_eq!(&img.bgra[8..12], &[0, 255, 0, 255]);
    }

    #[test]
    fn rejects_unknown_and_oversized_inputs() {
        assert!(decode_image_bytes(b"not an image").is_err());
        assert!(DecodedImage::validate_dims(100_000, 100_000).is_err());
        assert!(DecodedImage::validate_dims(0, 10).is_err());
    }
}
