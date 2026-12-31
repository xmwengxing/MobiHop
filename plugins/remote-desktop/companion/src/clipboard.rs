//! RD9 双向剪贴板同步（防回环 SHA-256 去重 + 大小上限 + 无静态 user32 依赖）。
//!
//! 安全约束：
//! - 仅同步纯文本（UTF-8），单次上限 128 KiB；
//! - 绝不把剪贴板明文写入日志或审计记录；
//! - Windows 使用运行时 `LoadLibraryW("user32.dll")` / `kernel32.dll`，避免 Session 0 崩溃；
//! - Linux 按需调用 `xclip` / `xsel`。

use sha2::{Digest, Sha256};

/// 剪贴板单次同步文本上限（128 KiB）。
pub const MAX_CLIPBOARD_TEXT_BYTES: usize = 128 * 1024;
/// 单次剪贴板文件列表最多同步 256 个顶层条目。
pub const MAX_CLIPBOARD_FILES: usize = 256;
/// 自动双向文件复制粘贴的单次总大小上限（50 MiB，避免误复制大镜像拖垮隧道）。
pub const AUTO_SYNC_MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// 自动双向文件复制粘贴的单次文件数上限。
pub const AUTO_SYNC_MAX_FILES: usize = 8;

/// 计算文件列表的稳定指纹（路径 + 大小 + 修改时间），用于双向文件剪贴板去重防回环。
pub fn files_fingerprint(paths: &[std::path::PathBuf]) -> String {
    let mut entries: Vec<String> = paths
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok();
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            format!("{}|{size}|{mtime}", p.to_string_lossy())
        })
        .collect();
    entries.sort();
    text_sha256(&entries.join("\n"))
}

/// 剪贴板文件列表防回环去重器。
#[derive(Debug, Default)]
pub struct FileClipboardDeduper {
    last_fp: Option<String>,
}

impl FileClipboardDeduper {
    pub fn new() -> Self {
        Self::default()
    }

    /// 过滤出符合自动同步大小/数量上限的文件列表；若有变化返回 `Some(files)` 并记录指纹。
    pub fn check_and_mark(
        &mut self,
        paths: &[std::path::PathBuf],
    ) -> Option<Vec<std::path::PathBuf>> {
        if paths.is_empty() {
            return None;
        }
        let fp = files_fingerprint(paths);
        if self.last_fp.as_deref() == Some(fp.as_str()) {
            return None;
        }
        self.last_fp = Some(fp);
        let mut total = 0u64;
        let mut eligible = Vec::new();
        for p in paths.iter().take(AUTO_SYNC_MAX_FILES) {
            let Ok(meta) = std::fs::metadata(p) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let sz = meta.len();
            if sz == 0 || total.saturating_add(sz) > AUTO_SYNC_MAX_FILE_BYTES {
                continue;
            }
            total = total.saturating_add(sz);
            eligible.push(p.clone());
        }
        if eligible.is_empty() {
            None
        } else {
            Some(eligible)
        }
    }

    /// 记录远端刚写入本机剪贴板的文件列表，防止下一次轮询回传给远端。
    pub fn mark_remote(&mut self, paths: &[std::path::PathBuf]) {
        if !paths.is_empty() {
            self.last_fp = Some(files_fingerprint(paths));
        }
    }
}

/// 解析 Windows DIB 头（`BITMAPINFOHEADER` 及其 V4/V5 扩展），返回 `(宽, 高, 位深)`。
pub fn dib_dimensions(bytes: &[u8]) -> Option<(u32, u32, u16)> {
    if bytes.len() < 40 {
        return None;
    }
    let size = u32::from_le_bytes(bytes[0..4].try_into().ok()?) as usize;
    if size < 40 || size > bytes.len() {
        return None;
    }
    let width = i32::from_le_bytes(bytes[4..8].try_into().ok()?);
    let height = i32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let planes = u16::from_le_bytes(bytes[12..14].try_into().ok()?);
    let bit_count = u16::from_le_bytes(bytes[14..16].try_into().ok()?);
    if planes != 1 || width == 0 || height == 0 {
        return None;
    }
    let w = width.unsigned_abs();
    let h = height.unsigned_abs();
    if w > 16384 || h > 16384 || !matches!(bit_count, 1 | 4 | 8 | 16 | 24 | 32) {
        return None;
    }
    Some((w, h, bit_count))
}

/// 校验剪贴板图片字节是否可安全写入系统剪贴板。
pub fn validate_image_bytes(
    mime: &str,
    width: u32,
    height: u32,
    bytes: &[u8],
) -> Result<(), String> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err("invalid image dimensions".into());
    }
    if bytes.is_empty() || bytes.len() > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES {
        return Err("image is empty or exceeds size limit".into());
    }
    match mime {
        "image/bmp" | "image/dib" => {
            let dims = dib_dimensions(bytes).ok_or_else(|| "invalid DIB header".to_string())?;
            if dims.0 != width || dims.1 != height {
                return Err("DIB dimensions do not match metadata".into());
            }
            Ok(())
        }
        "raw_rgba" => {
            let expected = width as usize * height as usize * 4;
            if bytes.len() != expected {
                return Err("raw RGBA length does not match dimensions".into());
            }
            Ok(())
        }
        "image/png" => {
            if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
                return Err("invalid PNG signature".into());
            }
            Ok(())
        }
        other => Err(format!("unsupported image mime {other}")),
    }
}

/// 将 24/32bpp 无压缩 `BITMAPINFOHEADER` DIB 转换为紧排 RGBA8（供 macOS 图片剪贴板互通）。
pub fn dib_to_rgba(dib: &[u8]) -> Result<(u32, u32, Vec<u8>), String> {
    let (w, h, bpp) = dib_dimensions(dib).ok_or_else(|| "invalid DIB header".to_string())?;
    let header_size = u32::from_le_bytes(dib[0..4].try_into().unwrap()) as usize;
    let compression = u32::from_le_bytes(dib[16..20].try_into().unwrap());
    let raw_height = i32::from_le_bytes(dib[8..12].try_into().unwrap());
    let top_down = raw_height < 0;
    if !matches!(bpp, 24 | 32) || (compression != 0 && compression != 3) {
        return Err(format!(
            "unsupported DIB format (bpp={bpp}, compression={compression})"
        ));
    }
    let pixel_off = header_size
        .checked_add(if compression == 3 && header_size == 40 {
            12
        } else {
            0
        })
        .ok_or_else(|| "DIB header offset overflow".to_string())?;
    let bytes_per_px = (bpp as usize) / 8;
    let stride = (w as usize)
        .checked_mul(bytes_per_px)
        .and_then(|v| v.checked_add(3))
        .map(|v| v & !3)
        .ok_or_else(|| "DIB row stride overflow".to_string())?;
    let total = stride
        .checked_mul(h as usize)
        .and_then(|v| v.checked_add(pixel_off))
        .ok_or_else(|| "DIB buffer overflow".to_string())?;
    if dib.len() < total {
        return Err("DIB buffer truncated".into());
    }
    let mut out = vec![0u8; w as usize * h as usize * 4];
    for y in 0..h as usize {
        let src_y = if top_down { y } else { h as usize - 1 - y };
        let src_row = &dib[pixel_off + src_y * stride..pixel_off + (src_y + 1) * stride];
        let dst_row = &mut out[y * w as usize * 4..(y + 1) * w as usize * 4];
        for x in 0..w as usize {
            let s = x * bytes_per_px;
            let d = x * 4;
            dst_row[d] = src_row[s + 2];
            dst_row[d + 1] = src_row[s + 1];
            dst_row[d + 2] = src_row[s];
            dst_row[d + 3] = 255;
        }
    }
    Ok((w, h, out))
}

/// 将紧排 RGBA8 像素编码为标准 PNG（供 macOS 图片剪贴板写入；使用 zlib 压缩）。
pub fn rgba_to_png(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;
    let row_bytes = (width as usize)
        .checked_mul(4)
        .ok_or_else(|| "PNG row overflow".to_string())?;
    let expected = row_bytes
        .checked_mul(height as usize)
        .ok_or_else(|| "PNG size overflow".to_string())?;
    if width == 0 || height == 0 || rgba.len() != expected {
        return Err("PNG dimensions/length mismatch".into());
    }
    let mut raw = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0); // filter: none
        raw.extend_from_slice(&rgba[y * row_bytes..(y + 1) * row_bytes]);
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).map_err(|e| format!("zlib: {e}"))?;
    let zdata = enc.finish().map_err(|e| format!("zlib finish: {e}"))?;

    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xFFFF_FFFF;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xEDB8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }
    fn push_chunk(out: &mut Vec<u8>, typ: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(typ);
        out.extend_from_slice(data);
        let mut crc_in = Vec::with_capacity(4 + data.len());
        crc_in.extend_from_slice(typ);
        crc_in.extend_from_slice(data);
        out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
    }

    let mut out = Vec::with_capacity(zdata.len() + 64);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit RGBA
    push_chunk(&mut out, b"IHDR", &ihdr);
    push_chunk(&mut out, b"IDAT", &zdata);
    push_chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

/// 把原始 RGBA 像素转换为 32bpp bottom-up `BITMAPINFOHEADER` DIB，供 Windows `CF_DIB` 使用。
pub fn rgba_to_dib(width: u32, height: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if width == 0 || height == 0 || width > 16384 || height > 16384 {
        return Err("invalid image dimensions".into());
    }
    let w = width as usize;
    let h = height as usize;
    let row = w
        .checked_mul(4)
        .ok_or_else(|| "image dimensions overflow".to_string())?;
    let pixels = row
        .checked_mul(h)
        .ok_or_else(|| "image dimensions overflow".to_string())?;
    if rgba.len() != pixels || pixels + 40 > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES {
        return Err("RGBA buffer size mismatch or too large".into());
    }
    let mut out = Vec::with_capacity(40 + pixels);
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(width as i32).to_le_bytes());
    out.extend_from_slice(&(height as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    out.extend_from_slice(&(pixels as u32).to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // x ppm
    out.extend_from_slice(&0i32.to_le_bytes()); // y ppm
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    // DIB 默认 bottom-up，且 32bpp BI_RGB 的内存顺序为 BGRA。
    for y in (0..h).rev() {
        let src = &rgba[y * row..(y + 1) * row];
        for px in src.as_chunks::<4>().0 {
            out.push(px[2]);
            out.push(px[1]);
            out.push(px[0]);
            out.push(255);
        }
    }
    Ok(out)
}

/// 计算文本内容的 SHA-256 十六进制摘要（用于去重防回环）。
pub fn text_sha256(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// 剪贴板图片防回环去重器（按 DIB/RGBA 字节 SHA-256 去重）。
#[derive(Debug, Default)]
pub struct ImageClipboardDeduper {
    last_hash: Option<String>,
}

impl ImageClipboardDeduper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_and_mark(&mut self, data: &[u8]) -> Option<String> {
        let hash = crate::clipboard_offer::sha256_hex(data);
        if self.last_hash.as_deref() == Some(hash.as_str()) {
            return None;
        }
        self.last_hash = Some(hash.clone());
        Some(hash)
    }

    pub fn mark_remote(&mut self, data: &[u8]) {
        self.last_hash = Some(crate::clipboard_offer::sha256_hex(data));
    }
}

/// 剪贴板防回环去重器。
#[derive(Debug, Default)]
pub struct ClipboardDeduper {
    last_hash: Option<String>,
}

impl ClipboardDeduper {
    pub fn new() -> Self {
        Self::default()
    }

    /// 校验文本大小并检查是否为新内容；若内容变化返回 `Ok(Some(hash))`，重复返回 `Ok(None)`。
    pub fn check_and_mark(&mut self, text: &str) -> Result<Option<String>, String> {
        if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
            return Err(format!(
                "clipboard text exceeds {} KiB limit",
                MAX_CLIPBOARD_TEXT_BYTES / 1024
            ));
        }
        let hash = text_sha256(text);
        if self.last_hash.as_deref() == Some(hash.as_str()) {
            return Ok(None);
        }
        self.last_hash = Some(hash.clone());
        Ok(Some(hash))
    }

    /// 记录远端刚写入本机的内容摘要，防止下一次轮询把它回传给远端。
    pub fn mark_remote(&mut self, hash: String) {
        self.last_hash = Some(hash);
    }
}

/// 查询系统剪贴板变更序号（Windows 走 `GetClipboardSequenceNumber()`，
/// macOS 走 `NSPasteboard.changeCount`）；其他平台返回 `None`，调用方保持原有轮询逻辑。
pub fn clipboard_sequence_number() -> Option<u32> {
    #[cfg(windows)]
    {
        win_clip::sequence_number()
    }
    #[cfg(target_os = "macos")]
    {
        Some(unsafe { crate::macos::screen::mrd_macos_pasteboard_change_count() })
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        None
    }
}

/// 读取当前系统剪贴板文本。
pub fn read_system_text() -> Result<String, String> {
    #[cfg(windows)]
    {
        win_clip::read_text()
    }
    #[cfg(target_os = "linux")]
    {
        linux_clip::read_text()
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::read_text()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Err("system clipboard not supported on this platform".into())
    }
}

/// 写入文本到当前系统剪贴板。
pub fn write_system_text(text: &str) -> Result<(), String> {
    if text.len() > MAX_CLIPBOARD_TEXT_BYTES {
        return Err(format!(
            "clipboard text exceeds {} KiB limit",
            MAX_CLIPBOARD_TEXT_BYTES / 1024
        ));
    }
    #[cfg(windows)]
    {
        win_clip::write_text(text)
    }
    #[cfg(target_os = "linux")]
    {
        linux_clip::write_text(text)
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::write_text(text)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = text;
        Err("system clipboard not supported on this platform".into())
    }
}

/// 读取当前系统剪贴板中的文件路径列表。
///
/// Windows 使用 `CF_HDROP`；Linux 读取 `text/uri-list`（Wayland `wl-paste` 优先，
/// 其次 X11 `xclip`/`xsel`）；macOS 通过 `osascript` 读取 `NSPasteboard` 的文件 URL。
/// 仅返回存在的普通文件（过滤目录与不存在路径），最多 `MAX_CLIPBOARD_FILES` 个。
pub fn read_system_files() -> Result<Vec<std::path::PathBuf>, String> {
    #[cfg(windows)]
    {
        win_clip::read_files()
    }
    #[cfg(target_os = "linux")]
    {
        linux_clip::read_files()
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::read_files()
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Ok(Vec::new())
    }
}

/// 读取系统剪贴板中的文件与文件夹路径（含目录），供延迟拉取清单使用。
pub fn read_system_clipboard_paths() -> Result<Vec<std::path::PathBuf>, String> {
    #[cfg(windows)]
    {
        win_clip::read_paths(true)
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::read_paths(true)
    }
    #[cfg(target_os = "linux")]
    {
        linux_clip::read_paths(true)
    }
    #[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
    {
        read_system_files()
    }
}

/// 将本地文件路径列表写入系统剪贴板，方便用户在远端桌面直接粘贴文件
/// （Windows `Ctrl+V` / Linux `Ctrl+V` / macOS `Cmd+V`）。
pub fn write_system_files(paths: &[std::path::PathBuf]) -> Result<(), String> {
    if paths.is_empty() {
        return Err("no files to write to clipboard".into());
    }
    if paths.len() > MAX_CLIPBOARD_FILES {
        return Err(format!(
            "clipboard file count exceeds {} limit",
            MAX_CLIPBOARD_FILES
        ));
    }
    #[cfg(windows)]
    {
        win_clip::write_files(paths)
    }
    #[cfg(target_os = "linux")]
    {
        linux_clip::write_files(paths)
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::write_files(paths)
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        let _ = paths;
        Err("system file clipboard is not supported on this platform".into())
    }
}

/// 读取当前系统剪贴板中的图片（Windows 优先 `CF_DIBV5`，其次 `CF_DIB`；macOS 读 PNG/TIFF）。
/// 不存在图片时返回 `Ok(None)`。
pub fn read_system_image() -> Result<Option<crate::clipboard_offer::ClipboardImageData>, String> {
    #[cfg(windows)]
    {
        win_clip::read_image()
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::read_image()
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        Ok(None)
    }
}

/// 将图片写入系统剪贴板（Windows `CF_DIB`；macOS `NSPasteboardTypePNG`）。
/// 支持 `image/bmp`/`image/dib`（DIB 字节）、`raw_rgba` 与 `image/png`。
pub fn write_system_image(img: &crate::clipboard_offer::ClipboardImageData) -> Result<(), String> {
    validate_image_bytes(&img.mime, img.width, img.height, &img.data)?;
    #[cfg(windows)]
    {
        win_clip::write_image(img)
    }
    #[cfg(target_os = "macos")]
    {
        macos_clip::write_image(img)
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = img;
        Err("system image clipboard is not supported on this platform".into())
    }
}

/// 将文件路径编码为 Linux `text/uri-list` 内容（每行一个 `file://` URI，UTF-8 百分号编码）。
///
/// 平台无关纯函数，便于单测；非 UTF-8 路径会被跳过（符合 `text/uri-list` 的 URI 文本约束）。
pub fn encode_uri_list(paths: &[std::path::PathBuf]) -> String {
    let mut out = String::new();
    for p in paths {
        let Some(s) = p.to_str() else { continue };
        out.push_str(&uri_for_path(s));
        out.push('\n');
    }
    out
}

/// 将文件路径编码为 GNOME/Nautilus/Thunar/MATE/Cinnamon 使用的 `x-special/gnome-copied-files` 格式：
/// 首行固定为 `copy`，随后每行一个百分号编码的 `file://` URI，末尾不加多余换行。
pub fn encode_gnome_copied_files(paths: &[std::path::PathBuf]) -> String {
    let mut uris = Vec::new();
    for p in paths {
        let Some(s) = p.to_str() else { continue };
        uris.push(uri_for_path(s));
    }
    if uris.is_empty() {
        return String::new();
    }
    let mut out = String::from("copy");
    for uri in uris {
        out.push('\n');
        out.push_str(&uri);
    }
    out
}

/// 将 `text/uri-list` 内容解析为本地路径列表（忽略注释行 `#` 与非 `file://` 条目，
/// 无法识别的 URI 编码按原样保留）。平台无关纯函数，便于单测。
pub fn decode_uri_list(content: &str) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for line in content.lines() {
        let uri = line.trim();
        if uri.is_empty() || uri.starts_with('#') {
            continue;
        }
        let Some(rest) = uri.strip_prefix("file://") else {
            continue;
        };
        // 仅接受本机 file:// URI：file:///path、file://localhost/path；拒绝 file://remotehost/path 被误当本地文件。
        let Some((authority, path_part)) = rest
            .split_once('/')
            .map(|(a, p)| (a, format!("/{p}")))
            .or_else(|| {
                if rest.starts_with('/') {
                    Some(("", rest.to_string()))
                } else {
                    None
                }
            })
        else {
            continue;
        };
        if !authority.is_empty() && !authority.eq_ignore_ascii_case("localhost") {
            continue;
        }
        let decoded = percent_decode(&path_part);
        if !decoded.is_empty() {
            out.push(std::path::PathBuf::from(decoded));
            if out.len() >= MAX_CLIPBOARD_FILES {
                break;
            }
        }
    }
    out
}

fn uri_for_path(path: &str) -> String {
    let mut out = String::from("file://");
    for &b in path.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'/' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 构造 Windows `CF_HDROP` 的 `DROPFILES` + 双 NUL 结尾 UTF-16LE 缓冲区（平台无关纯函数，便于单测）。
pub fn build_dropfiles_blob(paths: &[std::path::PathBuf]) -> Vec<u8> {
    // DROPFILES 固定 20 字节头：pFiles(u32)=20, pt.x(i32)=0, pt.y(i32)=0, fNC(i32)=0, fWide(i32)=1
    let mut wide: Vec<u16> = Vec::new();
    for p in paths {
        let s = p.to_string_lossy();
        wide.extend(s.encode_utf16());
        wide.push(0);
    }
    wide.push(0);
    let mut out = Vec::with_capacity(20 + wide.len() * 2);
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes());
    out.extend_from_slice(&1i32.to_le_bytes());
    for u in wide {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

/// 剪贴板子进程（xclip/xsel/wl-copy/pbpaste/osascript/pbcopy）统一输出硬上限。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
const SUBPROCESS_OUTPUT_LIMIT: usize = 16 * 1024 * 1024;

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct SubprocessOutput {
    pub status: std::process::ExitStatus,
    pub stdout: Vec<u8>,
    #[allow(dead_code)]
    pub stderr: Vec<u8>,
}

#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
fn spawn_limited_reader<R: std::io::Read + Send + 'static>(
    mut r: R,
) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut exceeded = false;
        let mut buf = [0u8; 16 * 1024];
        loop {
            match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if !exceeded {
                        if out.len() + n > SUBPROCESS_OUTPUT_LIMIT {
                            exceeded = true;
                            out.clear();
                            out.shrink_to_fit();
                        } else {
                            out.extend_from_slice(&buf[..n]);
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = tx.send((out, exceeded));
    });
    rx
}

/// P1-23：带硬超时的子进程执行器。stdin 写入与 stdout/stderr 读取都放到独立线程，
/// 超时后 kill + wait，避免 xclip/wl-copy/pbpaste/osascript 阻塞剪贴板主链路；
/// 所有管道回收都用 `recv_timeout`，即使子进程派生的守护进程仍持有管道也不会挂死。
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn run_process_with_timeout(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout: std::time::Duration,
    capture_output: bool,
) -> Result<SubprocessOutput, String> {
    use std::process::{Command, Stdio};
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::{Duration, Instant};

    let mut cmd = Command::new(program);
    cmd.args(args);
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    if capture_output {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    } else {
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{program} unavailable: {e}"))?;

    let stdout_rx = if capture_output {
        child.stdout.take().map(spawn_limited_reader)
    } else {
        None
    };
    let stderr_rx = if capture_output {
        child.stderr.take().map(spawn_limited_reader)
    } else {
        None
    };
    let stdin_rx = stdin_data.and_then(|data| {
        let mut stdin = child.stdin.take()?;
        let data = data.to_vec();
        let prog = program.to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::Write;
            let res = stdin
                .write_all(&data)
                .map_err(|e| format!("write to {prog} failed: {e}"));
            drop(stdin);
            let _ = tx.send(res);
        });
        Some(rx)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!(
                        "{program} timed out after {}ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{program} wait failed: {e}"));
            }
        }
    };

    let pipe_grace = Duration::from_millis(1000);
    if let Some(rx) = stdin_rx {
        match rx.recv_timeout(pipe_grace) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if status.success() {
                    return Err(e);
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if status.success() {
                    return Err(format!("{program} did not consume stdin"));
                }
            }
            Err(RecvTimeoutError::Disconnected) => {
                if status.success() {
                    return Err(format!("{program} stdin writer stopped unexpectedly"));
                }
            }
        }
    }
    let read_pipe = |rx: Option<std::sync::mpsc::Receiver<(Vec<u8>, bool)>>,
                     prog: &str|
     -> Result<Vec<u8>, String> {
        let Some(rx) = rx else {
            return Ok(Vec::new());
        };
        match rx.recv_timeout(pipe_grace) {
            Ok((buf, exceeded)) => {
                if exceeded {
                    Err(format!("{prog} output exceeded limit"))
                } else {
                    Ok(buf)
                }
            }
            Err(RecvTimeoutError::Timeout) => Err(format!("{prog} output pipe did not close")),
            Err(RecvTimeoutError::Disconnected) => Err(format!("{prog} output reader failed")),
        }
    };
    let stdout = match read_pipe(stdout_rx, program) {
        Ok(v) => v,
        Err(e) if status.success() => return Err(e),
        Err(_) => Vec::new(),
    };
    let stderr = match read_pipe(stderr_rx, program) {
        Ok(v) => v,
        Err(e) if status.success() => return Err(e),
        Err(_) => Vec::new(),
    };
    Ok(SubprocessOutput {
        status,
        stdout,
        stderr,
    })
}

#[cfg(windows)]
mod win_clip {
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::{Mutex, OnceLock};

    /// Windows `OpenClipboard(NULL)` 按进程而非按线程归属，同进程并发调用会互相提前
    /// `CloseClipboard` 导致句柄失效/访问违规；串行化所有剪贴板 Win32 访问。
    static CLIPBOARD_LOCK: Mutex<()> = Mutex::new(());

    use windows::core::{s, w, PCSTR};
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const CF_UNICODETEXT: u32 = 13;
    const CF_HDROP: u32 = 15;
    const CF_DIB: u32 = 8;
    const CF_DIBV5: u32 = 17;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const GMEM_ZEROINIT: u32 = 0x0040;

    type OpenClipboardFn = unsafe extern "system" fn(*mut c_void) -> i32;
    type CloseClipboardFn = unsafe extern "system" fn() -> i32;
    type EmptyClipboardFn = unsafe extern "system" fn() -> i32;
    type GetClipboardDataFn = unsafe extern "system" fn(u32) -> *mut c_void;
    type SetClipboardDataFn = unsafe extern "system" fn(u32, *mut c_void) -> *mut c_void;
    type GlobalAllocFn = unsafe extern "system" fn(u32, usize) -> *mut c_void;
    type GlobalFreeFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type GlobalLockFn = unsafe extern "system" fn(*mut c_void) -> *mut c_void;
    type GlobalUnlockFn = unsafe extern "system" fn(*mut c_void) -> i32;
    type DragQueryFileWFn = unsafe extern "system" fn(*mut c_void, u32, *mut u16, u32) -> u32;
    type OpenInputDesktopFn = unsafe extern "system" fn(u32, i32, u32) -> usize;
    type SetThreadDesktopFn = unsafe extern "system" fn(usize) -> i32;
    type GetClipboardSequenceNumberFn = unsafe extern "system" fn() -> u32;
    type RegisterClipboardFormatWFn = unsafe extern "system" fn(*const u16) -> u32;

    struct ClipApi {
        open: OpenClipboardFn,
        close: CloseClipboardFn,
        empty: EmptyClipboardFn,
        get_data: GetClipboardDataFn,
        set_data: SetClipboardDataFn,
        get_seq: Option<GetClipboardSequenceNumberFn>,
        register_format: Option<RegisterClipboardFormatWFn>,
        global_alloc: GlobalAllocFn,
        global_free: GlobalFreeFn,
        global_lock: GlobalLockFn,
        global_unlock: GlobalUnlockFn,
        global_size: Option<GlobalSizeFn>,
        close_desktop: Option<CloseDesktopFn>,
        drag_query_file: Option<DragQueryFileWFn>,
        open_input_desktop: Option<OpenInputDesktopFn>,
        set_thread_desktop: Option<SetThreadDesktopFn>,
    }

    type GlobalSizeFn = unsafe extern "system" fn(*const core::ffi::c_void) -> usize;
    type CloseDesktopFn = unsafe extern "system" fn(usize) -> i32;

    thread_local! {
        static CLIP_THREAD_ATTACHED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// 经服务/Session 0 重拉起的进程里，tokio 工作线程可能未绑定到交互桌面，
    /// 直接调用 OpenClipboard 会失败；先附着输入桌面一次。
    fn ensure_thread_desktop(a: &ClipApi) {
        CLIP_THREAD_ATTACHED.with(|attached| {
            if attached.get() {
                return;
            }
            attached.set(true);
            // P1-20：只附着 Default 输入桌面；锁屏/UAC 期间输入桌面是 Winlogon，
            // 若盲目附着会把工作线程切到安全桌面且解锁后无法自动恢复。
            let on_default = crate::win::dxgi::input_desktop_name()
                .map(|name| name.eq_ignore_ascii_case("default"))
                .unwrap_or(false);
            if !on_default {
                attached.set(false);
                return;
            }
            if let (Some(open_input), Some(set_thread)) =
                (a.open_input_desktop, a.set_thread_desktop)
            {
                unsafe {
                    // 与 win/input.rs 及 win/session.rs 对齐取 DESKTOP_ALL_ACCESS(0x01FF)，
                    // 避免共享 tokio 工作线程附着桌面时被 0x0181 降权导致 SendInput 失效。
                    let desktop = open_input(0, 0, 0x01FF);
                    if desktop != 0 {
                        let _ = set_thread(desktop);
                        // 线程已附着，桌面句柄可立即关闭，避免每次线程重复泄漏 HDESK。
                        if let Some(close_desktop) = a.close_desktop {
                            let _ = close_desktop(desktop);
                        }
                    } else {
                        attached.set(false);
                    }
                }
            }
        });
    }

    unsafe fn sym<T: Copy>(m: HMODULE, name: PCSTR) -> Option<T> {
        let p = GetProcAddress(m, name)?;
        Some(std::mem::transmute_copy::<_, T>(&p))
    }

    fn api() -> Option<&'static ClipApi> {
        static API: OnceLock<Option<ClipApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let user = LoadLibraryW(w!("user32.dll")).ok()?;
            let k32 = LoadLibraryW(w!("kernel32.dll")).ok()?;
            let shell = LoadLibraryW(w!("shell32.dll")).ok();
            Some(ClipApi {
                open: sym(user, s!("OpenClipboard"))?,
                close: sym(user, s!("CloseClipboard"))?,
                empty: sym(user, s!("EmptyClipboard"))?,
                get_data: sym(user, s!("GetClipboardData"))?,
                set_data: sym(user, s!("SetClipboardData"))?,
                get_seq: sym(user, s!("GetClipboardSequenceNumber")),
                register_format: sym(user, s!("RegisterClipboardFormatW")),
                global_alloc: sym(k32, s!("GlobalAlloc"))?,
                global_free: sym(k32, s!("GlobalFree"))?,
                global_lock: sym(k32, s!("GlobalLock"))?,
                global_unlock: sym(k32, s!("GlobalUnlock"))?,
                global_size: sym(k32, s!("GlobalSize")),
                close_desktop: sym(user, s!("CloseDesktop")),
                drag_query_file: shell.and_then(|m| sym(m, s!("DragQueryFileW"))),
                open_input_desktop: sym(user, s!("OpenInputDesktop")),
                set_thread_desktop: sym(user, s!("SetThreadDesktop")),
            })
        })
        .as_ref()
    }

    /// 短暂占用重试打开剪贴板（资源管理器/输入法/剪贴板历史瞬时锁定导致 OpenClipboard 偶发失败）。
    unsafe fn open_clipboard_with_retry(a: &ClipApi) -> bool {
        for attempt in 0..8 {
            if (a.open)(ptr::null_mut()) != 0 {
                return true;
            }
            if attempt < 7 {
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
        }
        false
    }

    pub fn sequence_number() -> Option<u32> {
        let a = api()?;
        a.get_seq.map(|f| unsafe { f() })
    }

    pub fn read_text() -> Result<String, String> {
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let result = (|| {
                let handle = (a.get_data)(CF_UNICODETEXT);
                if handle.is_null() {
                    return Ok(String::new());
                }
                let ptr_u16 = (a.global_lock)(handle) as *const u16;
                if ptr_u16.is_null() {
                    return Err("GlobalLock failed".into());
                }
                let mut len = 0usize;
                let max_units = super::MAX_CLIPBOARD_TEXT_BYTES / 2;
                // P1-20：GlobalSize 给出真实可读字节上界，避免畸形/竞态句柄越界读。
                let alloc_units = a
                    .global_size
                    .map(|f| (f(handle as *const core::ffi::c_void)) / 2)
                    .unwrap_or(max_units);
                let bound = max_units.min(alloc_units);
                while len < bound && *ptr_u16.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr_u16, len);
                let text = String::from_utf16_lossy(slice);
                let _ = (a.global_unlock)(handle);
                Ok(text)
            })();
            let _ = (a.close)();
            result
        }
    }

    pub fn write_text(text: &str) -> Result<(), String> {
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        wide.push(0);
        let bytes = wide.len() * 2;
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let res = (|| {
                if (a.empty)() == 0 {
                    return Err("EmptyClipboard failed".into());
                }
                let hmem = (a.global_alloc)(GMEM_MOVEABLE, bytes);
                if hmem.is_null() {
                    return Err("GlobalAlloc failed".into());
                }
                let dst = (a.global_lock)(hmem) as *mut u16;
                if dst.is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("GlobalLock failed".into());
                }
                ptr::copy_nonoverlapping(wide.as_ptr(), dst, wide.len());
                let _ = (a.global_unlock)(hmem);
                if (a.set_data)(CF_UNICODETEXT, hmem).is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("SetClipboardData failed".into());
                }
                Ok(())
            })();
            let _ = (a.close)();
            res
        }
    }

    pub fn read_image() -> Result<Option<crate::clipboard_offer::ClipboardImageData>, String> {
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let result = (|| {
                for format in [CF_DIBV5, CF_DIB] {
                    let handle = (a.get_data)(format);
                    if handle.is_null() {
                        continue;
                    }
                    let size = a
                        .global_size
                        .map(|f| f(handle as *const core::ffi::c_void))
                        .unwrap_or(0);
                    if !(40..=crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES).contains(&size) {
                        return Err("clipboard image has invalid size".into());
                    }
                    let src = (a.global_lock)(handle) as *const u8;
                    if src.is_null() {
                        return Err("GlobalLock failed".into());
                    }
                    let bytes = std::slice::from_raw_parts(src, size).to_vec();
                    let _ = (a.global_unlock)(handle);
                    let Some((width, height, _)) = super::dib_dimensions(&bytes) else {
                        return Err("clipboard image has invalid DIB header".into());
                    };
                    return Ok(Some(crate::clipboard_offer::ClipboardImageData {
                        mime: "image/bmp".into(),
                        width,
                        height,
                        data: bytes,
                    }));
                }
                Ok(None)
            })();
            let _ = (a.close)();
            result
        }
    }

    pub fn write_image(img: &crate::clipboard_offer::ClipboardImageData) -> Result<(), String> {
        let dib = match img.mime.as_str() {
            "image/bmp" | "image/dib" => img.data.clone(),
            "raw_rgba" => super::rgba_to_dib(img.width, img.height, &img.data)?,
            other => return Err(format!("unsupported image clipboard mime {other}")),
        };
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let res = (|| {
                if (a.empty)() == 0 {
                    return Err("EmptyClipboard failed".into());
                }
                let hmem = (a.global_alloc)(GMEM_MOVEABLE, dib.len());
                if hmem.is_null() {
                    return Err("GlobalAlloc failed".into());
                }
                let dst = (a.global_lock)(hmem) as *mut u8;
                if dst.is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("GlobalLock failed".into());
                }
                ptr::copy_nonoverlapping(dib.as_ptr(), dst, dib.len());
                let _ = (a.global_unlock)(hmem);
                if (a.set_data)(CF_DIB, hmem).is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("SetClipboardData(CF_DIB) failed".into());
                }
                Ok(())
            })();
            let _ = (a.close)();
            res
        }
    }

    pub fn read_files() -> Result<Vec<std::path::PathBuf>, String> {
        read_paths(false)
    }

    pub fn read_paths(include_dirs: bool) -> Result<Vec<std::path::PathBuf>, String> {
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        let Some(query) = a.drag_query_file else {
            return Ok(Vec::new());
        };
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let result = (|| {
                let hdrop = (a.get_data)(CF_HDROP);
                if hdrop.is_null() {
                    return Ok(Vec::new());
                }
                let count = query(hdrop, 0xFFFF_FFFF, ptr::null_mut(), 0) as usize;
                if count == 0 || count > 4096 {
                    return Ok(Vec::new());
                }
                let limit = count.min(super::MAX_CLIPBOARD_FILES);
                let mut paths = Vec::with_capacity(limit);
                for idx in 0..limit {
                    let needed = query(hdrop, idx as u32, ptr::null_mut(), 0) as usize;
                    if needed == 0 || needed > 32_768 {
                        continue;
                    }
                    let mut buf = vec![0u16; needed + 1];
                    let written =
                        query(hdrop, idx as u32, buf.as_mut_ptr(), buf.len() as u32) as usize;
                    if written > 0 {
                        let p = std::path::PathBuf::from(String::from_utf16_lossy(&buf[..written]));
                        if p.is_file() || (include_dirs && p.is_dir()) {
                            paths.push(p);
                        }
                    }
                }
                Ok(paths)
            })();
            let _ = (a.close)();
            result
        }
    }

    pub fn write_files(paths: &[std::path::PathBuf]) -> Result<(), String> {
        let _guard = CLIPBOARD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let a = api().ok_or_else(|| "Windows clipboard API unavailable".to_string())?;
        ensure_thread_desktop(a);
        let blob = super::build_dropfiles_blob(paths);
        unsafe {
            if !open_clipboard_with_retry(a) {
                return Err("OpenClipboard failed (clipboard busy)".into());
            }
            let res = (|| {
                if (a.empty)() == 0 {
                    return Err("EmptyClipboard failed".into());
                }
                let hmem = (a.global_alloc)(GMEM_MOVEABLE | GMEM_ZEROINIT, blob.len());
                if hmem.is_null() {
                    return Err("GlobalAlloc failed".into());
                }
                let dst = (a.global_lock)(hmem) as *mut u8;
                if dst.is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("GlobalLock failed".into());
                }
                ptr::copy_nonoverlapping(blob.as_ptr(), dst, blob.len());
                let _ = (a.global_unlock)(hmem);
                if (a.set_data)(CF_HDROP, hmem).is_null() {
                    let _ = (a.global_free)(hmem);
                    return Err("SetClipboardData(CF_HDROP) failed".into());
                }
                // 明确声明 Preferred DropEffect = DROPEFFECT_COPY(1)，避免资源管理器歧义。
                if let Some(reg_fmt) = a.register_format {
                    let fmt_name: Vec<u16> = "Preferred DropEffect\0".encode_utf16().collect();
                    let cf_drop_effect = reg_fmt(fmt_name.as_ptr());
                    if cf_drop_effect != 0 {
                        let effect_mem =
                            (a.global_alloc)(GMEM_MOVEABLE, std::mem::size_of::<u32>());
                        if !effect_mem.is_null() {
                            let ep = (a.global_lock)(effect_mem) as *mut u32;
                            if !ep.is_null() {
                                *ep = 1u32; // DROPEFFECT_COPY
                                let _ = (a.global_unlock)(effect_mem);
                                if (a.set_data)(cf_drop_effect, effect_mem).is_null() {
                                    let _ = (a.global_free)(effect_mem);
                                }
                            } else {
                                let _ = (a.global_free)(effect_mem);
                            }
                        }
                    }
                }
                Ok(())
            })();
            let _ = (a.close)();
            res
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_clip {
    use std::ffi::{c_char, c_int, c_long, c_uchar, c_uint, c_ulong, c_void};
    use std::path::PathBuf;
    use std::sync::{mpsc, Mutex, OnceLock};

    const CLIP_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(800);

    fn is_wayland() -> bool {
        std::env::var_os("WAYLAND_DISPLAY").is_some()
    }

    fn prefers_gnome_copied_files() -> bool {
        let desk = std::env::var("XDG_CURRENT_DESKTOP")
            .unwrap_or_default()
            .to_ascii_lowercase();
        ["gnome", "ubuntu", "xfce", "cinnamon", "mate", "unity"]
            .iter()
            .any(|name| desk.contains(name))
    }

    fn run_output(cmd: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        // P1-21：xclip/xsel 在剪贴板无所有者时可能永久等待，最多等 800ms 后强制结束。
        let out = super::run_process_with_timeout(cmd, args, None, CLIP_CMD_TIMEOUT, true)?;
        if out.status.success() {
            Ok(out.stdout)
        } else {
            Err(format!("{cmd} failed with status {}", out.status))
        }
    }

    fn run_stdin(cmd: &str, args: &[&str], data: &[u8]) -> Result<(), String> {
        // P1-23：写剪贴板的子进程同样必须有硬超时，避免子进程卡死拖住远端剪贴板同步。
        let out = super::run_process_with_timeout(cmd, args, Some(data), CLIP_CMD_TIMEOUT, false)?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("{cmd} failed with status {}", out.status))
        }
    }

    pub fn read_text() -> Result<String, String> {
        if is_wayland() {
            if let Ok(out) = run_output("wl-paste", &["--no-newline"]) {
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
        }
        for (cmd, args) in [
            ("xclip", &["-o", "-selection", "clipboard"][..]),
            ("xsel", &["-ob"][..]),
        ] {
            if let Ok(out) = run_output(cmd, args) {
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
        }
        if is_wayland() {
            // Wayland-only 兜底：wl-paste 已尝试过，再试 xclip/xsel 之后才报错
            if let Ok(out) = run_output("wl-paste", &[]) {
                return Ok(String::from_utf8_lossy(&out).into_owned());
            }
        }
        Err(
            "neither wl-paste (Wayland) nor xclip/xsel (X11) is available on this Linux host"
                .into(),
        )
    }

    pub fn write_text(text: &str) -> Result<(), String> {
        if is_wayland() && run_stdin("wl-copy", &[], text.as_bytes()).is_ok() {
            return Ok(());
        }
        for (cmd, args) in [
            ("xclip", &["-i", "-selection", "clipboard"][..]),
            ("xsel", &["-ib"][..]),
        ] {
            if run_stdin(cmd, args, text.as_bytes()).is_ok() {
                return Ok(());
            }
        }
        Err("neither wl-copy (Wayland) nor xclip/xsel (X11) is available on this Linux host".into())
    }

    pub fn read_paths(include_dirs: bool) -> Result<Vec<PathBuf>, String> {
        let mut candidates: Vec<(String, Vec<String>)> = Vec::new();
        if is_wayland() {
            for mime in ["text/uri-list", "x-special/gnome-copied-files"] {
                candidates.push((
                    "wl-paste".into(),
                    vec!["--type".into(), mime.into(), "--no-newline".into()],
                ));
            }
        }
        for mime in ["text/uri-list", "x-special/gnome-copied-files"] {
            candidates.push((
                "xclip".into(),
                vec![
                    "-o".into(),
                    "-selection".into(),
                    "clipboard".into(),
                    "-t".into(),
                    mime.into(),
                ],
            ));
        }
        let mut last_err = None;
        let mut any_ok = false;
        for (cmd, args) in &candidates {
            let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            match run_output(cmd, &arg_refs) {
                Ok(bytes) => {
                    any_ok = true;
                    let content = String::from_utf8_lossy(&bytes).into_owned();
                    let paths: Vec<PathBuf> = super::decode_uri_list(&content)
                        .into_iter()
                        .filter(|p| {
                            if include_dirs {
                                p.is_file() || p.is_dir()
                            } else {
                                p.is_file()
                            }
                        })
                        .collect();
                    if !paths.is_empty() {
                        return Ok(paths);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        // xsel 兜底（纯 X11 老系统）：无类型参数时返回当前剪贴板文本，解析为 uri-list 尝试
        if !is_wayland() {
            if let Ok(bytes) = run_output("xsel", &["-ob"]) {
                let content = String::from_utf8_lossy(&bytes).into_owned();
                let paths: Vec<PathBuf> = super::decode_uri_list(&content)
                    .into_iter()
                    .filter(|p| {
                        if include_dirs {
                            p.is_file() || p.is_dir()
                        } else {
                            p.is_file()
                        }
                    })
                    .collect();
                if !paths.is_empty() {
                    return Ok(paths);
                }
            }
        }
        if any_ok {
            return Ok(Vec::new());
        }
        Err(last_err.unwrap_or_else(|| "no clipboard file reader available".into()))
    }

    pub fn read_files() -> Result<Vec<PathBuf>, String> {
        read_paths(false)
    }

    // 轻量 X11 多格式 CLIPBOARD 属主线程（同时响应 TARGETS / x-special/gnome-copied-files /
    // text/uri-list / UTF8_STRING / STRING），让 GNOME Nautilus 与 Dolphin/Thunar/Chrome 都能
    // 正常右键粘贴与 Ctrl+V 粘贴文件与文件夹。
    #[derive(Clone)]
    struct X11ClipPayload {
        uri_list_crlf: Vec<u8>,
        gnome_copied: Vec<u8>,
        plain_text: Vec<u8>,
    }

    struct X11OwnerCmd {
        payload: X11ClipPayload,
        ack: mpsc::SyncSender<Result<(), String>>,
    }

    struct X11OwnerHandle {
        tx: mpsc::Sender<X11OwnerCmd>,
        wake_fd: c_int,
    }

    static X11_OWNER: OnceLock<Mutex<Option<X11OwnerHandle>>> = OnceLock::new();

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XSelectionRequestEvent {
        typ: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut c_void,
        owner: c_ulong,
        requestor: c_ulong,
        selection: c_ulong,
        target: c_ulong,
        property: c_ulong,
        time: c_ulong,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XSelectionEvent {
        typ: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut c_void,
        requestor: c_ulong,
        selection: c_ulong,
        target: c_ulong,
        property: c_ulong,
        time: c_ulong,
    }

    #[repr(C)]
    union XEvent {
        typ: c_int,
        xselectionrequest: XSelectionRequestEvent,
        xselection: XSelectionEvent,
        pad: [c_long; 24],
    }

    const SELECTION_CLEAR: c_int = 29;
    const SELECTION_REQUEST: c_int = 30;
    const SELECTION_NOTIFY: c_int = 31;
    const PROP_MODE_REPLACE: c_int = 0;
    const XA_ATOM: c_ulong = 4;
    const XA_STRING: c_ulong = 31;

    type XOpenDisplayFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type XCloseDisplayFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type XDefaultRootWindowFn = unsafe extern "C" fn(*mut c_void) -> c_ulong;
    type XCreateSimpleWindowFn = unsafe extern "C" fn(
        *mut c_void,
        c_ulong,
        c_int,
        c_int,
        c_uint,
        c_uint,
        c_uint,
        c_ulong,
        c_ulong,
    ) -> c_ulong;
    type XInternAtomFn = unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_ulong;
    type XSetSelectionOwnerFn =
        unsafe extern "C" fn(*mut c_void, c_ulong, c_ulong, c_ulong) -> c_int;
    type XGetSelectionOwnerFn = unsafe extern "C" fn(*mut c_void, c_ulong) -> c_ulong;
    type XConnectionNumberFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type XPendingFn = unsafe extern "C" fn(*mut c_void) -> c_int;
    type XNextEventFn = unsafe extern "C" fn(*mut c_void, *mut XEvent) -> c_int;
    type XChangePropertyFn = unsafe extern "C" fn(
        *mut c_void,
        c_ulong,
        c_ulong,
        c_ulong,
        c_int,
        c_int,
        *const c_uchar,
        c_int,
    ) -> c_int;
    type XSendEventFn =
        unsafe extern "C" fn(*mut c_void, c_ulong, c_int, c_long, *mut XEvent) -> c_int;
    type XFlushFn = unsafe extern "C" fn(*mut c_void) -> c_int;

    struct X11ClipApi {
        open_display: XOpenDisplayFn,
        close_display: XCloseDisplayFn,
        default_root_window: XDefaultRootWindowFn,
        create_simple_window: XCreateSimpleWindowFn,
        intern_atom: XInternAtomFn,
        set_selection_owner: XSetSelectionOwnerFn,
        get_selection_owner: XGetSelectionOwnerFn,
        connection_number: XConnectionNumberFn,
        pending: XPendingFn,
        next_event: XNextEventFn,
        change_property: XChangePropertyFn,
        send_event: XSendEventFn,
        flush: XFlushFn,
    }

    unsafe fn dl_sym<T: Copy>(lib: *mut c_void, name: &[u8]) -> Option<T> {
        let p = libc::dlsym(lib, name.as_ptr() as *const c_char);
        if p.is_null() {
            return None;
        }
        Some(std::mem::transmute_copy::<_, T>(&p))
    }

    fn load_x11_clip_api() -> Option<&'static X11ClipApi> {
        static API: OnceLock<Option<X11ClipApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let lib = libc::dlopen(c"libX11.so.6".as_ptr(), libc::RTLD_NOW);
            if lib.is_null() {
                return None;
            }
            Some(X11ClipApi {
                open_display: dl_sym(lib, b"XOpenDisplay\0")?,
                close_display: dl_sym(lib, b"XCloseDisplay\0")?,
                default_root_window: dl_sym(lib, b"XDefaultRootWindow\0")?,
                create_simple_window: dl_sym(lib, b"XCreateSimpleWindow\0")?,
                intern_atom: dl_sym(lib, b"XInternAtom\0")?,
                set_selection_owner: dl_sym(lib, b"XSetSelectionOwner\0")?,
                get_selection_owner: dl_sym(lib, b"XGetSelectionOwner\0")?,
                connection_number: dl_sym(lib, b"XConnectionNumber\0")?,
                pending: dl_sym(lib, b"XPending\0")?,
                next_event: dl_sym(lib, b"XNextEvent\0")?,
                change_property: dl_sym(lib, b"XChangeProperty\0")?,
                send_event: dl_sym(lib, b"XSendEvent\0")?,
                flush: dl_sym(lib, b"XFlush\0")?,
            })
        })
        .as_ref()
    }

    fn spawn_x11_owner() -> Result<X11OwnerHandle, String> {
        let api = load_x11_clip_api().ok_or_else(|| "libX11.so.6 unavailable".to_string())?;
        let mut fds = [0 as c_int; 2];
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err("pipe() failed for X11 clipboard owner".into());
        }
        let read_fd = fds[0];
        let write_fd = fds[1];
        let (tx, rx) = mpsc::channel::<X11OwnerCmd>();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);

        std::thread::Builder::new()
            .name("mrd-x11-clip".into())
            .spawn(move || unsafe {
                let dpy = (api.open_display)(std::ptr::null());
                if dpy.is_null() {
                    libc::close(read_fd);
                    let _ = init_tx.send(Err("XOpenDisplay failed".into()));
                    return;
                }
                let root = (api.default_root_window)(dpy);
                let win = (api.create_simple_window)(dpy, root, 0, 0, 1, 1, 0, 0, 0);
                let clip_atom = (api.intern_atom)(dpy, c"CLIPBOARD".as_ptr(), 0);
                let targets_atom = (api.intern_atom)(dpy, c"TARGETS".as_ptr(), 0);
                let uri_list_atom = (api.intern_atom)(dpy, c"text/uri-list".as_ptr(), 0);
                let gnome_atom =
                    (api.intern_atom)(dpy, c"x-special/gnome-copied-files".as_ptr(), 0);
                let utf8_atom = (api.intern_atom)(dpy, c"UTF8_STRING".as_ptr(), 0);
                let x11_fd = (api.connection_number)(dpy);
                let _ = init_tx.send(Ok(()));

                let mut active: Option<X11ClipPayload> = None;
                let mut pfds = [
                    libc::pollfd {
                        fd: x11_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: read_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];

                loop {
                    while (api.pending)(dpy) > 0 {
                        let mut ev: XEvent = std::mem::zeroed();
                        (api.next_event)(dpy, &mut ev);
                        match ev.typ {
                            SELECTION_CLEAR => {
                                active = None;
                            }
                            SELECTION_REQUEST => {
                                let req = ev.xselectionrequest;
                                let mut prop = if req.property == 0 {
                                    req.target
                                } else {
                                    req.property
                                };
                                let mut handled = false;
                                if let Some(ref payload) = active {
                                    if req.selection == clip_atom {
                                        if req.target == targets_atom {
                                            let atoms: [c_ulong; 5] = [
                                                targets_atom,
                                                gnome_atom,
                                                uri_list_atom,
                                                utf8_atom,
                                                XA_STRING,
                                            ];
                                            (api.change_property)(
                                                dpy,
                                                req.requestor,
                                                prop,
                                                XA_ATOM,
                                                32,
                                                PROP_MODE_REPLACE,
                                                atoms.as_ptr() as *const c_uchar,
                                                atoms.len() as c_int,
                                            );
                                            handled = true;
                                        } else if req.target == gnome_atom {
                                            (api.change_property)(
                                                dpy,
                                                req.requestor,
                                                prop,
                                                gnome_atom,
                                                8,
                                                PROP_MODE_REPLACE,
                                                payload.gnome_copied.as_ptr(),
                                                payload.gnome_copied.len() as c_int,
                                            );
                                            handled = true;
                                        } else if req.target == uri_list_atom {
                                            (api.change_property)(
                                                dpy,
                                                req.requestor,
                                                prop,
                                                uri_list_atom,
                                                8,
                                                PROP_MODE_REPLACE,
                                                payload.uri_list_crlf.as_ptr(),
                                                payload.uri_list_crlf.len() as c_int,
                                            );
                                            handled = true;
                                        } else if req.target == utf8_atom {
                                            (api.change_property)(
                                                dpy,
                                                req.requestor,
                                                prop,
                                                utf8_atom,
                                                8,
                                                PROP_MODE_REPLACE,
                                                payload.plain_text.as_ptr(),
                                                payload.plain_text.len() as c_int,
                                            );
                                            handled = true;
                                        } else if req.target == XA_STRING {
                                            (api.change_property)(
                                                dpy,
                                                req.requestor,
                                                prop,
                                                XA_STRING,
                                                8,
                                                PROP_MODE_REPLACE,
                                                payload.plain_text.as_ptr(),
                                                payload.plain_text.len() as c_int,
                                            );
                                            handled = true;
                                        }
                                    }
                                }
                                if !handled {
                                    prop = 0;
                                }
                                let mut reply = XEvent {
                                    xselection: XSelectionEvent {
                                        typ: SELECTION_NOTIFY,
                                        serial: 0,
                                        send_event: 1,
                                        display: dpy,
                                        requestor: req.requestor,
                                        selection: req.selection,
                                        target: req.target,
                                        property: prop,
                                        time: req.time,
                                    },
                                };
                                (api.send_event)(dpy, req.requestor, 0, 0, &mut reply);
                                (api.flush)(dpy);
                            }
                            _ => {}
                        }
                    }

                    let rc = libc::poll(pfds.as_mut_ptr(), 2, -1);
                    if rc < 0 {
                        continue;
                    }
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        let mut drain = [0u8; 64];
                        let _ = libc::read(read_fd, drain.as_mut_ptr() as *mut c_void, drain.len());
                        while let Ok(cmd) = rx.try_recv() {
                            active = Some(cmd.payload);
                            (api.set_selection_owner)(dpy, clip_atom, win, 0);
                            (api.flush)(dpy);
                            let owned = (api.get_selection_owner)(dpy, clip_atom) == win;
                            let res = if owned {
                                Ok(())
                            } else {
                                Err("XSetSelectionOwner failed to acquire CLIPBOARD".into())
                            };
                            let _ = cmd.ack.send(res);
                        }
                    }
                    if (pfds[1].revents & libc::POLLHUP) != 0 {
                        break;
                    }
                }
                libc::close(read_fd);
                (api.close_display)(dpy);
            })
            .map_err(|e| {
                unsafe {
                    libc::close(read_fd);
                    libc::close(write_fd);
                }
                format!("spawn X11 clipboard thread failed: {e}")
            })?;

        match init_rx.recv_timeout(std::time::Duration::from_secs(2)) {
            Ok(Ok(())) => Ok(X11OwnerHandle {
                tx,
                wake_fd: write_fd,
            }),
            Ok(Err(e)) => {
                unsafe {
                    libc::close(write_fd);
                }
                Err(e)
            }
            Err(_) => {
                unsafe {
                    libc::close(write_fd);
                }
                Err("X11 clipboard owner init timed out".into())
            }
        }
    }

    fn write_files_x11_owner(paths: &[PathBuf]) -> Result<(), String> {
        let uri_list = super::encode_uri_list(paths);
        if uri_list.is_empty() {
            return Err("no encodable file paths for clipboard".into());
        }
        let uri_list_crlf = uri_list.replace('\n', "\r\n").into_bytes();
        let gnome_copied = super::encode_gnome_copied_files(paths).into_bytes();
        let plain_text = paths
            .iter()
            .filter_map(|p| p.to_str())
            .collect::<Vec<_>>()
            .join("\n")
            .into_bytes();
        let payload = X11ClipPayload {
            uri_list_crlf,
            gnome_copied,
            plain_text,
        };
        let slot = X11_OWNER.get_or_init(|| Mutex::new(None));
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(spawn_x11_owner()?);
        }
        let handle = guard.as_ref().unwrap();
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        if handle
            .tx
            .send(X11OwnerCmd {
                payload,
                ack: ack_tx,
            })
            .is_err()
        {
            *guard = Some(spawn_x11_owner()?);
            let handle = guard.as_ref().unwrap();
            let (ack_tx2, ack_rx2) = mpsc::sync_channel(1);
            handle
                .tx
                .send(X11OwnerCmd {
                    payload: X11ClipPayload {
                        uri_list_crlf: super::encode_uri_list(paths)
                            .replace('\n', "\r\n")
                            .into_bytes(),
                        gnome_copied: super::encode_gnome_copied_files(paths).into_bytes(),
                        plain_text: paths
                            .iter()
                            .filter_map(|p| p.to_str())
                            .collect::<Vec<_>>()
                            .join("\n")
                            .into_bytes(),
                    },
                    ack: ack_tx2,
                })
                .map_err(|_| "X11 clipboard owner channel closed".to_string())?;
            let b = [1u8; 1];
            unsafe {
                let _ = libc::write(handle.wake_fd, b.as_ptr() as *const c_void, 1);
            }
            return ack_rx2
                .recv_timeout(std::time::Duration::from_secs(2))
                .map_err(|_| "X11 clipboard owner ack timeout".to_string())?;
        }
        let b = [1u8; 1];
        unsafe {
            let _ = libc::write(handle.wake_fd, b.as_ptr() as *const c_void, 1);
        }
        ack_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .map_err(|_| "X11 clipboard owner ack timeout".to_string())?
    }

    pub fn write_files(paths: &[PathBuf]) -> Result<(), String> {
        let uri_list = super::encode_uri_list(paths);
        if uri_list.is_empty() {
            return Err("no encodable file paths for clipboard".into());
        }
        let gnome_copied = super::encode_gnome_copied_files(paths);
        let targets: &[(&str, &[u8])] = if prefers_gnome_copied_files() && !gnome_copied.is_empty()
        {
            &[
                ("x-special/gnome-copied-files", gnome_copied.as_bytes()),
                ("text/uri-list", uri_list.as_bytes()),
            ]
        } else {
            &[
                ("text/uri-list", uri_list.as_bytes()),
                ("x-special/gnome-copied-files", gnome_copied.as_bytes()),
            ]
        };
        if !is_wayland() {
            if let Ok(()) = write_files_x11_owner(paths) {
                return Ok(());
            }
        } else {
            for (mime, data) in targets {
                if !data.is_empty() && run_stdin("wl-copy", &["--type", mime], data).is_ok() {
                    return Ok(());
                }
            }
        }
        for (mime, data) in targets {
            if data.is_empty() {
                continue;
            }
            if run_stdin(
                "xclip",
                &["-i", "-selection", "clipboard", "-t", mime],
                data,
            )
            .is_ok()
            {
                return Ok(());
            }
        }
        if run_stdin("xsel", &["-ib"], uri_list.as_bytes()).is_ok() {
            return Ok(());
        }
        Err("neither wl-copy (Wayland) nor xclip/xsel (X11) is available on this Linux host".into())
    }
}

#[cfg(target_os = "macos")]
mod macos_clip {
    use std::ffi::{c_char, c_int, c_void, CString};
    use std::path::PathBuf;

    const CLIP_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1500);

    unsafe extern "C" {
        fn mrd_macos_pasteboard_read_paths(
            include_dirs: c_int,
            out_buf: *mut c_char,
            cap: usize,
            out_len: *mut usize,
        ) -> c_int;
        fn mrd_macos_pasteboard_write_paths(paths: *const *const c_char, count: usize) -> c_int;
        fn mrd_macos_pasteboard_read_png(
            out_data: *mut *mut u8,
            out_len: *mut usize,
            out_w: *mut u32,
            out_h: *mut u32,
        ) -> c_int;
        fn mrd_macos_pasteboard_write_png(data: *const u8, len: usize) -> c_int;
        fn mrd_macos_free_buf(ptr: *mut c_void);
    }

    fn run_clip(
        program: &str,
        args: &[&str],
        stdin_data: Option<&[u8]>,
    ) -> Result<super::SubprocessOutput, String> {
        super::run_process_with_timeout(program, args, stdin_data, CLIP_CMD_TIMEOUT, true)
    }

    pub fn read_text() -> Result<String, String> {
        // 优先 pbpaste（系统自带）；失败回退 osascript 的 NSString 通用剪贴板读取
        if let Ok(o) = run_clip("pbpaste", &[], None) {
            if o.status.success() {
                return Ok(String::from_utf8_lossy(&o.stdout).into_owned());
            }
        }
        // P1-22：不得用 `set the clipboard` 改写用户剪贴板，只读取文本类型。
        let script = "use scripting additions\ntry\n  return (the clipboard as text)\non error\n  return \"\"\nend try";
        let out = run_clip("osascript", &["-e", script], None)
            .map_err(|e| format!("osascript unavailable: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout)
                .trim_end_matches('\n')
                .to_string())
        } else {
            Err("pbpaste/osascript failed to read macOS clipboard text".into())
        }
    }

    pub fn write_text(text: &str) -> Result<(), String> {
        let out = run_clip("pbcopy", &[], Some(text.as_bytes()))
            .map_err(|e| format!("pbcopy failed: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!("pbcopy failed with status {}", out.status))
        }
    }

    /// 优先通过 NSPasteboard 原生 C-ABI 读取文件/文件夹路径（无 osascript 延迟，支持目录）。
    pub fn read_paths(include_dirs: bool) -> Result<Vec<PathBuf>, String> {
        let mut buf = vec![0u8; 256 * 1024];
        let mut out_len = 0usize;
        let rc = unsafe {
            mrd_macos_pasteboard_read_paths(
                i32::from(include_dirs),
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut out_len,
            )
        };
        if rc >= 0 {
            let text = String::from_utf8_lossy(&buf[..out_len.min(buf.len())]);
            let mut paths = Vec::new();
            for line in text.lines() {
                let p = line.trim();
                if p.is_empty() {
                    continue;
                }
                let pb = PathBuf::from(p);
                if include_dirs {
                    if pb.exists() {
                        paths.push(pb);
                    }
                } else if pb.is_file() {
                    paths.push(pb);
                }
                if paths.len() >= super::MAX_CLIPBOARD_FILES {
                    break;
                }
            }
            return Ok(paths);
        }
        // Fallback: osascript (files only).
        let script = r#"use scripting additions
set resultText to ""
try
  set itemsList to (the clipboard as list)
  set n to count of itemsList
  if n > 32 then set n to 32
  repeat with i from 1 to n
    try
      set oneFile to item i of itemsList
      set resultText to resultText & (POSIX path of oneFile) & linefeed
    end try
  end repeat
end try
return resultText"#;
        let out = run_clip("osascript", &["-e", script], None)
            .map_err(|e| format!("osascript unavailable: {e}"))?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut paths = Vec::new();
        for line in text.lines() {
            let p = line.trim();
            if p.is_empty() {
                continue;
            }
            let pb = PathBuf::from(p);
            if pb.is_file() {
                paths.push(pb);
                if paths.len() >= super::MAX_CLIPBOARD_FILES {
                    break;
                }
            }
        }
        Ok(paths)
    }

    pub fn read_files() -> Result<Vec<PathBuf>, String> {
        read_paths(false)
    }

    pub fn write_files(paths: &[PathBuf]) -> Result<(), String> {
        let mut cstrings = Vec::with_capacity(paths.len());
        for p in paths {
            let Some(s) = p.to_str() else { continue };
            if s.contains('\n') || s.contains('\r') || s.contains('\0') {
                continue;
            }
            if let Ok(cs) = CString::new(s) {
                cstrings.push(cs);
            }
        }
        if cstrings.is_empty() {
            return Err("no encodable file paths for clipboard".into());
        }
        let ptrs: Vec<*const c_char> = cstrings.iter().map(|s| s.as_ptr()).collect();
        let rc = unsafe { mrd_macos_pasteboard_write_paths(ptrs.as_ptr(), ptrs.len()) };
        if rc == 0 {
            return Ok(());
        }
        // Fallback: osascript
        let script = r#"use scripting additions
on run argv
  set itemsList to {}
  repeat with p in argv
    set end of itemsList to POSIX file (contents of p)
  end repeat
  set the clipboard to itemsList
  return "ok"
end run"#;
        let valid_paths: Vec<&str> = cstrings.iter().filter_map(|s| s.to_str().ok()).collect();
        let mut args: Vec<&str> = vec!["-e", script];
        args.extend(valid_paths);
        let out = run_clip("osascript", &args, None)
            .map_err(|e| format!("osascript unavailable: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "failed to write macOS file clipboard: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    pub fn read_image() -> Result<Option<crate::clipboard_offer::ClipboardImageData>, String> {
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len = 0usize;
        let mut w = 0u32;
        let mut h = 0u32;
        let rc = unsafe { mrd_macos_pasteboard_read_png(&mut ptr, &mut len, &mut w, &mut h) };
        if rc <= 0 || ptr.is_null() || len == 0 {
            return Ok(None);
        }
        let data = unsafe { std::slice::from_raw_parts(ptr, len).to_vec() };
        unsafe { mrd_macos_free_buf(ptr as *mut c_void) };
        if data.len() > crate::clipboard_offer::MAX_CLIPBOARD_IMAGE_BYTES {
            return Ok(None);
        }
        Ok(Some(crate::clipboard_offer::ClipboardImageData {
            mime: "image/png".into(),
            width: w,
            height: h,
            data,
        }))
    }

    pub fn write_image(img: &crate::clipboard_offer::ClipboardImageData) -> Result<(), String> {
        let png_bytes = match img.mime.as_str() {
            "image/png" => img.data.clone(),
            "raw_rgba" => super::rgba_to_png(img.width, img.height, &img.data)?,
            "image/bmp" | "image/dib" => {
                let (w, h, rgba) = super::dib_to_rgba(&img.data)?;
                super::rgba_to_png(w, h, &rgba)?
            }
            other => return Err(format!("unsupported macOS clipboard image mime: {other}")),
        };
        let rc = unsafe { mrd_macos_pasteboard_write_png(png_bytes.as_ptr(), png_bytes.len()) };
        if rc == 0 {
            Ok(())
        } else {
            Err("failed to write PNG image to macOS pasteboard".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduper_prevents_echo_loop_and_enforces_size_limit() {
        let mut d = ClipboardDeduper::new();
        let h1 = d.check_and_mark("hello MobiHop").unwrap().expect("new");
        assert_eq!(d.check_and_mark("hello MobiHop").unwrap(), None);

        // 模拟远端写入后标记摘要，不应再次回传
        let h2 = text_sha256("from remote");
        d.mark_remote(h2);
        assert_eq!(d.check_and_mark("from remote").unwrap(), None);
        assert_ne!(h1, text_sha256("from remote"));

        let huge = "a".repeat(MAX_CLIPBOARD_TEXT_BYTES + 1);
        assert!(d.check_and_mark(&huge).is_err());
    }

    #[test]
    fn dropfiles_blob_has_valid_header_and_double_nul_utf16() {
        let paths = vec![
            std::path::PathBuf::from(r"C:\Temp\a.txt"),
            std::path::PathBuf::from(r"C:\Temp\中文.png"),
        ];
        let blob = build_dropfiles_blob(&paths);
        assert!(blob.len() > 20);
        // pFiles = 20, fWide = 1
        assert_eq!(u32::from_le_bytes(blob[0..4].try_into().unwrap()), 20);
        assert_eq!(i32::from_le_bytes(blob[16..20].try_into().unwrap()), 1);
        // 结尾为两个 UTF-16 NUL（4 个 0 字节）
        assert_eq!(&blob[blob.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn rgba_to_png_and_dib_to_rgba_roundtrip_pixel_values() {
        // 2x2 RGBA image: red, green, blue, white
        let rgba: Vec<u8> = vec![
            255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255,
        ];
        let dib = rgba_to_dib(2, 2, &rgba).expect("rgba_to_dib");
        let (w, h, back) = dib_to_rgba(&dib).expect("dib_to_rgba");
        assert_eq!((w, h), (2, 2));
        assert_eq!(back, rgba);

        let png = rgba_to_png(2, 2, &rgba).expect("rgba_to_png");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert!(png.windows(4).any(|w| w == b"IEND"));
    }

    #[test]
    fn uri_list_roundtrip_percent_encodes_spaces_and_non_ascii() {
        let paths = vec![
            std::path::PathBuf::from("/tmp/hello world.txt"),
            std::path::PathBuf::from("/tmp/中文 文件.png"),
        ];
        let encoded = encode_uri_list(&paths);
        assert!(encoded.starts_with("file:///tmp/hello%20world.txt\n"));
        assert!(encoded.contains("file:///tmp/%E4%B8%AD%E6%96%87"));
        let decoded = decode_uri_list(&encoded);
        assert_eq!(decoded, paths);
    }

    #[test]
    fn gnome_copied_files_roundtrip_with_spaces_and_non_ascii() {
        let paths = vec![
            std::path::PathBuf::from("/tmp/hello world.txt"),
            std::path::PathBuf::from("/tmp/中文 文件夹"),
        ];
        let encoded = encode_gnome_copied_files(&paths);
        assert!(encoded.starts_with("copy\nfile:///tmp/hello%20world.txt\n"));
        assert!(!encoded.ends_with('\n'));
        assert_eq!(decode_uri_list(&encoded), paths);
        assert_eq!(encode_gnome_copied_files(&[]), "");
    }

    #[test]
    fn uri_list_decode_skips_comments_and_remote_hosts() {
        let content = "# comment\nfile:///tmp/a.txt\nfile://nas/share/b.bin\nfile://localhost/tmp/local.txt\nhttp://example.com/x\n\nfile:///tmp/%E4%B8%AD%E6%96%87.txt\n";
        let decoded = decode_uri_list(content);
        assert_eq!(
            decoded,
            vec![
                std::path::PathBuf::from("/tmp/a.txt"),
                std::path::PathBuf::from("/tmp/local.txt"),
                std::path::PathBuf::from("/tmp/中文.txt"),
            ]
        );
    }

    #[test]
    fn run_process_with_timeout_kills_hanging_child() {
        #[cfg(windows)]
        let (program, args) = ("cmd", vec!["/C", "ping -n 6 127.0.0.1 > nul"]);
        #[cfg(not(windows))]
        let (program, args) = ("sh", vec!["-c", "sleep 5"]);
        let started = std::time::Instant::now();
        let res = run_process_with_timeout(
            program,
            &args,
            None,
            std::time::Duration::from_millis(150),
            true,
        );
        let err = res.unwrap_err();
        assert!(err.contains("timed out"), "{err}");
        assert!(started.elapsed() < std::time::Duration::from_secs(3));
    }

    #[test]
    fn run_process_with_timeout_captures_stdout_and_status() {
        #[cfg(windows)]
        let (program, args) = ("cmd", vec!["/C", "echo hello"]);
        #[cfg(not(windows))]
        let (program, args) = ("sh", vec!["-c", "printf hello"]);
        let out = run_process_with_timeout(
            program,
            &args,
            None,
            std::time::Duration::from_secs(3),
            true,
        )
        .unwrap();
        assert!(out.status.success());
        assert!(String::from_utf8_lossy(&out.stdout).contains("hello"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires an X11/Wayland desktop session and xclip/xsel/wl-copy"]
    fn linux_system_clipboard_text_and_files_roundtrip() {
        let token = format!("mobihop-linux-clip-{}", std::process::id());
        write_system_text(&token).expect("write_system_text");
        assert_eq!(read_system_text().expect("read_system_text"), token);

        let dir = std::env::temp_dir().join(format!("mobihop-clip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("clipboard.txt");
        let file2 = dir.join("clipboard-2.txt");
        std::fs::write(&file, b"mobi").unwrap();
        std::fs::write(&file2, b"hop").unwrap();
        write_system_files(&[file.clone(), file2.clone()]).expect("write_system_files");
        let got = read_system_files().expect("read_system_files");
        assert!(
            got.iter().any(|p| p.file_name() == file.file_name())
                && got.iter().any(|p| p.file_name() == file2.file_name()),
            "got={got:?}"
        );
        write_system_files(std::slice::from_ref(&file)).expect("write_system_files single");
        let got = read_system_files().expect("read_system_files single");
        assert!(
            got.iter().any(|p| p.file_name() == file.file_name()),
            "got={got:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires a macOS GUI pasteboard session"]
    fn macos_system_clipboard_text_and_files_roundtrip() {
        let token = format!("mobihop-macos-clip-{}", std::process::id());
        write_system_text(&token).expect("write_system_text");
        assert_eq!(read_system_text().expect("read_system_text"), token);

        let dir = std::env::temp_dir().join(format!("mobihop-clip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("clipboard.txt");
        let file2 = dir.join("clipboard-2.txt");
        std::fs::write(&file, b"mobi").unwrap();
        std::fs::write(&file2, b"hop").unwrap();
        write_system_files(&[file.clone(), file2.clone()]).expect("write_system_files");
        let got = read_system_files().expect("read_system_files");
        assert!(
            got.iter().any(|p| p.file_name() == file.file_name())
                && got.iter().any(|p| p.file_name() == file2.file_name()),
            "got={got:?}"
        );
        write_system_files(std::slice::from_ref(&file)).expect("write_system_files single");
        let got = read_system_files().expect("read_system_files single");
        assert!(
            got.iter().any(|p| p.file_name() == file.file_name()),
            "got={got:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
