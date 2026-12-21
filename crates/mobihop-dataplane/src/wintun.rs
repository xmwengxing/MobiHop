//! Windows Wintun：安装版加载随包 DLL，节点启动不下载（ADR-0021）。
//!
//! 流程：候选路径探测（exe 目录 / 当前目录 / data_dir）→ **规范化为绝对路径 →
//! 只读共享句柄锁定 → 对实际加载的文件核验 SHA256 → 按绝对路径预加载**（
//! `LoadLibraryW`）。便携版仅在显式执行 `mobihop fetch-wintun` 时下载。
//!
//! ISS-P1-11：此前把 data_dir 前置进进程 `PATH` 环境变量 —— 在 Tokio 多线程运行时
//! 已启动后修改全局环境变量，与任何线程的 `env::var` 读取存在并发竞争。
//! 改为预加载后不再触碰 `PATH`：模块名 `wintun.dll` 一旦已加载，后续 tappers 的
//! `LoadLibraryA("wintun.dll")` 会直接命中已加载模块（按模块名匹配），不再做
//! 搜索路径探测。离线环境可手动放置 DLL（报错信息含官方 URL 与期望哈希）。
//! 绝不编译 GPLv2 源码。
//!
//! 「校验的就是加载的」：加载前先 `canonicalize` 成绝对路径，再以
//! 只读共享句柄锁定（校验与加载期间其它进程不能写/替换/删除该文件），哈希从
//! 锁定句柄流式计算。重复调用 [`ensure`] 时先用 `GetModuleHandleW` 探测模块
//! 是否已加载，已加载则不再 `LoadLibraryW`（不累积 DLL 引用计数）。

use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use crate::error::DataPlaneError;

/// 按绝对路径预加载 DLL（Windows）。
///
/// # SAFETY
///
/// `path_wide` 必须是 NUL 结尾的 UTF-16 缓冲区。`LoadLibraryW` 会执行 DLL 的
/// `DllMain`，本函数仅在**已通过 SHA256 校验**的官方 wintun.dll 上调用
/// （见 [`ensure`] 的校验流程）；调用方在节点启动早期、TUN 创建之前使用。
/// 返回的 `HMODULE` 有意不释放（与 tappers 的进程级 `WINTUN_API` 生命周期一致），
/// 进程退出时由系统回收。
#[cfg(windows)]
fn preload_library(path_wide: &[u16]) -> Result<(), DataPlaneError> {
    extern "system" {
        fn LoadLibraryW(lpfilename: *const u16) -> *mut std::ffi::c_void;
    }
    // SAFETY：见函数级文档（NUL 结尾 UTF-16，已哈希校验的官方 DLL）。
    let module = unsafe { LoadLibraryW(path_wide.as_ptr()) };
    if module.is_null() {
        let err = std::io::Error::last_os_error();
        return Err(DataPlaneError::Wintun(format!(
            "预加载 wintun.dll 失败: {err}"
        )));
    }
    Ok(())
}

/// 把路径转成 NUL 结尾的 UTF-16 缓冲区。
#[cfg(windows)]
fn to_wide_null_terminated(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct WintunPin {
    version: String,
    archive_url: String,
    archive_sha256: String,
    dll_entry: String,
    dll_sha256: String,
}

fn pin() -> &'static WintunPin {
    static PIN: OnceLock<WintunPin> = OnceLock::new();
    PIN.get_or_init(|| {
        serde_json::from_str(include_str!("../../../packaging/windows/wintun-amd64.json"))
            .expect("valid Wintun packaging metadata")
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn tool(program: &str, args: &[&OsStr]) -> Result<Vec<u8>, DataPlaneError> {
    let system_dir = env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| DataPlaneError::Wintun("无法定位 Windows 系统目录".into()))?;
    let output = Command::new(system_dir.join("System32").join(program))
        .args(args)
        .output()
        .map_err(|e| DataPlaneError::Wintun(format!("{program} spawn: {e}")))?;
    if !output.status.success() {
        return Err(DataPlaneError::Wintun(format!(
            "{program} {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(output.stdout)
}

fn manual_hint(data_dir: &Path) -> String {
    format!(
        "安装版请用离线安装包修复；便携版可从 {} 解出 {}（SHA256 {}），放到可执行文件目录或 {} 后重试。节点启动不会自动下载。",
        pin().archive_url,
        pin().dll_entry,
        pin().dll_sha256,
        data_dir.display()
    )
}

/// 以只读共享方式打开文件句柄（Windows）：本句柄存活期间，其它进程不能打开
/// 该文件写入、重命名或删除 —— 用于固定「校验的就是接下来加载的同一文件」。
/// 返回的 [`std::fs::File`] 接管句柄（Drop 时 `CloseHandle`）。
fn open_share_read(path: &Path) -> Result<fs::File, DataPlaneError> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| DataPlaneError::Wintun(format!("无法以只读句柄打开 {}: {e}", path.display())))
}

/// 探测模块 `wintun.dll` 是否已在进程中加载（只查表，不加载、不改引用计数）。
fn module_already_loaded() -> bool {
    extern "system" {
        fn GetModuleHandleW(lpmodulename: *const u16) -> *mut std::ffi::c_void;
    }
    let name = to_wide_null_terminated(Path::new("wintun.dll"));
    // SAFETY：输入为 NUL 结尾 UTF-16；GetModuleHandleW 仅检索已加载模块表，
    // 不执行任何代码、不增加引用计数。
    !unsafe { GetModuleHandleW(name.as_ptr()) }.is_null()
}

/// 对**实际将被加载**的文件核验 SHA256：先规范化为绝对路径（候选路径与
/// data_dir 都可能是相对路径，符号链接也一并解析），再以只读共享句柄锁定，
/// 哈希从锁定句柄流式计算 —— 核验的就是接下来 `LoadLibraryW` 的同一文件。
/// 返回（绝对路径，锁句柄）；调用方必须在预加载完成前持有句柄。
fn verified_absolute_candidate(candidate: &Path) -> Result<(PathBuf, fs::File), DataPlaneError> {
    let absolute = fs::canonicalize(candidate).map_err(|e| {
        DataPlaneError::Wintun(format!(
            "规范化 wintun.dll 路径失败 ({}): {e}。{}",
            candidate.display(),
            manual_hint(candidate.parent().unwrap_or(candidate))
        ))
    })?;
    let mut locked = open_share_read(&absolute)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut locked, &mut hasher).map_err(|e| {
        DataPlaneError::Wintun(format!(
            "读取 wintun.dll 失败 ({}): {e}。{}",
            absolute.display(),
            manual_hint(absolute.parent().unwrap_or(&absolute))
        ))
    })?;
    let expected = &pin().dll_sha256;
    if format!("{:x}", hasher.finalize()) != *expected {
        return Err(DataPlaneError::Wintun(format!(
            "wintun.dll SHA256 校验失败（期望 {expected}，实际文件 {}）。{}",
            absolute.display(),
            manual_hint(absolute.parent().unwrap_or(&absolute))
        )));
    }
    Ok((absolute, locked))
}

/// 本进程已校验并预加载的 wintun.dll 绝对路径。
///
/// 进程级而非实例级：多网络实例共用同一份 DLL；第二个实例的 data_dir 里通常
/// 没有 DLL，若每个实例都重新探测会误报「未找到 wintun.dll」。
static LOADED: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// 本进程已经加载的 wintun.dll 路径（未加载为 `None`）。
pub fn loaded_path() -> Option<PathBuf> {
    LOADED.lock().ok().and_then(|path| path.clone())
}

/// 同名模块不代表它是前一次校验并加载的副本。只复用本进程在此登记的路径。
fn preload_checked(absolute: &Path) -> Result<(), DataPlaneError> {
    let mut loaded = LOADED
        .lock()
        .map_err(|_| DataPlaneError::Wintun("预加载状态不可用".into()))?;
    if let Some(previous) = loaded.as_deref() {
        return if previous == absolute {
            Ok(())
        } else {
            Err(DataPlaneError::Wintun(
                "已从不同路径加载 wintun.dll，拒绝更换".into(),
            ))
        };
    }
    if module_already_loaded() {
        return Err(DataPlaneError::Wintun(
            "发现并非由本引导流程加载的同名模块，拒绝复用".into(),
        ));
    }
    preload_library(&to_wide_null_terminated(absolute))?;
    *loaded = Some(absolute.to_path_buf());
    Ok(())
}

fn extract_pinned_dll(zip_path: &Path) -> Result<Vec<u8>, DataPlaneError> {
    let mut locked = open_share_read(zip_path)?;
    let mut hasher = Sha256::new();
    std::io::copy(&mut locked, &mut hasher)
        .map_err(|err| DataPlaneError::Wintun(format!("读取临时 Wintun ZIP 失败: {err}")))?;
    if format!("{:x}", hasher.finalize()) != pin().archive_sha256 {
        return Err(DataPlaneError::Wintun("临时 Wintun ZIP 校验失败".into()));
    }
    tool(
        "tar.exe",
        &[
            OsStr::new("-xOf"),
            zip_path.as_os_str(),
            OsStr::new(&pin().dll_entry),
        ],
    )
}

/// 从本地选择并加载可信的 wintun.dll；不会下载。
pub fn ensure(data_dir: &Path) -> Result<PathBuf, DataPlaneError> {
    // 进程内已加载过：所有实例复用同一份（tappers 的 Wintun API 也是进程级）。
    if let Some(path) = loaded_path() {
        return Ok(path);
    }
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let cwd = env::current_dir().ok();

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(dir) = &exe_dir {
        candidates.push(dir.join("wintun.dll"));
    }
    if let Some(dir) = &cwd {
        candidates.push(dir.join("wintun.dll"));
    }
    candidates.push(data_dir.join("wintun.dll"));

    use_local(&candidates, data_dir)
}

fn use_local(candidates: &[PathBuf], data_dir: &Path) -> Result<PathBuf, DataPlaneError> {
    let mut rejected = None;
    for candidate in candidates {
        if !candidate.is_file() {
            continue;
        }
        let (absolute, _locked) = match verified_absolute_candidate(candidate) {
            Ok(verified) => verified,
            Err(err) => {
                rejected.get_or_insert(err);
                continue;
            }
        };
        // 锁句柄在预加载完成前保持存活：LoadLibraryW 期间文件内容无法被替换。
        // 预加载：不再触碰进程 PATH（ISS-P1-11）；后续 LoadLibraryA("wintun.dll")
        // 直接命中本模块，不受搜索顺序影响。
        preload_checked(&absolute)?;
        return Ok(absolute);
    }
    Err(rejected.unwrap_or_else(|| {
        DataPlaneError::Wintun(format!("未找到 wintun.dll。{}", manual_hint(data_dir)))
    }))
}

/// 便携版显式预取，安装器和节点启动均不调用。
pub fn fetch(data_dir: &Path) -> Result<PathBuf, DataPlaneError> {
    let dll_path = data_dir.join("wintun.dll");
    if dll_path.exists() {
        return verified_absolute_candidate(&dll_path).map(|(path, _)| path);
    }

    let archive = tool(
        "curl.exe",
        &[
            "-q",
            "-fL",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-time",
            "30",
            &pin().archive_url,
        ]
        .map(OsStr::new),
    )
    .map_err(|e| {
        DataPlaneError::Wintun(format!(
            "下载失败（需联网或代理）：{e}。{}",
            manual_hint(data_dir)
        ))
    })?;

    let zip_sha256 = &pin().archive_sha256;
    if sha256_hex(&archive) != *zip_sha256 {
        return Err(DataPlaneError::Wintun(format!(
            "zip SHA256 校验失败（期望 {zip_sha256}）。{}",
            manual_hint(data_dir)
        )));
    }

    fs::create_dir_all(data_dir)
        .map_err(|err| DataPlaneError::Wintun(format!("创建 Wintun 目录失败: {err}")))?;
    let zip_path = data_dir.join(format!(
        "wintun-{}-{}.tmp.zip",
        pin().version,
        std::process::id()
    ));
    let mut zip_file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&zip_path)
        .map_err(|err| DataPlaneError::Wintun(format!("创建临时 Wintun ZIP 失败: {err}")))?;
    let written = zip_file.write_all(&archive);
    drop(zip_file);
    let dll = written
        .map_err(|err| DataPlaneError::Wintun(format!("写入临时 Wintun ZIP 失败: {err}")))
        .and_then(|()| extract_pinned_dll(&zip_path));

    let _ = fs::remove_file(&zip_path);
    let dll = dll?;
    let dll_sha256 = &pin().dll_sha256;
    if sha256_hex(&dll) != *dll_sha256 {
        return Err(DataPlaneError::Wintun(format!(
            "DLL SHA256 校验失败（期望 {dll_sha256}）。{}",
            manual_hint(data_dir)
        )));
    }

    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&dll_path)
        .map_err(|err| DataPlaneError::Wintun(format!("创建 wintun.dll 失败: {err}")))?;
    let written = file.write_all(&dll);
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&dll_path);
        return Err(DataPlaneError::Wintun(format!(
            "写入 wintun.dll 失败: {err}"
        )));
    }
    verified_absolute_candidate(&dll_path).map(|(path, _)| path)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 校验目标必须是规范化后的绝对路径：用带冗余段的路径构造候选，
    /// 错误信息里的路径不得再含 `..`。
    #[test]
    fn verification_targets_canonical_absolute_path() {
        let fixture = tempfile::tempdir().unwrap();
        let target = fixture.path().join("wintun.dll");
        fs::create_dir(fixture.path().join("sub")).unwrap();
        fs::write(&target, b"not wintun").unwrap();
        let indirect = fixture.path().join("sub").join("..").join("wintun.dll");
        let err = verified_absolute_candidate(&indirect)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("SHA256 校验失败"),
            "错误哈希应拒绝并给出指引: {err}"
        );
        assert!(!err.contains(".."), "路径必须已规范化: {err}");
        assert!(
            err.contains(&fs::canonicalize(target).unwrap().display().to_string()),
            "错误信息应指向绝对路径: {err}"
        );
    }

    /// 候选可以是相对路径（如相对 data_dir）：必须先规范化再校验。
    #[test]
    fn relative_candidate_is_resolved_before_verification() {
        let fixture = tempfile::tempdir_in(".").unwrap();
        let relative = Path::new(fixture.path().file_name().unwrap()).join("wintun.dll");
        fs::write(&relative, b"not wintun").unwrap();
        let absolute = fs::canonicalize(&relative).unwrap();
        let err = verified_absolute_candidate(&relative)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains(&absolute.display().to_string()),
            "校验目标应是规范化后的绝对路径: {err}"
        );
    }

    /// 错误哈希的候选被拒绝且**不触发加载**（也绝不触发下载）。
    #[test]
    fn candidate_with_wrong_hash_is_rejected_without_loading() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        fs::write(root.join("wintun.dll"), b"not wintun").unwrap();
        let error = use_local(&[root.join("wintun.dll")], root).unwrap_err();
        assert!(error.to_string().contains("SHA256 校验失败"));
        // 目录里不应出现下载/解压痕迹。
        assert_eq!(fs::read_dir(root).unwrap().count(), 1);
    }

    /// GetModuleHandleW 只查已加载模块表：测试进程未加载 wintun.dll，
    /// 必须返回 false（重复 ensure 靠它跳过重复 LoadLibrary，不累积引用）。
    #[test]
    fn module_lookup_does_not_load() {
        assert!(!module_already_loaded());
    }

    #[test]
    fn missing_local_payload_does_not_create_directories() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().join("missing");
        assert!(!root.exists());
        let error = use_local(&[root.join("wintun.dll")], &root)
            .unwrap_err()
            .to_string();
        assert!(error.contains("未找到 wintun.dll"), "{error}");
        assert!(error.contains("节点启动不会自动下载"), "{error}");
        assert!(!root.exists());
    }
}
