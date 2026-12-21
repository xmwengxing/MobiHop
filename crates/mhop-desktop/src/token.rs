//! 本地控制 API 的 Bearer Token 解析（桌面端「打开即用」的关键）。
//!
//! 背景：`mhopd` 的 `127.0.0.1:19900` 一律要 `Authorization: Bearer <token>`，
//! 而 Token 由**服务进程**首次启动时生成到 `<data_dir>/mhop-rpc.token`。
//! 桌面端此前只认 `MHOP_TOKEN` 环境变量，安装后没有任何环节把它交给 WebView，
//! 于是 `/gui` 与 `/` 的所有请求都是 401。
//!
//! 解析顺序（从高到低）：
//! 1. 显式传入（`--token` / `MHOP_TOKEN`）；
//! 2. `<data_dir>/mhop-rpc.token`（`--data-dir` / `MHOP_DATA_DIR` 可覆盖目录，
//!    默认与服务一致：Windows `C:\ProgramData\MobiHop\data`，Linux `/var/lib/mobihop`，
//!    macOS `/Library/Application Support/MobiHop/data`）。
//!
//! 纪律：
//! - Token 只在内存里，**绝不写日志、绝不进 URL**（WebSocket 用 SHA-256 摘要）；
//! - 文件每次按需读取：桌面端可能先于服务启动，Token 出现后无需重启托盘。

use std::path::{Path, PathBuf};

/// 服务端与桌面端共用的 Token 文件名。
pub const TOKEN_FILE: &str = mhop_rpc::auth::TOKEN_FILE;

/// 与服务一致的默认数据目录。
pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\MobiHop\data")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from(mhop_rpc::paths::LINUX_DATA_DIR)
    }
    #[cfg(target_os = "macos")]
    {
        // 与 LaunchDaemon（root）共用同一数据目录。
        PathBuf::from(mhop_rpc::paths::MACOS_DATA_DIR)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        std::env::var_os("HOME")
            .map(|home| PathBuf::from(home).join(".local/share/mobihop"))
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

/// Token 来源：显式值 + Token 文件路径。
#[derive(Clone, Debug)]
pub struct TokenSource {
    explicit: Option<String>,
    path: PathBuf,
}

impl TokenSource {
    /// 用显式 Token 与数据目录构造（空字符串视为未提供）。
    pub fn new(explicit: Option<String>, data_dir: Option<PathBuf>) -> Self {
        let explicit = explicit
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        let dir = data_dir.unwrap_or_else(default_data_dir);
        Self {
            explicit,
            path: dir.join(TOKEN_FILE),
        }
    }

    /// 从环境变量解析（`MHOP_TOKEN`；`MHOP_DATA_DIR` 覆盖数据目录）。
    pub fn from_env() -> Self {
        let token = std::env::var("MHOP_TOKEN").ok();
        let data_dir = std::env::var_os("MHOP_DATA_DIR").map(PathBuf::from);
        Self::new(token, data_dir)
    }

    /// Token 文件路径（诊断用，不含 Token 内容）。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 当前可用的 Token；文件不存在/为空时返回 `None`。
    pub fn token(&self) -> Option<String> {
        if let Some(token) = &self.explicit {
            return Some(token.clone());
        }
        let text = std::fs::read_to_string(&self.path).ok()?;
        let token = text.trim();
        (!token.is_empty()).then(|| token.to_string())
    }

    /// 是否来自显式配置（否则来自 Token 文件）。
    pub fn is_explicit(&self) -> bool {
        self.explicit.is_some()
    }
}

/// 在页面脚本执行**之前**写入 `localStorage['mhop.token']`。
///
/// - 只写前端已有的键（`ui/src/api/config.ts::STORAGE_KEYS.token`），不新造协议；
/// - Token 经 JSON 转义（等价于合法 JS 字符串字面量），不拼接裸 Token；
/// - 不设置 `mhop.apiBase`：页面与 API 同源，相对路径已可用；
/// - 只在顶层窗口、且与控制台 API 同源、路径是控制台/插件宿主入口页时写入：插件
///   沙箱 iframe、其它回环端口页面都拿不到 Token。`/plugin-window.html` 是同源的
///   插件独立宿主页，同样自建 UI 会话，缺它时新装/轮换 Token 后独立窗会先 401。
pub fn initialization_script(token: &str, origin: &str) -> String {
    let literal = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_string());
    let origin = serde_json::to_string(origin).expect("serialize origin string");
    format!("try{{if(window===window.top&&location.origin==={origin}&&['/','/index.html','/gui','/gui/','/gui.html','/plugin-window.html'].includes(location.pathname)){{localStorage.setItem('mhop.token',{literal});}}}}catch(e){{}}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mhop-desktop-token-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn explicit_token_wins_over_file() {
        let dir = temp_dir("explicit");
        std::fs::write(dir.join(TOKEN_FILE), "from-file\n").unwrap();
        let src = TokenSource::new(Some("  from-env  ".into()), Some(dir.clone()));
        assert_eq!(src.token().as_deref(), Some("from-env"));
        assert!(src.is_explicit());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn falls_back_to_token_file_and_trims() {
        let dir = temp_dir("file");
        std::fs::write(dir.join(TOKEN_FILE), "abc123\n").unwrap();
        let src = TokenSource::new(None, Some(dir.clone()));
        assert_eq!(src.token().as_deref(), Some("abc123"));
        assert_eq!(src.path(), dir.join(TOKEN_FILE));
        assert!(!src.is_explicit());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_or_empty_token_is_none() {
        let dir = temp_dir("missing");
        let src = TokenSource::new(Some("   ".into()), Some(dir.clone()));
        assert_eq!(src.token(), None, "空白显式值不得当作 Token");
        std::fs::write(dir.join(TOKEN_FILE), "\n  \n").unwrap();
        assert_eq!(TokenSource::new(None, Some(dir.clone())).token(), None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn token_appears_after_construction_is_picked_up() {
        // 托盘可能先于服务启动：Token 文件后出现时，下一次读取必须拿到。
        let dir = temp_dir("late");
        let src = TokenSource::new(None, Some(dir.clone()));
        assert_eq!(src.token(), None);
        std::fs::write(dir.join(TOKEN_FILE), "late-token").unwrap();
        assert_eq!(src.token().as_deref(), Some("late-token"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn initialization_script_sets_expected_key_and_escapes() {
        let script = initialization_script("tok\"en\\x", "http://127.0.0.1:19900");
        assert!(
            script.contains("window===window.top&&location.origin===\"http://127.0.0.1:19900\"")
        );
        assert!(script.contains("localStorage.setItem('mhop.token'"));
        // 同源插件独立宿主页与三个控制台入口一样需要注入当前 Token。
        assert!(script.contains("'/plugin-window.html'"));
        // Token 必须作为 JSON 字符串字面量出现（引号/反斜杠已转义）。
        assert!(script.contains(r#""tok\"en\\x""#));
        assert!(!script.contains("mhop.apiBase"));
        // 不含换行，保证单行初始化脚本语义稳定。
        assert!(!script.contains('\n'));
    }
}
