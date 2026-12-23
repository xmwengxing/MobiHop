//! `mobihop-control` 可执行程序：启动自托管云控制面（迭代 5 MVP）。
//!
//! 参数：
//! - `--listen`：监听地址（默认 `127.0.0.1:8181`；**公网部署必须前置 TLS 反向代理**）；
//! - `--data-dir`：数据目录（默认 `.mobihop-control`；内含 `control.db`、`acl-issuer.key`、
//!   `bootstrap-admin.txt`（仅首启）与 `backups/`）；
//! - `--network` / `--pool` / `--ipv6-pool`：网络实体与 IPAM 网段；
//! - `--tls-cert` / `--tls-key`：直接终结 TLS（DER 证书链 + 私钥；可选）；
//! - `--allow-insecure-cookie`：回环 HTTP 调试时去掉 Cookie 的 `Secure` 标记
//!   （**生产禁止**；默认安全）；
//! - `--ui-dir`：控制台前端静态目录（默认使用仓库内 `ui/dist` 构建产物）。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use mobihop_control::api::ApiState;
use mobihop_control::{
    build_router, console, AuthConfig, AuthStore, ConsoleStore, Ipam, Ipv4Pool, Ipv6Pool,
    SqliteStore, DEFAULT_HTTP_PORT,
};
use mobihop_crypto::identity::IdentityKey;
use tower_http::services::{ServeDir, ServeFile};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    let listen: SocketAddr = arg(&args, "--listen")
        .unwrap_or_else(|| format!("127.0.0.1:{DEFAULT_HTTP_PORT}"))
        .parse()?;
    let data_dir =
        PathBuf::from(arg(&args, "--data-dir").unwrap_or_else(|| ".mobihop-control".into()));
    let network = arg(&args, "--network").unwrap_or_else(|| "test-net".into());
    let pool = arg(&args, "--pool").unwrap_or_else(|| "10.77.0.0/24".into());
    let ipv6_pool = arg(&args, "--ipv6-pool");
    let tls_cert = arg(&args, "--tls-cert").map(PathBuf::from);
    let tls_key = arg(&args, "--tls-key").map(PathBuf::from);
    let insecure_cookie = flag(&args, "--allow-insecure-cookie");

    std::fs::create_dir_all(&data_dir)?;
    let db_path = data_dir.join("control.db");

    // 控制面独立签名密钥（与设备身份 / 隧道密钥分离），缺失则生成并持久化。
    let issuer_path = data_dir.join("acl-issuer.key");
    let issuer = if issuer_path.exists() {
        let bytes = std::fs::read(&issuer_path)?;
        let mut arr = [0u8; 32];
        if bytes.len() != 32 {
            anyhow::bail!("acl-issuer.key 长度非法（应为 32 字节）");
        }
        arr.copy_from_slice(&bytes);
        IdentityKey::from_bytes(&arr)
    } else {
        let key = IdentityKey::generate();
        mobihop_control::auth::write_private_bytes(&issuer_path, &key.to_bytes())
            .map_err(|e| anyhow::anyhow!("持久化 acl-issuer.key 失败: {e}"))?;
        key
    };

    let store = mobihop_control::sqlite_store(&db_path)?;
    let v4 = Ipv4Pool::new(pool.parse()?)?;
    let v6 = match &ipv6_pool {
        Some(p) => Some(Ipv6Pool::new(p.parse()?)?),
        None => None,
    };
    let network_id = mobihop_crypto::kdf::network_id(&network);
    let service = Arc::new(mobihop_control::ControlService::new(
        store.clone(),
        Ipam::new(v4, v6),
        IdentityKey::from_bytes(&issuer.to_bytes()),
        network_id,
        std::time::Duration::from_millis(console::HEARTBEAT_MS),
    ));

    // 认证：首启引导（无管理员 → 生成一次性口令到 data_dir，0600）。
    let auth = AuthStore::open(
        &db_path,
        AuthConfig {
            cookie_secure: !insecure_cookie,
        },
    )?;
    // 必须在 `bootstrap_admin` 之前判断库内是否原本无账号（它会创建 must_change=1 的管理员，
    // 之后 `user_count` 恒 > 0，导致原先 `bootstrap_only` 恒为 false）。
    let had_no_users = auth.user_count()? == 0;
    if let Some((user, path)) = mobihop_control::auth::bootstrap_admin(&auth, &data_dir)? {
        tracing::warn!(
            user = %user,
            file = %path.display(),
            "控制台尚无管理员：已生成一次性口令（首次登录后必须改密，改密后请删除该文件）"
        );
    }
    let bootstrap_only = had_no_users || auth.bootstrap_required()?;
    if bootstrap_only {
        tracing::warn!("控制台处于首启引导状态：完成初始口令修改前，受保护接口仅允许本机回环访问");
    }

    let console_store = Arc::new(ConsoleStore::open(
        &db_path,
        &data_dir,
        IdentityKey::from_bytes(&issuer.to_bytes()),
        Arc::downgrade(&service),
    )?);
    // 默认网络实体（与启动参数同名）。
    {
        let conn = rusqlite::Connection::open(&db_path)?;
        console::ensure_default_network(&conn, &network, &pool)
            .map_err(|e| anyhow::anyhow!("初始化默认网络失败: {e}"))?;
    }

    // 巡检任务：在线状态 / 告警 / 过期动作 / 会话清理。
    {
        let console_store = console_store.clone();
        let auth = auth.clone();
        tokio::spawn(async move {
            let mut tick =
                tokio::time::interval(std::time::Duration::from_millis(console::HEARTBEAT_MS));
            loop {
                tick.tick().await;
                if let Err(e) = console_store.heartbeat_tick(&auth) {
                    tracing::warn!(error = %e, "控制面巡检失败");
                }
            }
        });
    }

    let ui_dir = arg(&args, "--ui-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("ui/dist"));
    // 云控制台是**独立站点**（独立域名/端口，不是本地 /gui）：
    // `/` 与任意前端路由回退到 cloud.html；静态资源仍从 dist 目录按路径读取。
    let cloud_html = ui_dir.join("cloud.html");
    let serve = ServeDir::new(&ui_dir)
        .precompressed_gzip()
        .fallback(ServeFile::new(&cloud_html));
    let ui = Router::new()
        .route_service("/", ServeFile::new(&cloud_html))
        .fallback_service(serve);
    if !cloud_html.exists() {
        tracing::warn!(
            dir = %ui_dir.display(),
            "云控制台前端产物不存在：API 可用，但 / 会返回 404（请先 `cd ui && npm run build`）"
        );
    }

    let state = Arc::new(ApiState {
        service: service.clone(),
        auth,
        console: console_store,
        issuer: IdentityKey::from_bytes(&issuer.to_bytes()),
        // 迭代 6：全局请求限速 60 秒内每会话 600 次（正常 UI 远低于此）。
        rate_limiter: Arc::new(mobihop_control::auth::RateLimiter::new(60_000, 600)),
        bootstrap_only,
    });
    let app = build_router(service, state, ui);

    // TLS 终结（可选）：控制面下发 ACL 与远程动作，明文 HTTP 只允许在回环调试。
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let cert_der = std::fs::read(&cert)
                .map_err(|e| anyhow::anyhow!("读取证书失败（{}）: {e}", cert.display()))?;
            let key_der = std::fs::read(&key)
                .map_err(|e| anyhow::anyhow!("读取私钥失败（{}）: {e}", key.display()))?;
            let tls = axum_server::tls_rustls::RustlsConfig::from_der(vec![cert_der], key_der)
                .await
                .map_err(|e| anyhow::anyhow!("加载 TLS 证书失败（{}）: {e}", cert.display()))?;
            tracing::info!(%listen, "云控制面已启动（TLS）");
            axum_server::bind_rustls(listen, tls)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
        (None, None) => {
            if !listen.ip().is_loopback() {
                tracing::warn!(
                    %listen,
                    "控制面以**明文 HTTP** 监听非回环地址；生产必须前置 TLS 反向代理（见 deploy/Caddyfile）"
                );
            }
            let listener = tokio::net::TcpListener::bind(listen).await?;
            tracing::info!(
                %listen,
                data_dir = %data_dir.display(),
                schema = SqliteStore::open(&db_path).map(|s| s.schema_version()).unwrap_or(0),
                "云控制面已启动"
            );
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await?;
        }
        _ => anyhow::bail!("--tls-cert 与 --tls-key 必须同时提供"),
    }
    Ok(())
}
