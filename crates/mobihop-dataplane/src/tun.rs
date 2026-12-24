//! TUN 设备抽象与 tappers 适配（Windows wintun-runtime / Linux `/dev/net/tun`）。
//!
//! 平台差异：
//! - Windows：[`tappers::tokio::AsyncTun::new_named`]（spawn_blocking 收发，阻塞模式高效等待）。
//! - Linux：上游 `AsyncTun::new_named` 未设非阻塞会阻塞 reactor（上游缺陷），故自建
//!   `Tun::new_named` + `set_nonblocking(true)` + `AsyncFd` 包装。
//!
//! IP 地址/路由/MTU 由 [`crate::platform`] 经 OS 工具下发（Windows netsh / Linux ip）。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use mobihop_transport::BoxFuture;
#[cfg(all(feature = "tappers", not(target_os = "android")))]
use tappers::{Interface, Tun};
use tokio::sync::watch;

use crate::error::DataPlaneError;

/// TUN 读缓冲上限（覆盖以太网 MTU）。
#[cfg(all(feature = "tappers", not(target_os = "android")))]
const RECV_BUF: usize = 1500;

/// 异步 TUN 设备抽象（核心层不直接触平台 syscall）。
pub trait TunDevice: Send + Sync {
    /// 接口名。
    fn name(&self) -> &str;
    /// 读取一个出站 IP 包（本机应用发往虚拟网络）。
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>>;
    /// 写入一个入站 IP 包（解密后交付本机协议栈）。
    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>>;

    /// 批量读取出站包（最多 `max` 个）。默认退化为单包读取。
    ///
    /// Linux TUN 路径会重写为「等待一次可读 → 非阻塞排空」，减少每包 readiness 唤醒。
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let _ = max;
            Ok(vec![self.recv().await?])
        })
    }

    /// 批量写入入站包。默认逐个 `send`；Linux TUN 路径重写为一次可写等待内尽量写完。
    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            for packet in packets {
                self.send(packet).await?;
            }
            Ok(())
        })
    }
}

/// Phase 4：Windows 专用 Wintun I/O 线程通道容量（消除每包 `spawn_blocking` 调度开销）。
#[cfg(all(feature = "tappers", target_os = "windows"))]
const WIN_TUN_QUEUE_CAP: usize = 256;

/// tappers 适配的 TUN 设备。
#[cfg(all(feature = "tappers", not(target_os = "android")))]
pub struct TappersTun {
    name: String,
    #[cfg(target_os = "windows")]
    rx_rx: tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Result<Bytes, String>>>,
    #[cfg(target_os = "windows")]
    tx_tx: tokio::sync::mpsc::Sender<Bytes>,
    #[cfg(target_os = "windows")]
    stop: Arc<AtomicBool>,
    #[cfg(target_os = "windows")]
    tx_thread: std::sync::Mutex<Option<std::thread::JoinHandle<()>>>,
    #[cfg(not(target_os = "windows"))]
    inner: tokio::io::unix::AsyncFd<Tun>,
}

#[cfg(all(feature = "tappers", target_os = "windows"))]
impl Drop for TappersTun {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // tx_tx 随字段 Drop 自动关闭，专用写线程会立即唤醒并退出。
        if let Ok(mut slot) = self.tx_thread.lock() {
            if let Some(handle) = slot.take() {
                let _ = handle;
            }
        }
    }
}

#[cfg(all(feature = "tappers", not(target_os = "android")))]
impl TappersTun {
    /// 系统里是否已经存在同名接口（只查名字，不打开会话）。
    ///
    /// Windows 重启时旧 Wintun 适配器可能仍被驱动登记着；直接 `create` 会走
    /// `WintunOpenAdapter` + `WintunStartSession`，在旧会话未释放时**阻塞 10s**。
    /// 启动前先用这个轻量探测跳过陈旧名字，直接建新名字。
    pub fn interface_exists(interface_name: &str) -> bool {
        Interface::new(interface_name)
            .ok()
            .and_then(|iface| iface.exists().ok())
            .unwrap_or(false)
    }

    /// 创建并拉起指定名称的 TUN 设备（需管理员/root）。
    #[cfg(target_os = "windows")]
    pub fn create(interface_name: &str) -> Result<Self, DataPlaneError> {
        let iface = Interface::new(interface_name)
            .map_err(|e| DataPlaneError::Tun(format!("invalid interface name: {e}")))?;
        let tun = Tun::new_named(iface).map_err(|e| tun_io_error_to_data_plane(&e))?;
        // 不在此调用 set_up：接口启用、IP/MTU 与路由统一由 platform::configure 经
        // netsh 下发（唯一写入口）。Wintun 适配器刚创建时索引绑定可能尚未完成，
        // 在这里额外 SetIfEntry 既多余又会和 netsh 抢时序。
        let name = tun
            .name()
            .map_err(|e| DataPlaneError::Tun(e.to_string()))?
            .name()
            .to_string_lossy()
            .into_owned();
        let tun = Arc::new(tun);
        let stop = Arc::new(AtomicBool::new(false));
        let (rx_tx, rx_rx) = tokio::sync::mpsc::channel(WIN_TUN_QUEUE_CAP);
        let (tx_tx, mut tx_rx) = tokio::sync::mpsc::channel::<Bytes>(WIN_TUN_QUEUE_CAP);

        // 专用读线程：复用单份栈缓冲，彻底消除每包 `spawn_blocking` + 堆分配。
        let tun_rx = tun.clone();
        let stop_rx = stop.clone();
        std::thread::Builder::new()
            .name("mhop-wintun-rx".into())
            .spawn(move || {
                let mut buf = [0u8; RECV_BUF];
                while !stop_rx.load(Ordering::Acquire) {
                    match tun_rx.recv(&mut buf) {
                        Ok(0) => continue,
                        Ok(n) => {
                            if rx_tx
                                .blocking_send(Ok(Bytes::copy_from_slice(&buf[..n])))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = rx_tx.blocking_send(Err(e.to_string()));
                            break;
                        }
                    }
                }
            })
            .map_err(|e| DataPlaneError::Tun(format!("spawn wintun rx thread: {e}")))?;

        // 专用写线程：一次唤醒后非阻塞排空整批待写包。
        let tun_tx = tun;
        let stop_tx = stop.clone();
        let tx_handle = std::thread::Builder::new()
            .name("mhop-wintun-tx".into())
            .spawn(move || {
                while !stop_tx.load(Ordering::Acquire) {
                    let Some(first) = tx_rx.blocking_recv() else {
                        break;
                    };
                    if let Err(e) = tun_tx.send(&first) {
                        tracing::debug!(error = %e, "wintun 写包失败");
                    }
                    while let Ok(pkt) = tx_rx.try_recv() {
                        if let Err(e) = tun_tx.send(&pkt) {
                            tracing::debug!(error = %e, "wintun 批量写包失败");
                        }
                    }
                }
            })
            .map_err(|e| DataPlaneError::Tun(format!("spawn wintun tx thread: {e}")))?;

        Ok(Self {
            name,
            rx_rx: tokio::sync::Mutex::new(rx_rx),
            tx_tx,
            stop,
            tx_thread: std::sync::Mutex::new(Some(tx_handle)),
        })
    }

    /// 创建并拉起指定名称的 TUN 设备（需管理员/root）。
    #[cfg(not(target_os = "windows"))]
    pub fn create(interface_name: &str) -> Result<Self, DataPlaneError> {
        let iface = Interface::new(interface_name)
            .map_err(|e| DataPlaneError::Tun(format!("invalid interface name: {e}")))?;

        let (inner, name) = {
            let mut tun = Tun::new_named(iface).map_err(|e| DataPlaneError::Tun(e.to_string()))?;
            tun.set_nonblocking(true)
                .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
            tun.set_up()
                .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
            let name = tun
                .name()
                .map_err(|e| DataPlaneError::Tun(e.to_string()))?
                .name()
                .to_string_lossy()
                .into_owned();
            // SAFETY: Tun 拥有其 /dev/net/tun fd，as_raw_fd() 在其生命周期内恒返回同一有效
            // fd；AsyncFd 取得 Tun 所有权，二者寿命一致，满足 register 的 I/O 安全契约。
            let fd = unsafe { tokio::io::unix::AsyncFd::register(tun) }
                .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
            (fd, name)
        };

        Ok(Self { name, inner })
    }
}

#[cfg(all(feature = "tappers", not(target_os = "android")))]
impl TunDevice for TappersTun {
    fn name(&self) -> &str {
        &self.name
    }

    #[cfg(target_os = "windows")]
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let mut rx = self.rx_rx.lock().await;
            match rx.recv().await {
                Some(Ok(pkt)) => Ok(pkt),
                Some(Err(e)) => Err(DataPlaneError::Tun(e)),
                None => Err(DataPlaneError::Tun("wintun rx thread closed".into())),
            }
        })
    }

    #[cfg(not(target_os = "windows"))]
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let mut buf = [0u8; RECV_BUF];
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                match guard.try_io(|tun| tun.get_ref().recv(&mut buf)) {
                    Ok(Ok(n)) => return Ok(Bytes::copy_from_slice(&buf[..n])),
                    Ok(Err(e)) => return Err(DataPlaneError::Tun(e.to_string())),
                    Err(_would_block) => continue,
                }
            }
        })
    }

    #[cfg(target_os = "windows")]
    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            self.tx_tx
                .send(packet)
                .await
                .map_err(|_| DataPlaneError::Tun("wintun tx thread closed".into()))
        })
    }

    #[cfg(target_os = "windows")]
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut rx = self.rx_rx.lock().await;
            let first = match rx.recv().await {
                Some(Ok(pkt)) => pkt,
                Some(Err(e)) => return Err(DataPlaneError::Tun(e)),
                None => return Err(DataPlaneError::Tun("wintun rx thread closed".into())),
            };
            let mut out = Vec::with_capacity(max.min(32));
            out.push(first);
            while out.len() < max {
                match rx.try_recv() {
                    Ok(Ok(pkt)) => out.push(pkt),
                    Ok(Err(e)) => {
                        if out.is_empty() {
                            return Err(DataPlaneError::Tun(e));
                        }
                        break;
                    }
                    Err(_) => break,
                }
            }
            Ok(out)
        })
    }

    #[cfg(target_os = "windows")]
    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            for packet in packets {
                self.tx_tx
                    .send(packet)
                    .await
                    .map_err(|_| DataPlaneError::Tun("wintun tx thread closed".into()))?;
            }
            Ok(())
        })
    }

    #[cfg(not(target_os = "windows"))]
    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            loop {
                let mut guard = self
                    .inner
                    .writable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                match guard.try_io(|tun| tun.get_ref().send(&packet)) {
                    Ok(Ok(_)) => return Ok(()),
                    Ok(Err(e)) => return Err(DataPlaneError::Tun(e.to_string())),
                    Err(_would_block) => continue,
                }
            }
        })
    }

    /// Linux 批量读：一次 `readable` 唤醒后非阻塞排空到 `max` 个包。
    #[cfg(not(target_os = "windows"))]
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut out = Vec::with_capacity(max.min(32));
            loop {
                let mut guard = self
                    .inner
                    .readable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                let outcome = guard.try_io(|tun| {
                    let tun = tun.get_ref();
                    let mut buf = [0u8; RECV_BUF];
                    while out.len() < max {
                        match tun.recv(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => out.push(Bytes::copy_from_slice(&buf[..n])),
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                });
                match outcome {
                    Ok(Ok(())) => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                    Ok(Err(e)) => return Err(DataPlaneError::Tun(e.to_string())),
                    Err(_would_block) => {
                        if !out.is_empty() {
                            return Ok(out);
                        }
                    }
                }
            }
        })
    }

    /// Linux 批量写：一次 `writable` 唤醒内连续写入多个包，满队列再等下一次可写。
    #[cfg(not(target_os = "windows"))]
    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            if packets.is_empty() {
                return Ok(());
            }
            let mut pending: std::collections::VecDeque<Bytes> = packets.into();
            let mut offset = 0usize;
            loop {
                if pending.is_empty() {
                    return Ok(());
                }
                let mut guard = self
                    .inner
                    .writable()
                    .await
                    .map_err(|e| DataPlaneError::Tun(e.to_string()))?;
                let outcome = guard.try_io(|tun| {
                    let tun = tun.get_ref();
                    while let Some(front) = pending.front() {
                        if offset >= front.len() {
                            pending.pop_front();
                            offset = 0;
                            continue;
                        }
                        match tun.send(&front[offset..]) {
                            Ok(0) => {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "写入返回 0",
                                ));
                            }
                            Ok(n) => {
                                offset += n;
                                if offset >= front.len() {
                                    pending.pop_front();
                                    offset = 0;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                });
                match outcome {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Ok(Err(e)) => return Err(DataPlaneError::Tun(e.to_string())),
                    Err(_would_block) => continue,
                }
            }
        })
    }
}

/// 共享 TUN 句柄。
pub type SharedTun = Arc<dyn TunDevice>;

/// 可动态挂载/替换的 TUN 设备包装器。
///
/// 适用于节点先启动控制 API、再由宿主（如 Android `VpnService`）延迟交付或重建
/// TUN 描述符的场景：
/// - 未挂载时 `recv()` 挂起等待、`send()` 静默丢弃而不终止数据面写循环；
/// - `replace(Some(new_tun))` 原子切换到新设备并打断旧设备上的阻塞 `recv()`；
/// - `close()` 显式关闭通道，使数据面循环干净退出。
pub struct SwappableTun {
    name: String,
    tx: watch::Sender<Option<Arc<dyn TunDevice>>>,
    closed: AtomicBool,
}

impl SwappableTun {
    /// 创建可替换 TUN 句柄（初始可为 `None`，待宿主建立 VPN 后再 `replace`）。
    pub fn new(initial: Option<Arc<dyn TunDevice>>, name: impl Into<String>) -> Self {
        let (tx, _rx) = watch::channel(initial);
        Self {
            name: name.into(),
            tx,
            closed: AtomicBool::new(false),
        }
    }

    /// 挂载或替换底层 TUN 设备（传 `None` 表示暂存挂起，旧设备会在无在途调用后释放）。
    pub fn replace(&self, tun: Option<Arc<dyn TunDevice>>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        self.tx.send_replace(tun);
    }

    /// 当前是否已挂载底层 TUN 设备。
    pub fn is_attached(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.tx.borrow().is_some()
    }

    /// 关闭包装器并唤醒等待中的 `recv()` 循环，释放持有的底层设备。
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.tx.send_replace(None);
    }
}

impl TunDevice for SwappableTun {
    fn name(&self) -> &str {
        &self.name
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async move {
            let mut rx = self.tx.subscribe();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(DataPlaneError::Tun("tun closed".into()));
                }
                let current = rx.borrow_and_update().clone();
                let Some(tun) = current else {
                    if rx.changed().await.is_err() {
                        return Err(DataPlaneError::Tun("tun closed".into()));
                    }
                    continue;
                };
                tokio::select! {
                    res = tun.recv() => match res {
                        Ok(pkt) => return Ok(pkt),
                        Err(err) => {
                            if self.closed.load(Ordering::Acquire) {
                                return Err(err);
                            }
                            if rx.has_changed().unwrap_or(false) {
                                continue;
                            }
                            // 底层设备提前异常（如 OS 先撤销 fd），清空当前槽位后继续等待宿主重建或关闭。
                            self.tx.send_if_modified(|slot| {
                                if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &tun)) {
                                    *slot = None;
                                    true
                                } else {
                                    false
                                }
                            });
                        }
                    },
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Err(DataPlaneError::Tun("tun closed".into()));
                        }
                    }
                }
            }
        })
    }

    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, DataPlaneError>> {
        Box::pin(async move {
            let max = max.max(1);
            let mut rx = self.tx.subscribe();
            loop {
                if self.closed.load(Ordering::Acquire) {
                    return Err(DataPlaneError::Tun("tun closed".into()));
                }
                let current = rx.borrow_and_update().clone();
                let Some(tun) = current else {
                    if rx.changed().await.is_err() {
                        return Err(DataPlaneError::Tun("tun closed".into()));
                    }
                    continue;
                };
                tokio::select! {
                    res = tun.recv_batch(max) => match res {
                        Ok(pkts) => return Ok(pkts),
                        Err(err) => {
                            if self.closed.load(Ordering::Acquire) {
                                return Err(err);
                            }
                            if rx.has_changed().unwrap_or(false) {
                                continue;
                            }
                            // 底层设备提前异常，清空槽位后继续等待宿主重建或关闭。
                            self.tx.send_if_modified(|slot| {
                                if slot.as_ref().is_some_and(|s| Arc::ptr_eq(s, &tun)) {
                                    *slot = None;
                                    true
                                } else {
                                    false
                                }
                            });
                        }
                    },
                    changed = rx.changed() => {
                        if changed.is_err() {
                            return Err(DataPlaneError::Tun("tun closed".into()));
                        }
                    }
                }
            }
        })
    }

    fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(DataPlaneError::Tun("tun closed".into()));
            }
            let current = self.tx.borrow().clone();
            let Some(tun) = current else {
                return Ok(());
            };
            match tun.send(packet).await {
                Ok(()) => Ok(()),
                Err(err) => {
                    if self.closed.load(Ordering::Acquire) {
                        Err(err)
                    } else {
                        tracing::debug!(error = %err, "SwappableTun 写入失败（可能正在重建），保持写循环存活");
                        Ok(())
                    }
                }
            }
        })
    }

    fn send_batch(&self, packets: Vec<Bytes>) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async move {
            if self.closed.load(Ordering::Acquire) {
                return Err(DataPlaneError::Tun("tun closed".into()));
            }
            if packets.is_empty() {
                return Ok(());
            }
            let current = self.tx.borrow().clone();
            let Some(tun) = current else {
                return Ok(());
            };
            match tun.send_batch(packets).await {
                Ok(()) => Ok(()),
                Err(err) => {
                    if self.closed.load(Ordering::Acquire) {
                        Err(err)
                    } else {
                        tracing::debug!(error = %err, "SwappableTun 批量写入失败（可能正在重建），保持写循环存活");
                        Ok(())
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::{mpsc, Mutex};

    struct MockTun {
        name: String,
        rx: Mutex<mpsc::Receiver<Result<Bytes, DataPlaneError>>>,
        tx: mpsc::Sender<Bytes>,
    }

    impl MockTun {
        fn pair(
            name: &str,
        ) -> (
            Arc<Self>,
            mpsc::Sender<Result<Bytes, DataPlaneError>>,
            mpsc::Receiver<Bytes>,
        ) {
            let (in_tx, in_rx) = mpsc::channel(8);
            let (out_tx, out_rx) = mpsc::channel(8);
            let tun = Arc::new(Self {
                name: name.to_string(),
                rx: Mutex::new(in_rx),
                tx: out_tx,
            });
            (tun, in_tx, out_rx)
        }
    }

    impl TunDevice for MockTun {
        fn name(&self) -> &str {
            &self.name
        }

        fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
            Box::pin(async move {
                self.rx
                    .lock()
                    .await
                    .recv()
                    .await
                    .unwrap_or_else(|| Err(DataPlaneError::Tun("mock closed".into())))
            })
        }

        fn send(&self, packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
            Box::pin(async move {
                self.tx
                    .send(packet)
                    .await
                    .map_err(|_| DataPlaneError::Tun("mock closed".into()))
            })
        }
    }

    #[tokio::test]
    async fn swappable_tun_waits_for_attach_and_switches_on_replace() {
        let swappable = Arc::new(SwappableTun::new(None, "ext-tun"));
        assert!(!swappable.is_attached());
        // 未挂载时 send 不报错。
        swappable
            .send(Bytes::from_static(b"dropped"))
            .await
            .unwrap();

        let (tun1, in1, mut out1) = MockTun::pair("t1");
        let (tun2, in2, mut out2) = MockTun::pair("t2");

        let s = swappable.clone();
        let recv_task = tokio::spawn(async move { s.recv().await });
        tokio::task::yield_now().await;

        swappable.replace(Some(tun1));
        assert!(swappable.is_attached());
        in1.send(Ok(Bytes::from_static(b"pkt1"))).await.unwrap();
        assert_eq!(
            recv_task.await.unwrap().unwrap(),
            Bytes::from_static(b"pkt1")
        );

        swappable.send(Bytes::from_static(b"to-1")).await.unwrap();
        assert_eq!(out1.recv().await.unwrap(), Bytes::from_static(b"to-1"));

        // recv 挂起在 tun1 上时，replace(tun2) 会打断旧 recv 并切到新设备。
        let s2 = swappable.clone();
        let recv_task2 = tokio::spawn(async move { s2.recv().await });
        tokio::task::yield_now().await;

        swappable.replace(Some(tun2));
        in2.send(Ok(Bytes::from_static(b"pkt2"))).await.unwrap();
        assert_eq!(
            recv_task2.await.unwrap().unwrap(),
            Bytes::from_static(b"pkt2")
        );

        swappable.send(Bytes::from_static(b"to-2")).await.unwrap();
        assert_eq!(out2.recv().await.unwrap(), Bytes::from_static(b"to-2"));

        // close 打断等待中的 recv。
        let s3 = swappable.clone();
        let recv_task3 = tokio::spawn(async move { s3.recv().await });
        tokio::task::yield_now().await;
        swappable.close();
        assert!(!swappable.is_attached());
        assert!(recv_task3.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn swappable_tun_batch_passthrough_roundtrip() {
        let swappable = Arc::new(SwappableTun::new(None, "ext-tun-batch"));
        // 未挂载时 send_batch 静默成功。
        swappable
            .send_batch(vec![Bytes::from_static(b"drop")])
            .await
            .unwrap();

        let (tun1, in1, mut out1) = MockTun::pair("t1");
        swappable.replace(Some(tun1));

        in1.send(Ok(Bytes::from_static(b"a"))).await.unwrap();
        in1.send(Ok(Bytes::from_static(b"b"))).await.unwrap();
        let batch = swappable.recv_batch(4).await.unwrap();
        assert!(
            !batch.is_empty(),
            "已挂载底层 TUN 时 recv_batch 应透传返回数据包"
        );
        assert_eq!(batch[0], Bytes::from_static(b"a"));

        swappable
            .send_batch(vec![Bytes::from_static(b"x"), Bytes::from_static(b"y")])
            .await
            .unwrap();
        assert_eq!(out1.recv().await.unwrap(), Bytes::from_static(b"x"));
        assert_eq!(out1.recv().await.unwrap(), Bytes::from_static(b"y"));

        swappable.close();
        assert!(swappable.recv_batch(4).await.is_err());
    }
}

#[cfg(target_os = "windows")]
fn tun_io_error_to_data_plane(e: &std::io::Error) -> DataPlaneError {
    if e.raw_os_error() == Some(1314) {
        DataPlaneError::Tun(format!(
            "{e}；Windows 返回 ERROR_PRIVILEGE_NOT_HELD(1314)：请确认进程以管理员运行。若已是管理员，请检查可执行文件所在目录是否带有 Medium/Low 强制完整性标签（用 icacls <exe路径> 查看 Mandatory Label）——带 ML 标签的二进制会被 Windows 降权到对应完整性级别运行，请将 mobihop.exe 放到无 ML 标签的目录后重试"
        ))
    } else {
        DataPlaneError::Tun(e.to_string())
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tun_io_error_tests {
    use super::tun_io_error_to_data_plane;

    #[test]
    fn privilege_not_held_hint_is_actionable_on_windows() {
        let e = std::io::Error::from_raw_os_error(1314);
        let msg = tun_io_error_to_data_plane(&e).to_string();
        assert!(msg.contains("1314") && msg.contains("Mandatory Label") && msg.contains("icacls"));
    }
}
