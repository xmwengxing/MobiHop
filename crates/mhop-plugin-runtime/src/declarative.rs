//! Declarative 执行器（Phase 5）。
//!
//! 只执行 Manifest 中声明的 TCP/UDP 映射，不加载任何插件代码。监听地址固定为
//! `127.0.0.1`，避免插件通过声明绕过本机防火墙直接暴露到外网；上游目标必须
//! 同时获得 `network.service.register` 与 `network.connect` 授权。
//!
//! ## 同步拒绝与异步回收
//!
//! - **同步拒绝**：撤销/停用/升级后，运行时在下一次授权复核点直接拒绝
//!   （`LoadedPlugin::revalidate` 返回错误），不再接受新连接、不再发起新调用。
//! - **异步回收**：监听端口、已建立的 TCP 连接与 UDP 回包泵是异步对象，
//!   由 [`DeclarativeRuntime::shutdown`] 通知停止并等待任务退出后释放；
//!   `Drop` 是兜底（取消任务，不能等待）。
//!
//! 回收必须覆盖**子任务**：TCP 连接任务与 UDP 回包泵如果是独立 spawn 的，
//! 只取消主循环并不会关闭它们持有的 socket，端口与连接会残留到进程退出。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use mhop_plugin::ServiceProtocol;
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::RuntimeError;
use crate::loaded::LoadedPlugin;

const MAX_CONNECTIONS: usize = 32;
const UDP_BUFFER: usize = 2048;
/// UDP 客户端上限：每个客户端一个上游 socket，防止被用作流量放大器。
const MAX_UDP_PEERS: usize = 64;
/// UDP 客户端空闲多久后回收其上游 socket。
const UDP_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// UDP 主循环的空闲巡检间隔（用于回收过期客户端）。
const UDP_SWEEP_INTERVAL: Duration = Duration::from_millis(200);
/// TCP accept 的授权复核间隔：撤销/停用后最多等待这么久就停止接受新连接。
const TCP_REVALIDATE_INTERVAL: Duration = Duration::from_millis(200);
/// UDP 回包泵的轮询间隔：到期后检查客户端是否已空闲。
const UDP_PUMP_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// 停止信号：撤销/停用/卸载时通知所有转发循环退出。
#[derive(Clone)]
struct Shutdown {
    tx: watch::Sender<bool>,
    /// 保留一个接收端，`send` 在没有接收端时会失败并丢弃新值。
    _keepalive: watch::Receiver<bool>,
}

impl Shutdown {
    fn new() -> Self {
        let (tx, rx) = watch::channel(false);
        Self { tx, _keepalive: rx }
    }

    fn close(&self) {
        let _ = self.tx.send(true);
    }

    /// 等待停止信号；已经停止时立即返回。
    async fn cancelled(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.changed().await;
    }
}

/// 正在运行的声明式服务集合。Drop 时立即中止所有转发任务。
pub struct DeclarativeRuntime {
    tasks: Vec<JoinHandle<()>>,
    service_count: usize,
    shutdown: Shutdown,
}

impl DeclarativeRuntime {
    /// 校验权限并绑定所有本机监听端口；任一失败时不会留下半启动服务。
    pub async fn start(plugin: &LoadedPlugin) -> Result<Self, RuntimeError> {
        plugin.revalidate()?;
        plugin.require_runtime(mhop_plugin::Runtime::Declarative)?;
        plugin.require("network.service.register")?;
        plugin.require("network.connect")?;
        let config = plugin
            .manifest()
            .declarative
            .as_ref()
            .ok_or_else(|| RuntimeError::Config("missing [declarative]".into()))?;

        enum Prepared {
            Tcp(TcpListener, SocketAddr),
            Udp(UdpSocket, SocketAddr),
        }

        let mut prepared = Vec::with_capacity(config.services.len());
        for service in &config.services {
            let target =
                tokio::net::lookup_host((service.target_host.as_str(), service.target_port))
                    .await
                    .map_err(|e| {
                        RuntimeError::Backend(format!(
                            "declarative service {} target lookup failed: {e}",
                            service.name
                        ))
                    })?
                    .next()
                    .ok_or_else(|| {
                        RuntimeError::Backend(format!(
                            "declarative service {} target has no address",
                            service.name
                        ))
                    })?;
            match service.protocol {
                ServiceProtocol::Tcp => {
                    let listener = TcpListener::bind(("127.0.0.1", service.listen_port))
                        .await
                        .map_err(|e| {
                            RuntimeError::Backend(format!(
                                "declarative service {} cannot bind 127.0.0.1:{}: {e}",
                                service.name, service.listen_port
                            ))
                        })?;
                    prepared.push(Prepared::Tcp(listener, target));
                }
                ServiceProtocol::Udp => {
                    let local = UdpSocket::bind(("127.0.0.1", service.listen_port))
                        .await
                        .map_err(|e| {
                            RuntimeError::Backend(format!(
                                "declarative service {} cannot bind UDP 127.0.0.1:{}: {e}",
                                service.name, service.listen_port
                            ))
                        })?;
                    prepared.push(Prepared::Udp(local, target));
                }
            }
        }

        let service_count = prepared.len();
        let mut tasks = Vec::with_capacity(service_count);
        let shutdown = Shutdown::new();
        let plugin = plugin.clone();
        for item in prepared {
            match item {
                Prepared::Tcp(listener, target) => {
                    tasks.push(tokio::spawn(serve_tcp(
                        listener,
                        target,
                        plugin.clone(),
                        shutdown.clone(),
                    )));
                }
                Prepared::Udp(local, target) => {
                    tasks.push(tokio::spawn(serve_udp(
                        local,
                        target,
                        plugin.clone(),
                        shutdown.clone(),
                    )));
                }
            }
        }
        Ok(Self {
            tasks,
            service_count,
            shutdown,
        })
    }

    pub fn service_count(&self) -> usize {
        self.service_count
    }

    /// 停止全部转发并**等待**资源回收完成。
    ///
    /// 与 `Drop` 的区别：`Drop` 只能取消任务（异步、不可等待），这里会等到
    /// 监听端口与已打开连接真正释放，调用方可以据此断言“端口已归还”。
    pub async fn shutdown(mut self) {
        self.shutdown.close();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for DeclarativeRuntime {
    fn drop(&mut self) {
        self.shutdown.close();
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn serve_tcp(
    listener: TcpListener,
    target: SocketAddr,
    plugin: LoadedPlugin,
    shutdown: Shutdown,
) {
    let mut connections = JoinSet::new();
    let mut tick = tokio::time::interval(TCP_REVALIDATE_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tick.tick() => {
                if plugin.revalidate().is_err() { break; }
            }
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                let Ok((mut inbound, _)) = accepted else { break; };
                if plugin.revalidate().is_err() { break; }
                connections.spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(target).await {
                        let _ = copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        }
    }
    connections.shutdown().await;
}

/// 一个 UDP 客户端对应的上游 socket。
///
/// 每个客户端一个独立的上游 socket：上游看到的是不同的源端口，回包也能
/// 准确回到发起者。用单个 `last_peer` 转发会把不同客户端的数据串流。
struct UdpPeer {
    upstream: UdpSocket,
    last_seen: Arc<Mutex<Instant>>,
}

impl UdpPeer {
    fn touch(&self) {
        if let Ok(mut seen) = self.last_seen.lock() {
            *seen = Instant::now();
        }
    }

    fn expired(&self) -> bool {
        self.last_seen
            .lock()
            .map(|seen| seen.elapsed() > UDP_PEER_IDLE_TIMEOUT)
            .unwrap_or(true)
    }
}

/// UDP 主循环收到的事件。
enum UdpEvent {
    Datagram(usize, SocketAddr),
    /// 回包泵交回给本地客户端的数据。
    Reply(SocketAddr, Vec<u8>),
    Sweep,
    Closed,
}

async fn serve_udp(local: UdpSocket, target: SocketAddr, plugin: LoadedPlugin, shutdown: Shutdown) {
    let mut peers: HashMap<SocketAddr, Arc<UdpPeer>> = HashMap::new();
    // 本地 socket **只**由本循环持有：回包泵通过通道把数据交回来，避免泵
    // 任务把监听 socket 的引用拖住，导致端口在插件停止后仍然被占用。
    let (reply_tx, mut reply_rx) = mpsc::channel::<(SocketAddr, Vec<u8>)>(MAX_UDP_PEERS);
    // 回包泵由 JoinSet 持有：本循环退出时（撤销/停用/停止）泵任务一并取消，
    // 它们持有的上游 socket 随之关闭。
    let mut pumps = JoinSet::new();
    let mut sweep = tokio::time::interval(UDP_SWEEP_INTERVAL);
    let mut local_buf = [0u8; UDP_BUFFER];
    loop {
        let event = tokio::select! {
            _ = shutdown.cancelled() => UdpEvent::Closed,
            _ = sweep.tick() => UdpEvent::Sweep,
            reply = reply_rx.recv() => match reply {
                Some((client, data)) => UdpEvent::Reply(client, data),
                None => UdpEvent::Closed,
            },
            received = local.recv_from(&mut local_buf) => match received {
                Ok((n, client)) => UdpEvent::Datagram(n, client),
                Err(_) => UdpEvent::Closed,
            },
        };
        match event {
            UdpEvent::Closed => break,
            UdpEvent::Sweep => {
                // 撤销/停用复核只在 200ms 巡检时做一次（与 TCP 路径同一节拍）。
                // 过去放在循环顶部，等于每收一个数据报就读一次 Registry 磁盘文件 +
                // 解析 JSON，转发路径被磁盘 I/O 拖着走。
                if plugin.revalidate().is_err() {
                    break;
                }
                // 空闲巡检：回收超时客户端，避免上游 socket 无限累积。
                peers.retain(|_, peer| !peer.expired());
                while pumps.try_join_next().is_some() {}
                continue;
            }
            UdpEvent::Reply(client, data) => {
                let _ = local.send_to(&data, client).await;
                continue;
            }
            UdpEvent::Datagram(n, client) => {
                if !peers.contains_key(&client) && peers.len() >= MAX_UDP_PEERS {
                    tracing::warn!(
                        peer = %client,
                        limit = MAX_UDP_PEERS,
                        "declarative UDP 客户端数量达到上限，丢弃新的报文"
                    );
                    continue;
                }
                let peer = match peers.get(&client) {
                    Some(peer) => peer.clone(),
                    None => {
                        let bind = if target.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        };
                        let Ok(upstream) = UdpSocket::bind(bind).await else {
                            continue;
                        };
                        if upstream.connect(target).await.is_err() {
                            continue;
                        }
                        let peer = Arc::new(UdpPeer {
                            upstream,
                            last_seen: Arc::new(Mutex::new(Instant::now())),
                        });
                        peers.insert(client, peer.clone());
                        pumps.spawn(pump_udp_upstream(
                            peer.clone(),
                            client,
                            reply_tx.clone(),
                            shutdown.clone(),
                        ));
                        peer
                    }
                };
                peer.touch();
                if peer.upstream.send(&local_buf[..n]).await.is_err() {
                    peers.remove(&client);
                }
            }
        }
    }
    pumps.shutdown().await;
}

/// 把某个客户端的上游回包送回该客户端（经由主循环，本地 socket 不共享）。
async fn pump_udp_upstream(
    peer: Arc<UdpPeer>,
    client: SocketAddr,
    reply_tx: mpsc::Sender<(SocketAddr, Vec<u8>)>,
    shutdown: Shutdown,
) {
    let mut buf = [0u8; UDP_BUFFER];
    loop {
        let received = tokio::select! {
            _ = shutdown.cancelled() => return,
            received = tokio::time::timeout(
                UDP_PUMP_POLL_INTERVAL,
                peer.upstream.recv(&mut buf),
            ) => match received {
                Ok(value) => value,
                Err(_) => {
                    // 没有回包：检查这个客户端是否已经空闲超时。
                    if peer.expired() {
                        return;
                    }
                    continue;
                }
            },
        };
        match received {
            Ok(n) => {
                if reply_tx.send((client, buf[..n].to_vec())).await.is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}
