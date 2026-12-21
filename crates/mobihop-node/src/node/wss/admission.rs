//! WSS 配置代次及可撤销的实际路由链路。接链判定和凭据轮换共享短时同步锁。
use super::*;
use mobihop_transport::{BoxFuture, TransportError};

#[derive(Clone, Default)]
pub(in crate::node) struct SharedSettings(Arc<StdMutex<Option<Arc<Epoch>>>>);

pub(in crate::node) struct Epoch {
    pub(in crate::node) peers: Vec<WsPeer>,
    pub(super) cred: NetCredential,
    /// PLAT-3：WSS 建链认证总时限 / 心跳配置（随配置代次一起更新）。
    pub(super) auth_timeout: Duration,
    pub(super) ping_interval: Option<Duration>,
    pub(super) ping_timeout: Duration,
    pins: HashMap<NodeId, [u8; 32]>,
    relays: HashSet<NodeId>,
    revoked: watch::Sender<bool>,
}

impl SharedSettings {
    pub(in crate::node) fn update(&self, config: &Config, self_id: NodeId) {
        let epoch = Arc::new(Epoch {
            peers: build_ws_peers(config, self_id),
            cred: NetCredential::new(&config.network_name, &config.psk),
            auth_timeout: config.ws_auth_timeout(),
            ping_interval: config.ws_ping_interval(),
            ping_timeout: config.ws_ping_timeout(),
            pins: config
                .seeds
                .iter()
                .filter_map(|s| {
                    Some((
                        parse_node_id(&s.node_id).ok()?,
                        crate::config::parse_hex_array::<32>(s.identity_pubkey.as_deref()?).ok()?,
                    ))
                })
                .collect(),
            relays: config
                .relays
                .iter()
                .filter_map(|r| parse_node_id(&r.node_id).ok())
                .collect(),
            revoked: watch::channel(false).0,
        });
        let mut current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = current.replace(epoch) {
            old.revoked.send_replace(true);
        }
    }

    pub(in crate::node) fn snapshot(&self) -> Option<Arc<Epoch>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 守卫只跨 Router 安装点内的同步写入；不跨 await。
    pub(super) fn guard(
        &self,
        epoch: &Arc<Epoch>,
    ) -> Option<std::sync::MutexGuard<'_, Option<Arc<Epoch>>>> {
        let current = self.0.lock().unwrap_or_else(|e| e.into_inner());
        current
            .as_ref()
            .is_some_and(|x| Arc::ptr_eq(x, epoch))
            .then_some(current)
    }
}

impl Epoch {
    pub(super) fn allows_identity(&self, local: NodeId, peer: NodeId, pk: &[u8; 32]) -> bool {
        peer != local
            && !peer.is_broadcast()
            && !self.relays.contains(&peer)
            && self.pins.get(&peer).is_none_or(|pin| pin == pk)
    }
}

pub(super) fn same_link(a: Option<&Arc<dyn PeerLink>>, b: Option<&Arc<dyn PeerLink>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        _ => false,
    }
}

pub(super) struct BoundLink<L> {
    inner: Arc<L>,
    direction: WssDirection,
    revoked: watch::Receiver<bool>,
    /// 入站直到 CONFIRM 已刷入这条 TLS 连接才开放业务帧；确认失败或任务取消即关链。
    ready: Option<watch::Receiver<bool>>,
}

impl<L> BoundLink<L> {
    pub(super) fn new(
        inner: Arc<L>,
        direction: WssDirection,
        epoch: &Epoch,
        ready: Option<watch::Receiver<bool>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            direction,
            revoked: epoch.revoked.subscribe(),
            ready,
        })
    }

    async fn io<T>(
        &self,
        op: impl Future<Output = Result<T, TransportError>>,
    ) -> Result<T, TransportError> {
        let mut revoked = self.revoked.clone();
        tokio::select! { biased;
            _ = revoked.wait_for(|stopped| *stopped) => Err(TransportError::Closed),
            result = async {
                if let Some(rx) = self.ready.as_ref().filter(|rx| !*rx.borrow()) {
                    rx.clone().wait_for(|ready| *ready).await.map_err(|_| TransportError::Closed)?;
                }
                op.await
            } => result,
        }
    }
}

impl<L: PeerLink> PeerLink for BoundLink<L> {
    fn wss_direction(&self) -> Option<WssDirection> {
        Some(self.direction)
    }
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>> {
        Box::pin(self.io(self.inner.recv()))
    }
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(self.io(self.inner.send(frame)))
    }
}
