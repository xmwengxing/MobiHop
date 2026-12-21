//! 正常认证、跨版本、换钥与链路收敛。双方握手必须并行驱动；所有 I/O 均有测试时限。
use super::*;
use mobihop_transport::{LinkConfig, MemoryNetwork};

const LIMIT: Duration = Duration::from_secs(8);

async fn bounded<T>(op: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, op)
        .await
        .expect("本地 WSS 用例超时")
}

fn config() -> Config {
    toml::from_str("network_name='fixture'\npsk='wss-test-only'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n").unwrap()
}

async fn node() -> (Router, mpsc::Receiver<Bytes>, Arc<AuthCtx>) {
    let identity = IdentityKey::generate();
    let (router, rx) = Router::new(
        IdentityKey::from_bytes(&identity.to_bytes()),
        TunnelKey::generate(),
    )
    .unwrap();
    let (hub, _) = UdpHub::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let settings = SharedSettings::default();
    settings.update(&config(), identity.node_id());
    let ctx = AuthCtx {
        self_id: identity.node_id(),
        identity: Arc::new(identity),
        hub: Arc::new(hub),
        settings,
        policy: Default::default(),
        inbound_permits: Arc::new(tokio::sync::Semaphore::new(MAX_INBOUND_AUTH)),
    };
    (router, rx, Arc::new(ctx))
}

async fn listener() -> Arc<WsListener> {
    let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../mobihop-relay/tests/data");
    Arc::new(
        WsListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            data.join("localhost.cert.pem"),
            data.join("localhost.key.pem"),
        )
        .await
        .unwrap(),
    )
}

fn endpoint(listener: &WsListener, remote: NodeId) -> WsPeer {
    WsPeer {
        node_id: remote,
        url: format!("wss://{}", listener.local_addr()),
        udp_addr: listener.local_addr(),
        connect_ip: None,
        pin: None,
        insecure: true,
        ws_only: false,
        outbound_required: false,
        initiator: true,
        is_relay: false,
    }
}

async fn dial(
    listener: &WsListener,
    client: &AuthCtx,
    server: &AuthCtx,
    router: &Router,
) -> (Result<ClientWsLink>, Result<InboundAdoption, &'static str>) {
    let peer = endpoint(listener, server.self_id);
    let epoch = client.settings.snapshot().unwrap();
    bounded(async {
        tokio::join!(connect_authenticated(&peer, client, &epoch), async {
            inbound_link(listener.accept().await.unwrap(), router, server).await
        })
    })
    .await
}

fn frame(src: NodeId, dst: NodeId, data: &[u8]) -> Bytes {
    let mut bytes = Vec::new();
    encode_frame(
        &Header::new(MessageType::Data, src, dst, 1, data.len() as u16),
        data,
        &mut bytes,
    )
    .unwrap();
    bytes.into()
}

#[tokio::test]
async fn authorized_duplicate_only_one_confirm_and_bidirectional_delivery() {
    let (router, mut rx, server) = node().await;
    let (_, _, client) = node().await;
    let l = listener().await;
    let (a, b) = tokio::join!(
        dial(&l, &client, &server, &router),
        dial(&l, &client, &server, &router)
    );
    assert_eq!(
        [a.1, b.1]
            .iter()
            .filter(|r| **r == Ok(InboundAdoption::Adopted))
            .count(),
        1
    );
    assert_eq!(
        [a.1, b.1]
            .iter()
            .filter(|r| **r == Ok(InboundAdoption::KeptExisting))
            .count(),
        1
    );
    assert_ne!(a.0.is_ok(), b.0.is_ok());
    let leg = a.0.or(b.0).unwrap();
    let inbound = frame(client.self_id, server.self_id, b"from dialer");
    bounded(leg.send(inbound.clone())).await.unwrap();
    assert_eq!(bounded(rx.recv()).await.unwrap(), inbound);
    let outbound = frame(server.self_id, client.self_id, b"from listener");
    bounded(router.send_frame(outbound.clone())).await.unwrap();
    bounded(async { while leg.recv().await.unwrap() != outbound {} }).await;
    assert_eq!(router.link_count().await, 1);
    assert_eq!(
        router
            .current_link(client.self_id)
            .await
            .unwrap()
            .wss_direction(),
        Some(WssDirection::Inbound)
    );
    router.shutdown_and_wait().await;
}

#[tokio::test]
async fn legacy_framing_never_installs_or_replaces() {
    let (router, _, server) = node().await;
    let (_, _, client) = node().await;
    let l = listener().await;
    let peer = endpoint(&l, server.self_id);
    for existing in [false, true] {
        let (old, _other) =
            MemoryNetwork::new(38).add_link(server.self_id, client.self_id, LinkConfig::default());
        if existing {
            router
                .add_link(client.self_id, Arc::new(old))
                .await
                .unwrap();
        }
        let before = router.current_link(client.self_id).await;
        let (outcome, _legacy) = bounded(async {
            tokio::join!(
                async { inbound_link(l.accept().await.unwrap(), &router, &server).await },
                async {
                    // 同一节点以旧版本的正常首帧连接，不改写或伪造身份。
                    let c = ClientWsLink::connect(&peer.url, None, true).await.unwrap();
                    c.send(frame(client.self_id, server.self_id, b"legacy"))
                        .await
                        .unwrap();
                    c
                }
            )
        })
        .await;
        assert_eq!(outcome, Err("认证协议不符（旧版或未认证对端）"));
        assert!(same_link(
            before.as_ref(),
            router.current_link(client.self_id).await.as_ref()
        ));
    }
    let epoch = client.settings.snapshot().unwrap();
    let (outbound, _) = bounded(async {
        tokio::join!(connect_authenticated(&peer, &client, &epoch), async {
            let legacy = l.accept().await.unwrap();
            legacy.recv().await
        })
    })
    .await;
    assert!(outbound.is_err(), "新版拨号不能回退旧协议");
    router.shutdown_and_wait().await;
}

#[tokio::test]
async fn wrong_network_name_psk_or_pinned_key_never_install() {
    let (router, _, server) = node().await;
    let (_, _, client) = node().await;
    let l = listener().await;
    let mut other_name = config();
    other_name.network_name.push('2');
    let mut other_psk = config();
    other_psk.psk.push('2');
    for config in [other_name, other_psk] {
        client.settings.update(&config, client.self_id);
        let (c, s) = dial(&l, &client, &server, &router).await;
        assert!(c.is_err() && s.is_err());
        assert!(!router.has_link(client.self_id).await);
    }
    let mut cfg = config();
    cfg.seeds = toml::from_str::<Config>(&format!("network_name='fixture'\npsk='wss-test-only'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'\n[[seeds]]\nnode_id='{}'\nidentity_pubkey='{}'\naddr='127.0.0.1:9001'",client.self_id,crate::config::hex_encode(&server.identity.public().to_bytes()))).unwrap().seeds;
    client.settings.update(&config(), client.self_id);
    server.settings.update(&cfg, server.self_id);
    let (c, s) = dial(&l, &client, &server, &router).await;
    assert!(c.is_err() && s.is_err());
    assert!(!router.has_link(client.self_id).await);
}

#[tokio::test]
async fn inbound_only_replaces_the_measured_degraded_link() {
    let (router, _, server) = node().await;
    let (_, _, client) = node().await;
    let l = listener().await;
    let id = client.self_id;
    let (old, _other) = MemoryNetwork::new(14).add_link(server.self_id, id, LinkConfig::default());
    let old: Arc<dyn PeerLink> = Arc::new(old);
    router.add_link(id, old.clone()).await.unwrap();
    let observe = |link: &Arc<dyn PeerLink>, loss| {
        for _ in 0..3 {
            server.policy.lock().unwrap().observe_link(
                id,
                link,
                TransportKind::Udp,
                loss,
                20,
                Some(25),
            );
        }
    };
    observe(&old, 0.0);
    let (c, s) = dial(&l, &client, &server, &router).await;
    assert!(c.is_err());
    assert_eq!(s, Ok(InboundAdoption::KeptExisting));
    observe(&old, 0.8);
    let (fresh, _fresh_other) =
        MemoryNetwork::new(15).add_link(server.self_id, id, LinkConfig::default());
    let fresh: Arc<dyn PeerLink> = Arc::new(fresh);
    router.replace_link(id, fresh.clone()).await.unwrap();
    let (c, s) = dial(&l, &client, &server, &router).await;
    assert!(c.is_err());
    assert_eq!(s, Ok(InboundAdoption::KeptExisting));
    assert!(same_link(
        Some(&fresh),
        router.current_link(id).await.as_ref()
    ));
    // 为新链路积累足够坏窗（含上一轮切换的冷却）。
    for _ in 0..6 {
        observe(&fresh, 0.8);
    }
    let (c, s) = dial(&l, &client, &server, &router).await;
    assert_eq!(s, Ok(InboundAdoption::ReplacedExisting));
    assert!(c.is_ok());
    router.shutdown_and_wait().await;
}

#[tokio::test]
async fn rotation_rejects_in_flight_proof_and_interrupts_installed_link() {
    let (router, _, server) = node().await;
    let (_, _, client) = node().await;
    let l = listener().await;
    let old = client.settings.snapshot().unwrap();
    let peer = endpoint(&l, server.self_id);
    let mut rotated = config();
    rotated.psk.push('2');
    let (s, c) = bounded(async {
        tokio::join!(
            async { inbound_link(l.accept().await.unwrap(), &router, &server).await },
            async {
                let leg = ClientWsLink::connect(&peer.url, None, true).await.unwrap();
                let nonce = decode_challenge(&leg.recv_raw().await.unwrap()).unwrap();
                server.settings.update(&rotated, server.self_id);
                answer_challenge(&leg, server.self_id, &client, &old, nonce).await
            }
        )
    })
    .await;
    assert!(c.is_err());
    assert_eq!(s, Ok(InboundAdoption::KeptExisting));
    assert!(!router.has_link(client.self_id).await);
    client.settings.update(&rotated, client.self_id);
    let (_c, s) = dial(&l, &client, &server, &router).await;
    assert_eq!(s, Ok(InboundAdoption::Adopted));
    let installed = router.current_link(client.self_id).await.unwrap();
    server.settings.update(&config(), server.self_id);
    assert!(
        bounded(installed.send(frame(server.self_id, client.self_id, b"expired")))
            .await
            .is_err()
    );
    bounded(async {
        while router.has_link(client.self_id).await {
            tokio::task::yield_now().await;
        }
    })
    .await;
    assert!(dial(&l, &client, &server, &router).await.0.is_err());
    client.settings.update(&config(), client.self_id);
    assert!(dial(&l, &client, &server, &router).await.0.is_ok());
}

#[tokio::test]
async fn pending_handshake_uses_shared_budget_then_releases_it() {
    let (router, _, server) = node().await;
    let (_, _, client) = node().await;
    let first = listener().await;
    let second = listener().await;
    // 在内存中保留其它测试许可，只开一条静默 TCP，不产生连接洪泛。
    let _held = server
        .inbound_permits
        .acquire_many((MAX_INBOUND_AUTH - 1) as u32)
        .await
        .unwrap();
    let t1 = tokio::spawn(accept_loop(first.clone(), router.clone(), server.clone()));
    let t2 = tokio::spawn(accept_loop(second.clone(), router.clone(), server.clone()));
    let _idle = tokio::net::TcpStream::connect(first.local_addr())
        .await
        .unwrap();
    bounded(async {
        while server.inbound_permits.available_permits() != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    let peer = endpoint(&second, server.self_id);
    let epoch = client.settings.snapshot().unwrap();
    assert!(bounded(connect_authenticated(&peer, &client, &epoch))
        .await
        .is_err());
    assert!(!router.has_link(client.self_id).await);
    bounded(async {
        while server.inbound_permits.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(bounded(connect_authenticated(&peer, &client, &epoch))
        .await
        .is_ok());
    t1.abort();
    t2.abort();
    router.shutdown_and_wait().await;
}
