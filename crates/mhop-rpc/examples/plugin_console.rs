//! Phase 6 手工验收服务器：安装 `examples/plugins/hello-ui` 后启动控制台。
//!
//! 运行：
//! ```text
//! cargo run -p mhop-rpc --example plugin_console
//! ```
//! 打开输出的 `http://127.0.0.1:19901/#plugins`，在 Token 对话框粘贴输出中的
//! 演示 Token，然后打开 Hello UI。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use mhop_rpc::server::{build_router, ApiState, NodeView};
use mhop_rpc::{PluginStore, TokenAuth};
use mobihop_crypto::identity::{IdentityKey, TunnelKey};
use mobihop_proto::NodeId;
use mobihop_routing::descriptor::NodeDescriptor;

const TOKEN: &str = "phase6-demo-token";
const PLUGIN_ID: &str = "com.example.hello-ui";

struct DemoView {
    node_id: NodeId,
    descriptors: Vec<NodeDescriptor>,
}

#[async_trait::async_trait]
impl NodeView for DemoView {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn network_name(&self) -> String {
        "phase6-demo-net".into()
    }

    fn nat_type(&self) -> Option<String> {
        Some("cone".into())
    }

    async fn descriptors(&self) -> Vec<NodeDescriptor> {
        self.descriptors.clone()
    }

    fn next_hop(&self, target: NodeId) -> Option<NodeId> {
        (target != self.node_id).then_some(target)
    }

    fn routes(&self) -> Vec<(ipnet::IpNet, NodeId)> {
        vec![("10.77.0.1/32".parse().unwrap(), self.node_id)]
    }

    fn traffic(&self) -> (u64, u64) {
        (1024, 4096)
    }
}

fn demo_dir() -> PathBuf {
    std::env::temp_dir().join(format!("mh-rpc-phase6-demo-{}", std::process::id()))
}

fn install_demo(data_dir: &std::path::Path) {
    let source = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/hello-ui");
    let store = PluginStore::new(data_dir);
    if store.get(PLUGIN_ID).unwrap().is_none() {
        store.install(&source).expect("安装 Hello UI 示例失败");
    }
    store
        .enable(PLUGIN_ID, true, &[], true)
        .expect("启用 Hello UI 示例失败");
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let data_dir = demo_dir();
    let _ = std::fs::remove_dir_all(&data_dir);
    install_demo(&data_dir);

    let identity = IdentityKey::generate();
    let tunnel = TunnelKey::generate();
    let mut desc = NodeDescriptor::new(&identity, &tunnel);
    desc.virtual_ipv4 = Some("10.77.0.1".parse().unwrap());
    let view = Arc::new(DemoView {
        node_id: identity.node_id(),
        descriptors: vec![desc],
    });
    let state = ApiState::new(view, TokenAuth::new(TOKEN));
    state.attach_plugins(&data_dir);

    let listen: SocketAddr = "127.0.0.1:19901".parse().unwrap();
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let addr = listener.local_addr()?;
    println!("Phase 6 demo: http://{addr}/#plugins");
    println!("Token: {TOKEN}");
    println!("data_dir: {}", data_dir.display());
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
