//! 统一链路抽象 `PeerLink`：到单个对端的原始帧收发。
//!
//! 用 boxed future 保证 dyn 兼容（路由层以 `Arc<dyn PeerLink>` 持有每个邻居链路）。
//! 帧为完整线速报文（32B 头 + 载荷）；中继只读头部、零拷贝转发，绝不解密载荷。

use std::future::Future;
use std::pin::Pin;

use bytes::Bytes;

use crate::error::TransportError;

/// 装箱的 Send future（dyn 兼容辅助别名）。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 当前路由链路所用的 WSS 方向；随安装的链路一起更换，不另存来源表。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WssDirection {
    Inbound,
    Outbound,
}

/// 链路的底层传输种类（供控制面显示「直连模式」：UDP/TCP/WSS + 地址族）。
///
/// 默认 [`LinkTransportKind::Other`]：内存/测试链路与中继房间虚拟链路都不冒充
/// 真实网络传输；只有真实 socket 实现（UDP Hub、专用 UDP、TCP、WSS）显式声明。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkTransportKind {
    Udp,
    Tcp,
    Ws,
    Other,
}

/// 到单个对端的双向链路。
pub trait PeerLink: Send + Sync {
    fn wss_direction(&self) -> Option<WssDirection> {
        None
    }

    /// 该链路的底层传输种类（默认 `Other`，真实网络实现显式覆盖）。
    fn transport_kind(&self) -> LinkTransportKind {
        LinkTransportKind::Other
    }

    /// 向对端发送一个完整帧。
    fn send(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>>;

    /// PLAT-3：批量发送同一路由批次内的帧（默认逐帧调用 [`PeerLink::send`]）。
    ///
    /// UDP 链路会合并为一次 `sendmmsg`；其它链路保持逐帧语义。
    fn send_batch(&self, frames: Vec<Bytes>) -> BoxFuture<'_, Result<(), TransportError>> {
        Box::pin(async move {
            for frame in frames {
                self.send(frame).await?;
            }
            Ok(())
        })
    }

    /// 借用切片版的批量发送：避免调用方在主路径上预先克隆 `Vec<Bytes>`。
    ///
    /// 默认按切片逐帧克隆（仅引用计数）并委托 [`PeerLink::send_batch`]，
    /// 保持现有自定义 `PeerLink` 实现的向后兼容；UDP 链路（`HubLink` /
    /// `DedicatedUdpLink`）重写为直接借用切片执行 `sendmmsg`（零额外分配）。
    fn send_batch_ref<'a>(
        &'a self,
        frames: &'a [Bytes],
    ) -> BoxFuture<'a, Result<(), TransportError>> {
        Box::pin(async move {
            for frame in frames {
                self.send(frame.clone()).await?;
            }
            Ok(())
        })
    }

    /// 向对端发送一个**探测帧**（P1.6b）：链路层可让它走「当前并不新鲜」的直连入口。
    ///
    /// 背景：双入口链路的出口按「直连入站新鲜度」自愈，而新鲜度**只由对端的直连入站刷新**。
    /// 一旦两端都因不新鲜而改走中继，就没有任何帧走直连 ⇒ 两边的直连入口永远凉，
    /// 互相把对方锁死在中继上（真机实测：`路径档位=direct` 但出口 82% 走中继）。
    /// 路由层每个 maintenance tick 的活性 Ping 走这里：即使判定为「不新鲜」也尝试直连，
    /// 对端收到后其直连入口立刻变新鲜，双方在 1 个 RTT 内回到直连。
    ///
    /// 默认实现等同于 [`PeerLink::send`]；只有具备「直连 + 中继」双入口的链路才需要特化。
    /// 探测帧必须**幂等或可丢弃**（Ping 符合：丢一个只影响丢包统计）。
    fn send_probe(&self, frame: Bytes) -> BoxFuture<'_, Result<(), TransportError>> {
        self.send(frame)
    }

    /// 从对端接收一个完整帧（阻塞至有帧或链路关闭）。
    fn recv(&self) -> BoxFuture<'_, Result<Bytes, TransportError>>;

    /// PLAT-3：批量接收（最多 `max` 帧，阻塞至至少有一帧）。默认只返回一帧。
    fn recv_batch(&self, max: usize) -> BoxFuture<'_, Result<Vec<Bytes>, TransportError>> {
        Box::pin(async move {
            let _ = max;
            Ok(vec![self.recv().await?])
        })
    }

    /// 对端的传输层地址（若有）。
    ///
    /// 用于链路失效时清理传输层的地址条目（`UdpHub` 的 peers 表）：
    /// 若地址条目残留，对方重新上线后的首帧会被投进「死链路」的通道，
    /// 从此不再触发入站发现 → 启动期互等死锁。
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        None
    }

    /// 该链路是否为**经中继的「只出不进」腿**（P1.5b）。
    ///
    /// `true` 表示：出站帧经此链路发往中继，由中继盲转发给目的节点；入站帧由
    /// **中继自身那条链路**接收（`UdpHub` 按地址只维护一份接收通道，两条链路若
    /// 共享同一地址的 `rx`，各自的 `recv_loop` 会竞争，每帧只有一个赢家）。
    ///
    /// 路由层据此：跳过「按链路活性」摘除（它天生收不到帧）并把路径档位判为 `relay`。
    fn is_relayed(&self) -> bool {
        false
    }

    /// P1.5b：让双入口链路**立刻**放弃当前直连入口（出口回中继）。
    ///
    /// 由路由层在「双向活性失效」（连续收不到对端 Pong）时调用：单向可达不算活着，
    /// 只看入站帧新鲜度会把「本机发得出去、对端收不到」误判为健康
    /// （真机：切断后 B 的帧仍能到达，出口因此永不回落，断流 34s）。
    /// 返回是否真的发生了降级（纯直连 / 已降级链路返回 false，避免重复日志）。
    fn demote_direct(&self) -> bool {
        false
    }

    /// 该链路是否允许承载**第三方来源**的转发帧（多跳中继）。
    ///
    /// 默认允许；边缘房间等由中继服务强制「连接身份 == 帧源地址」的链路必须
    /// 返回 `false`：它只能作为本机到对端的单跳直发通道，既不能转发别人的帧，
    /// 也不应作为邻居声明扩散给其它节点当跳板。
    fn is_transit_capable(&self) -> bool {
        true
    }

    /// P1.5b：该链路是否已有可用的中继兜底（双入口 / 纯中继腿）。
    ///
    /// 路由层据此放宽对端级活性：有兜底的链路不应因「某个入口短暂安静」被拆掉，
    /// 否则会拆链→重建→再拆（真机 4–5s 抖动环）。
    fn has_fallback(&self) -> bool {
        false
    }

    /// P1.5b：最近一帧是否从**直连入口**进来（中继/双入口链路才有区分）。
    ///
    /// 路由层据此判定「本机 Ping 走直连时对端是否能回」：经中继回来的 Pong 不算
    /// 直连存活（真机：切断后中继 Pong 仍到，会把直连误判为健康）。
    fn last_ingress_direct(&self) -> bool {
        true
    }
}
