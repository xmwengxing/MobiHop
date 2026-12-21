//! ISS-P2-09：TUN 写失败必须**可见**（计数器 + 日志），不得静默退出。
//!
//! 背景：解密后的入站包写回 TUN 的协程此前是
//! `if tun.send(packet).await.is_err() { break; }` —— 既不计数也不打日志。
//! TUN 设备被拔出 / 驱动异常时表现为「上行静默失效」，排障时看不到任何痕迹
//! （与出站侧 [`mobihop_dataplane::engine::DropReason`] 的丢弃计数不对称）。
//!
//! 现在：写失败计入 `mobihop_dataplane::engine::tun_write_errors()` 并记 error 日志。

use std::sync::Arc;

use bytes::Bytes;
use mobihop_dataplane::engine::{tun_write_errors, tun_write_loop};
use mobihop_dataplane::error::DataPlaneError;
use mobihop_dataplane::tun::TunDevice;
use mobihop_transport::BoxFuture;
use tokio::sync::mpsc;

/// 恒定失败的 TUN 设备（模拟设备被拔出 / 驱动异常）。
struct FailingTun;

impl TunDevice for FailingTun {
    fn name(&self) -> &str {
        "failing0"
    }

    fn recv(&self) -> BoxFuture<'_, Result<Bytes, DataPlaneError>> {
        Box::pin(async { Err(DataPlaneError::Tun("设备不存在".into())) })
    }

    fn send(&self, _packet: Bytes) -> BoxFuture<'_, Result<(), DataPlaneError>> {
        Box::pin(async { Err(DataPlaneError::Tun("写入失败（模拟设备拔出）".into())) })
    }
}

#[tokio::test]
async fn tun_write_failure_is_counted_and_visible() {
    let before = tun_write_errors();
    let (tx, rx) = mpsc::channel::<Bytes>(4);
    tx.send(Bytes::from_static(&[0x45, 0, 0, 20]))
        .await
        .unwrap();
    drop(tx);

    // 写协程遇到错误必须退出（设备已不可用），且错误必须被计数。
    tun_write_loop(Arc::new(FailingTun), rx).await;

    assert_eq!(
        tun_write_errors(),
        before + 1,
        "TUN 写失败必须计数（此前静默 break，排障无迹可寻）"
    );
}
