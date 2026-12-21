//! 数据目录单实例锁（Harmony H1）。
//!
//! **问题**：同一数据目录的**第二个**节点实例启动时，会先执行 reconcile
//! 「清理上次残留」—— 那会把**正在运行的第一个实例**的 TUN / 路由拆掉
//! （实测：H1 真机验收时，桥接进程与节点进程同目录 → 桥接一启动就把
//! 节点的 TUN 拆了，节点随即 `InterfaceDown`）。
//!
//! **解法**：在 reconcile 清理**之前**抢一把**文件锁**（跨平台）：
//! - 抢到 ⇒ 本进程是该数据目录的**唯一实例**，可以安全地清理残留；
//! - 抢不到 ⇒ **拒绝启动**并给出明确错误（让操作者先停掉旧实例）。
//!
//! **锁语义**：文件锁随进程退出自动释放（Windows 依赖句柄，Unix 依赖进程退出），
//! **不会**留下「需要手动删除的锁文件」这类脏状态 —— 故用**真实文件锁**
//! 而非「锁文件存在即判定占用」的朴素做法（后者在 kill -9 后会永久卡死）。

use std::fs::{File, OpenOptions, TryLockError};
use std::path::Path;

/// 数据目录单实例锁的持有者（**Drop 时自动释放**）。
#[derive(Debug)]
pub struct InstanceLock {
    /// 锁文件（保持打开 ⇒ 锁持续存在）。
    _file: File,
    /// 锁文件路径（便于诊断信息）。
    path: std::path::PathBuf,
}

impl InstanceLock {
    /// 尝试获取数据目录的单实例锁。
    ///
    /// - `Ok(Some(lock))` ⇒ 获得锁，本进程是该数据目录的唯一实例；
    /// - `Ok(None)` ⇒ **已有实例在运行**（调用方应拒绝启动）；
    /// - `Err(e)` ⇒ 锁机制本身失败（如权限）。
    pub fn acquire(data_dir: &Path) -> Result<Option<Self>, String> {
        let path = lock_path(data_dir);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("创建锁目录失败（{}）: {e}", parent.display()))?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|e| format!("打开锁文件失败（{}）: {e}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Some(Self { _file: file, path })),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(e)) => {
                Err(format!("获取数据目录锁失败（{}）: {e}", path.display()))
            }
        }
    }

    /// 锁文件路径（诊断用）。
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

/// 锁文件路径。
fn lock_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("node.lock")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_instance_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let first = InstanceLock::acquire(dir.path()).unwrap();
        assert!(first.is_some(), "第一个实例应拿到锁");
        // 第二个实例（**同进程**再抢一次）—— Unix 的 flock 是**按文件描述符**加锁，
        // 同一进程再开一个 fd 会被拒绝（BSD 语义）；Windows 同理。
        let second = InstanceLock::acquire(dir.path()).unwrap();
        assert!(second.is_none(), "第二个实例必须被拒绝");
    }

    #[test]
    fn lock_is_released_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        {
            let lock = InstanceLock::acquire(dir.path()).unwrap();
            assert!(lock.is_some());
        }
        // 释放后应能重新获取。
        let again = InstanceLock::acquire(dir.path()).unwrap();
        assert!(again.is_some(), "锁释放后应能重新获取");
    }

    #[test]
    fn lock_file_is_created_in_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        let lock = InstanceLock::acquire(dir.path()).unwrap().unwrap();
        assert_eq!(lock.path(), dir.path().join("node.lock"));
        assert!(lock.path().exists());
    }

    #[tokio::test]
    async fn startup_lock_failure_preserves_state_before_initialization() {
        for busy in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let _owner = if busy {
                Some(InstanceLock::acquire(dir.path()).unwrap().unwrap())
            } else {
                std::fs::create_dir(dir.path().join("node.lock")).unwrap();
                None
            };
            let mut cfg: crate::config::Config = toml::from_str(
                "network_name='lock-test'\npsk='test'\nlisten='127.0.0.1:0'\nvirtual_ipv4='10.77.0.1/24'",
            ).unwrap();
            cfg.data_dir = dir.path().to_owned();
            // 空的清理计划不含系统操作。占位的无效身份文件确保即使启动顺序回归，
            // 测试也会在下载驱动或配置网卡之前退出。
            let state = crate::reconcile::state_path(dir.path());
            std::fs::write(&state, "# keep\n").unwrap();
            std::fs::write(dir.path().join("identity.key"), []).unwrap();
            let err = crate::node::run_with_shutdown(cfg, std::future::ready(()))
                .await
                .unwrap_err();
            let expected = if busy {
                "已有运行中的实例"
            } else {
                "打开锁文件失败"
            };
            assert!(err.to_string().contains(expected), "{err}");
            assert_eq!(std::fs::read_to_string(state).unwrap(), "# keep\n");
            #[cfg(feature = "agent")]
            assert!(!dir.path().join(mobihop_host::token::KEY_FILE).exists());
        }
    }
}
