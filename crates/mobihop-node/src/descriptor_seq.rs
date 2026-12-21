//! 描述符 `seq` 的**跨重启持久化**（P5.1 真机缺陷修复）。
//!
//! 背景：`NodeDescriptor.seq` 是 Lamport 计数，重启后从 0 重来。邻居 LSDB 里已有更高
//! `seq` 的旧描述符 ⇒ 新描述符被当作陈旧条目丢弃 ⇒ **重启后修改的标签 / 别名 / Agent
//! 能力宣告永远不生效**（真机 ACL 标签撤销复测暴露）。
//!
//! 做法：把当前 `seq` 落盘到 `data_dir/descriptor-seq`，启动时以旧值为下限重新起跳。
//! - 写入用**临时文件 + rename**（崩溃不会留下半个数字，读到半个数字会被当作无值）；
//! - 读取失败/内容非法 ⇒ 返回 `None`（退化为旧行为，不阻断启动）；
//! - 只增不减：即使时钟/人为回退，启动值也只会让 `seq` 抬到不小于旧值。

use std::path::{Path, PathBuf};

/// `seq` 文件路径（位于节点数据目录）。
pub fn seq_path(data_dir: &Path) -> PathBuf {
    data_dir.join("descriptor-seq")
}

/// 读取持久化的 `seq`；文件缺失/内容非法返回 `None`。
pub fn load_seq(data_dir: &Path) -> Option<u64> {
    let text = std::fs::read_to_string(seq_path(data_dir)).ok()?;
    text.trim().parse::<u64>().ok()
}

/// 原子写入 `seq`（临时文件 + rename）。失败只返回 false，不阻断主流程。
pub fn save_seq(data_dir: &Path, seq: u64) -> bool {
    let path = seq_path(data_dir);
    let tmp = path.with_extension("tmp");
    if std::fs::write(&tmp, seq.to_string()).is_err() {
        return false;
    }
    std::fs::rename(&tmp, &path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mh-seq-{tag}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        d
    }

    #[test]
    fn roundtrip_survives_restart() {
        let dir = tmp("rt");
        assert!(save_seq(&dir, 42));
        assert_eq!(load_seq(&dir), Some(42));
        // 覆盖写（模拟重启后继续增长）
        assert!(save_seq(&dir, 43));
        assert_eq!(load_seq(&dir), Some(43));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_or_garbage_reads_as_none() {
        let dir = tmp("bad");
        assert_eq!(load_seq(&dir), None, "文件不存在应为 None");
        std::fs::write(seq_path(&dir), "not-a-number").unwrap();
        assert_eq!(load_seq(&dir), None, "非法内容应为 None（不阻断启动）");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_tmp_file_left_behind() {
        let dir = tmp("tmp");
        assert!(save_seq(&dir, 7));
        assert!(!dir.join("descriptor-seq.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
