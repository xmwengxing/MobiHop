//! 出站丢弃原因计数（P2.6 专项暴露的可观测性缺陷修复）。
//!
//! 背景：出站流水线原先把「取不到 IP 目的」「无路由」**静默 `continue`**，不计任何计数，
//! 真机排障时只能看到「TX=0 / ping 100% 丢包」而无法判断原因
//! （对称 NAT 矩阵装置整轮排查就卡在这里）。现按原因计数并经 `mobihop status` 暴露。
//!
//! 计数是进程级全局原子，测试用 **delta** 断言（不假设初值），避免与并行用例互扰。

use mobihop_dataplane::{drop_counters, record_drop, DropReason};

#[test]
fn drop_counters_increment_per_reason_and_are_monotonic() {
    let before = drop_counters();
    for reason in DropReason::ALL {
        for _ in 0..3 {
            record_drop(reason);
        }
    }
    let after = drop_counters();

    // 顺序契约：NoIpDst / NoRoute / SessionRejected ↔ [0]/[1]/[2]。
    assert_eq!(DropReason::ALL.len(), after.len());
    for (i, reason) in DropReason::ALL.iter().enumerate() {
        assert_eq!(
            after[i],
            before[i] + 3,
            "原因 {reason:?} 的计数增量应为 3（发现计数错位或未记录）"
        );
        assert!(
            after[i] >= before[i],
            "计数必须单调不减（{reason:?} 出现回退）"
        );
    }
}

#[test]
fn drop_reasons_have_stable_field_order() {
    // 与 `rpc.rs` 的 `drop_no_ip_dst` / `drop_no_route` / `drop_session_rejected` 映射一致。
    let c = drop_counters();
    assert!(c[0] == drop_counters()[0]);
    assert_eq!(
        format!("{:?}", DropReason::ALL[0]),
        "NoIpDst",
        "ALL[0] 必须是 NoIpDst（rpc 字段 drop_no_ip_dst 依赖此顺序）"
    );
    assert_eq!(format!("{:?}", DropReason::ALL[1]), "NoRoute");
    assert_eq!(format!("{:?}", DropReason::ALL[2]), "SessionRejected");
}
