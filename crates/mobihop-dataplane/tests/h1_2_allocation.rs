use mobihop_crypto::session::{Role, Session};
use mobihop_dataplane::session::{
    decrypt_inbound_for_test, make_peer_session_for_test, seal_outbound_for_test,
    seal_outbound_old_for_test,
};
use mobihop_proto::{Flags, Header, MessageType, NodeId};
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

/// 按**线程**计数的分配器。
///
/// 进程级计数会被测试框架自己的线程（打印 `test ... ok`、收集输出）掺进来，
/// 并行跑测试时数字不稳定；这里只记当前线程的分配，测量窗口内测试线程不做别的分配。
struct CountingAllocator;

thread_local! {
    static THREAD_ALLOCS: Cell<usize> = const { Cell::new(0) };
    static THREAD_BYTES: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = THREAD_ALLOCS.try_with(|c| c.set(c.get() + 1));
        let _ = THREAD_BYTES.try_with(|c| c.set(c.get() + layout.size()));
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
}

#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

fn reset() {
    let _ = THREAD_ALLOCS.try_with(|c| c.set(0));
    let _ = THREAD_BYTES.try_with(|c| c.set(0));
}
fn count() -> usize {
    THREAD_ALLOCS.try_with(|c| c.get()).unwrap_or(0)
}
fn bytes_allocated() -> usize {
    THREAD_BYTES.try_with(|c| c.get()).unwrap_or(0)
}

#[test]
fn seal_outbound_allocates_once_and_beats_old_path() {
    let self_id = NodeId([1u8; 8]);
    let dst = NodeId([2u8; 8]);
    let payload = vec![0xABu8; 1384];

    let mut ps_new = make_peer_session_for_test();
    reset();
    let _ = seal_outbound_for_test(&mut ps_new, MessageType::Data, self_id, dst, &payload);
    let new_allocs = count();

    let mut ps_old = make_peer_session_for_test();
    reset();
    let _ = seal_outbound_old_for_test(&mut ps_old, MessageType::Data, self_id, dst, &payload);
    let old_allocs = count();

    assert!(new_allocs <= 1, "新路径应 ≤1 次分配，实际 {new_allocs}");
    assert!(old_allocs >= 2, "旧路径应 ≥2 次分配，实际 {old_allocs}");
    assert!(
        new_allocs * 2 <= old_allocs,
        "分配次数应下降 ≥50%：old={old_allocs}, new={new_allocs}"
    );
    let _ = (ps_new, ps_old);
}

/// 入站解密路径（槽位命中）应 **只拷贝一次载荷**：`BytesMut` 拷贝密文 → 原地解密 →
/// `freeze` 零拷贝交付（`freeze` 只分配一个 ~24 B 的 Bytes 头）。
/// 旧实现解密后再 `to_vec()` 把明文整包再拷贝一次（1384 B 载荷实测 2784 B vs 1424 B）。
#[test]
fn inbound_decrypt_copies_payload_once() {
    let self_id = NodeId([1u8; 8]);
    let dst = NodeId([2u8; 8]);
    let payload = vec![0x5Au8; 1384];

    // 对端以同一 data_key / epoch 的 Responder 角色加密：其发送方向 = 本端 Initiator 会话的接收方向。
    let mut sender = Session::from_data_key(&[0x42u8; 32], 0, Role::Responder);
    let counter = sender.send_counter();
    let header = Header::new(
        MessageType::Data,
        self_id,
        dst,
        counter,
        (payload.len() + 16) as u16,
    )
    .with_flags(Flags::empty().with_encrypted(true))
    .with_key_meta(0);
    let aad = header.aad_bytes().expect("aad");
    let (_, ciphertext) = sender.encrypt(&aad, &payload).expect("encrypt");

    let mut ps = make_peer_session_for_test();
    let attempts = std::sync::atomic::AtomicU64::new(0);
    reset();
    let out = decrypt_inbound_for_test(&mut ps, &header, &aad, &ciphertext, &attempts)
        .expect("ciphertext must decrypt on slot 0");
    let allocs = count();
    let bytes = bytes_allocated();

    assert_eq!(out.as_ref(), payload.as_slice(), "明文必须与原文一致");
    assert_eq!(
        attempts.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "槽位命中只试一次 AEAD"
    );
    assert!(
        allocs <= 2,
        "入站解密路径至多 2 次分配（密文缓冲 + Bytes 头），实际 {allocs}"
    );
    assert!(
        bytes < payload.len() + 128,
        "入站解密只应拷贝一次载荷（原地解密 + freeze），实际分配 {bytes} B（载荷 {} B）",
        payload.len()
    );
}
