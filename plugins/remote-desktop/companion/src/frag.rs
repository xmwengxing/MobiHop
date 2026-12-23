//! 视频帧分片 / 重组（ADR：应用层 12 字节分片头）。
//!
//! 与平台无关，RD1 先把格式、边界与丢包语义固定并测试；RD2 的 QUIC datagram
//! 直接复用。头部布局（大端）：
//!
//! ```text
//! version(1) | flags(1) | frame_id(4) | frag_index(2) | frag_count(2) | reserved(2)
//! ```
//!
//! - `flags` bit0 = 关键帧（IDR）；bit1 = 校验片（FEC parity，RD21.14）。
//! - 视频 datagram 不重传；每 8 片一组附加 1 片 XOR 校验，接收方每组至多恢复
//!   一片丢失（尾片长度由校验片头部保留字段精确还原）；仍缺片则整帧作废，
//!   由接收方请求关键帧恢复。

use std::collections::BTreeMap;

pub const FRAG_VERSION: u8 = 1;
pub const FRAG_HEADER_LEN: usize = 12;
/// 单个 datagram 的载荷上限（含分片头）；在 QUIC 初始 MTU 1200 下扣除 QUIC 头与 AEAD 标签后安全通过。
pub const MAX_DATAGRAM: usize = 1100;
/// 单帧分片数上限（256 片 ≈ 272 KiB）。
///
/// RD18：原来 64 片（≈ 68 KiB）意味着 2K/4K 的关键帧**必然**超限，只能改走可靠单向流，
/// 丢包时队头阻塞、延迟尖峰。提高后常见关键帧可以直接走 datagram；
/// 再大的帧仍然走单向流（`transport.rs` 里按 `max_frame_bytes()` 分流）。
pub const MAX_FRAGMENTS: usize = 256;
pub const FLAG_KEYFRAME: u8 = 0x01;
/// 校验片标志：index=组起始片序号，count=数据片总数，保留字段=尾片载荷长度（非尾组为 0）。
pub const FLAG_PARITY: u8 = 0x02;
/// 第二校验片标志（与 FLAG_PARITY 同发，bit2 置位区分校验序号 1）。
pub const FLAG_PARITY1: u8 = 0x04;
/// FEC 组大小（片数）：每组 2 片 Reed-Solomon 校验（25% 冗余，可恢复组内任意 2 片丢失）。
pub const FEC_BLOCK: usize = 8;
/// 每组校验片数（RS over GF(256)：parity0 全 XOR，parity1 系数 α^i）。
pub const FEC_PARITY: usize = 2;
/// 重组乱序宽限（帧数）：新帧完成后，落后不超过此数目的未完成帧继续等迟到分片，
/// 超出才作废。旧策略「新帧一完成就作废全部旧帧」在大帧乱序下误杀海量帧
/// （真机症状：静止满帧、运动期到达崩到个位数 fps 而重组丢弃暴涨）。
pub const REORDER_GRACE: u32 = 4;

// ---- GF(256) 运算（多项式 0x11d，本原元 2）：FEC 编解码共用 ----
const fn build_gf_tables() -> ([u8; 512], [u8; 256]) {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    let mut j = 255;
    while j < 512 {
        exp[j] = exp[j - 255];
        j += 1;
    }
    (exp, log)
}

const GF_TABLES: ([u8; 512], [u8; 256]) = build_gf_tables();

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_TABLES.0[GF_TABLES.1[a as usize] as usize + GF_TABLES.1[b as usize] as usize]
    }
}

#[inline]
fn gf_div(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        0
    } else {
        GF_TABLES.0[(GF_TABLES.1[a as usize] as i32 - GF_TABLES.1[b as usize] as i32)
            .rem_euclid(255) as usize]
    }
}

/// 第 i 片在 parity1 中的系数 α^i（α=2）；parity0 系数恒 1。
#[inline]
fn gf_coeff(parity_idx: usize, shard_idx: usize) -> u8 {
    if parity_idx == 0 {
        1
    } else {
        GF_TABLES.0[shard_idx % 255]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FragError {
    /// 帧过大（超过 `MAX_FRAGMENTS` 片）。
    FrameTooLarge {
        bytes: usize,
        max_bytes: usize,
    },
    EmptyFrame,
    /// 数据报短于头部 / 版本不识别 / 索引越界 / 分片数为 0。
    Malformed(&'static str),
}

impl std::fmt::Display for FragError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FragError::FrameTooLarge { bytes, max_bytes } => {
                write!(
                    f,
                    "frame of {bytes} bytes exceeds fragment budget {max_bytes}"
                )
            }
            FragError::EmptyFrame => write!(f, "empty frame"),
            FragError::Malformed(why) => write!(f, "malformed fragment: {why}"),
        }
    }
}

impl std::error::Error for FragError {}

/// 单帧最大可承载字节数。
pub const fn max_frame_bytes() -> usize {
    MAX_FRAGMENTS * (MAX_DATAGRAM - FRAG_HEADER_LEN)
}

/// 给定外层 MTU 时单帧能走 datagram 的最大负载字节数（与 `fragment_with_fec_parity` 的钳制规则一致）。
pub fn max_frame_bytes_for(mtu: usize) -> usize {
    let effective_dgram = mtu.clamp(FRAG_HEADER_LEN + 64, MAX_DATAGRAM);
    MAX_FRAGMENTS * (effective_dgram - FRAG_HEADER_LEN)
}

/// 把一帧切成若干 datagram（默认最大 MTU 且开启 FEC）。
pub fn fragment(frame_id: u32, keyframe: bool, data: &[u8]) -> Result<Vec<Vec<u8>>, FragError> {
    fragment_with_options(frame_id, keyframe, data, MAX_DATAGRAM, true)
}

/// Phase D：按外层实际 MTU 分片，并支持在拥塞期关闭 FEC 校验片。
pub fn fragment_with_options(
    frame_id: u32,
    keyframe: bool,
    data: &[u8],
    max_datagram_bytes: usize,
    fec_enabled: bool,
) -> Result<Vec<Vec<u8>>, FragError> {
    fragment_with_fec_parity(
        frame_id,
        keyframe,
        data,
        max_datagram_bytes,
        if fec_enabled { FEC_PARITY } else { 0 },
    )
}

/// Phase 2：按动态 FEC 决策生成 0/1/2 个校验片（RS(8+F, 8)）。
pub fn fragment_with_fec_parity(
    frame_id: u32,
    keyframe: bool,
    data: &[u8],
    max_datagram_bytes: usize,
    parity_count: usize,
) -> Result<Vec<Vec<u8>>, FragError> {
    let parity_count = parity_count.min(FEC_PARITY);
    if data.is_empty() {
        return Err(FragError::EmptyFrame);
    }
    let effective_dgram = max_datagram_bytes.clamp(FRAG_HEADER_LEN + 64, MAX_DATAGRAM);
    let payload = effective_dgram - FRAG_HEADER_LEN;
    let count = data.len().div_ceil(payload);
    if count > MAX_FRAGMENTS {
        return Err(FragError::FrameTooLarge {
            bytes: data.len(),
            max_bytes: MAX_FRAGMENTS * payload,
        });
    }
    let flags = if keyframe { FLAG_KEYFRAME } else { 0 };
    let chunks: Vec<&[u8]> = data.chunks(payload).collect();
    let parity_cap = if parity_count > 0 {
        count.div_ceil(FEC_BLOCK) * parity_count
    } else {
        0
    };
    let mut out = Vec::with_capacity(count + parity_cap);
    let emit = |out: &mut Vec<Vec<u8>>, flags: u8, index: usize, reserved: u16, chunk: &[u8]| {
        let mut datagram = Vec::with_capacity(FRAG_HEADER_LEN + chunk.len());
        datagram.push(FRAG_VERSION);
        datagram.push(flags);
        datagram.extend_from_slice(&frame_id.to_be_bytes());
        datagram.extend_from_slice(&(index as u16).to_be_bytes());
        datagram.extend_from_slice(&(count as u16).to_be_bytes());
        datagram.extend_from_slice(&reserved.to_be_bytes());
        datagram.extend_from_slice(chunk);
        out.push(datagram);
    };
    for (block, block_chunks) in chunks.chunks(FEC_BLOCK).enumerate() {
        let block_start = block * FEC_BLOCK;
        for (i, chunk) in block_chunks.iter().enumerate() {
            emit(&mut out, flags, block_start + i, 0, chunk);
        }
        // 单片帧或拥塞关闭 FEC 时不发校验片。
        if parity_count > 0 && count >= 2 {
            let parity_len = block_chunks.iter().map(|c| c.len()).max().unwrap_or(0);
            let reserved = if block_start + block_chunks.len() >= count {
                // 本组含尾片：保留字段带尾片真实载荷长度，供恢复尾片时精确截断。
                block_chunks.last().map(|c| c.len() as u16).unwrap_or(0)
            } else {
                0
            };
            for p in 0..parity_count {
                let mut parity = vec![0u8; parity_len];
                for (i, chunk) in block_chunks.iter().enumerate() {
                    let coeff = gf_coeff(p, block_start + i);
                    if coeff == 1 {
                        for (j, b) in chunk.iter().enumerate() {
                            parity[j] ^= *b;
                        }
                    } else {
                        for (j, b) in chunk.iter().enumerate() {
                            parity[j] ^= gf_mul(*b, coeff);
                        }
                    }
                }
                let pflag = if p == 0 {
                    flags | FLAG_PARITY
                } else {
                    flags | FLAG_PARITY | FLAG_PARITY1
                };
                emit(&mut out, pflag, block_start, reserved, &parity);
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment<'a> {
    pub keyframe: bool,
    /// 校验片（FEC parity）：index 为组起始片序号，不计入数据片完成度。
    pub parity: bool,
    /// 校验序号（0/1），仅校验片有意义。
    pub parity_idx: u8,
    pub frame_id: u32,
    pub index: u16,
    pub count: u16,
    /// 头部保留字段（校验片含尾片组时为尾片载荷长度，其余为 0）。
    pub reserved: u16,
    pub payload: &'a [u8],
}

pub fn parse(datagram: &[u8]) -> Result<Fragment<'_>, FragError> {
    if datagram.len() <= FRAG_HEADER_LEN {
        return Err(FragError::Malformed("shorter than header"));
    }
    if datagram[0] != FRAG_VERSION {
        return Err(FragError::Malformed("unknown version"));
    }
    let flags = datagram[1];
    let frame_id = u32::from_be_bytes([datagram[2], datagram[3], datagram[4], datagram[5]]);
    let index = u16::from_be_bytes([datagram[6], datagram[7]]);
    let count = u16::from_be_bytes([datagram[8], datagram[9]]);
    let reserved = u16::from_be_bytes([datagram[10], datagram[11]]);
    if count == 0 || count as usize > MAX_FRAGMENTS {
        return Err(FragError::Malformed("fragment count out of range"));
    }
    if index >= count {
        return Err(FragError::Malformed("fragment index out of range"));
    }
    Ok(Fragment {
        keyframe: flags & FLAG_KEYFRAME != 0,
        parity: flags & FLAG_PARITY != 0,
        parity_idx: if flags & FLAG_PARITY1 != 0 { 1 } else { 0 },
        frame_id,
        index,
        count,
        reserved,
        payload: &datagram[FRAG_HEADER_LEN..],
    })
}

/// 一帧重组完成后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reassembled {
    pub frame_id: u32,
    pub keyframe: bool,
    pub data: Vec<u8>,
}

struct Pending {
    keyframe: bool,
    count: u16,
    parts: BTreeMap<u16, Vec<u8>>,
    /// FEC 校验片：key=(组起始片序号, 校验序号 0/1)。
    parity: BTreeMap<(u16, u8), Vec<u8>>,
    /// 尾片真实载荷长度（校验片头部保留字段），恢复尾片时精确截断。
    last_len: Option<u16>,
    /// Phase D：首片到达时间戳（ms，0 表示调用方未提供单调时钟），用于超期淘汰。
    first_seen_ms: u64,
}

/// Phase D：默认重组器内存预算（4 MiB）与单帧重组期限（500 ms）。
pub const DEFAULT_MAX_PENDING_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_MAX_FRAME_AGE_MS: u64 = 500;

/// 有界重组器：同时限制未完成帧数、总字节数与单帧重组期限，过期/超额直接丢弃并计入 `dropped_frames`。
/// RD21.15：完成帧先进 `ready` 缓冲，只按 frame_id 严格顺序交付（next_deliver）——
/// 乱序到达的迟完成帧要么在宽限内补齐后顺序交付，要么被静默丢弃，永不打乱解码顺序。
/// 接收端当前统计窗口的 FEC 观测计数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FecReceiverWindow {
    pub data_shards: u32,
    pub missing_shards: u32,
    pub recovered_shards: u32,
}

pub struct Reassembler {
    max_inflight: usize,
    max_pending_bytes: usize,
    max_frame_age_ms: u64,
    pending: BTreeMap<u32, Pending>,
    /// 已完成待交付帧（按 id 排序，等 next_deliver 到位后依次交付）。
    ready: BTreeMap<u32, Reassembled>,
    /// 下一个待交付 frame_id；None = 尚无完成帧定锚。
    next_deliver: Option<u32>,
    pub dropped_frames: u64,
    fec_window_data: u64,
    fec_window_missing: u64,
    fec_window_recovered: u64,
}

impl Reassembler {
    pub fn new(max_inflight: usize) -> Self {
        Self::with_limits(
            max_inflight,
            DEFAULT_MAX_PENDING_BYTES,
            DEFAULT_MAX_FRAME_AGE_MS,
        )
    }

    pub fn with_limits(
        max_inflight: usize,
        max_pending_bytes: usize,
        max_frame_age_ms: u64,
    ) -> Self {
        Self {
            max_inflight: max_inflight.max(1),
            max_pending_bytes: max_pending_bytes.max(MAX_DATAGRAM * 2),
            max_frame_age_ms: max_frame_age_ms.max(20),
            pending: BTreeMap::new(),
            ready: BTreeMap::new(),
            next_deliver: None,
            dropped_frames: 0,
            fec_window_data: 0,
            fec_window_missing: 0,
            fec_window_recovered: 0,
        }
    }

    /// 取出并清零当前 1 秒窗口的 FEC 统计。
    pub fn take_fec_window(&mut self) -> FecReceiverWindow {
        let w = FecReceiverWindow {
            data_shards: self.fec_window_data.min(u32::MAX as u64) as u32,
            missing_shards: self.fec_window_missing.min(u32::MAX as u64) as u32,
            recovered_shards: self.fec_window_recovered.min(u32::MAX as u64) as u32,
        };
        self.fec_window_data = 0;
        self.fec_window_missing = 0;
        self.fec_window_recovered = 0;
        w
    }

    fn account_missing_pending(&mut self, id: u32) {
        if let Some(p) = self.pending.remove(&id) {
            let unrecovered = (p.count as usize).saturating_sub(p.parts.len()) as u64;
            self.fec_window_missing = self.fec_window_missing.saturating_add(unrecovered);
        }
    }

    fn pending_bytes(&self) -> usize {
        self.pending
            .values()
            .map(|p| {
                p.parts.values().map(Vec::len).sum::<usize>()
                    + p.parity.values().map(Vec::len).sum::<usize>()
            })
            .sum()
    }

    /// next_deliver 被作废/跳过后的下一个候选（ready 与 pending 中最小的 id，都没有则 evicted+1）。
    fn next_candidate(&self, evicted: u32) -> u32 {
        let mut best: Option<u32> = None;
        for id in self.ready.keys().chain(self.pending.keys()) {
            best = Some(match best {
                None => *id,
                Some(cur) => {
                    if is_older(*id, cur) {
                        *id
                    } else {
                        cur
                    }
                }
            });
        }
        best.unwrap_or_else(|| evicted.wrapping_add(1))
    }

    pub fn push(&mut self, datagram: &[u8]) -> Result<Vec<Reassembled>, FragError> {
        self.push_at(datagram, 0)
    }

    /// Phase D：带当前单调时间（ms）的重组入口，额外执行单帧超期与总字节预算淘汰。
    ///
    /// 返回本次可交付的全部连续就绪帧（一次补齐多帧时不再每帧只交付一个、其余滞留 ready）。
    pub fn push_at(&mut self, datagram: &[u8], now_ms: u64) -> Result<Vec<Reassembled>, FragError> {
        if now_ms > 0 {
            let expired: Vec<u32> = self
                .pending
                .iter()
                .filter(|(_, p)| {
                    p.first_seen_ms > 0
                        && now_ms.saturating_sub(p.first_seen_ms) > self.max_frame_age_ms
                })
                .map(|(id, _)| *id)
                .collect();
            for id in expired {
                self.account_missing_pending(id);
                self.dropped_frames += 1;
                if self.next_deliver == Some(id) {
                    self.next_deliver = Some(self.next_candidate(id));
                }
            }
        }
        let frag = parse(datagram)?;
        if self.ready.contains_key(&frag.frame_id) {
            return Ok(Vec::new());
        }
        if let Some(nd) = self.next_deliver {
            // 已交付/已作废的历史帧迟到分片忽略（next_deliver 之后的 id 都收）。
            let diff = nd.wrapping_sub(frag.frame_id);
            if diff != 0 && diff < 0x8000_0000 {
                return Ok(Vec::new());
            }
        }
        let mut new_data_shard = false;
        let mut recovered_shards = 0u64;
        let entry = self
            .pending
            .entry(frag.frame_id)
            .or_insert_with(|| Pending {
                keyframe: frag.keyframe,
                count: frag.count,
                parts: BTreeMap::new(),
                parity: BTreeMap::new(),
                last_len: None,
                first_seen_ms: now_ms,
            });
        if entry.count != frag.count {
            return Err(FragError::Malformed("inconsistent fragment count"));
        }
        if frag.parity {
            entry
                .parity
                .insert((frag.index, frag.parity_idx), frag.payload.to_vec());
            if frag.reserved > 0 {
                entry.last_len = Some(frag.reserved);
            }
        } else {
            entry.parts.entry(frag.index).or_insert_with(|| {
                new_data_shard = true;
                frag.payload.to_vec()
            });
        }
        // FEC 恢复（RD21.14 RS 双校验）：某组缺 1 片用任一校验片重构；
        // 缺 2 片且两片校验都在时解二元 GF(256) 方程组重构。
        for block_start in (0..entry.count).step_by(FEC_BLOCK) {
            let block_end = (block_start as usize + FEC_BLOCK).min(entry.count as usize) as u16;
            let missing: Vec<u16> = (block_start..block_end)
                .filter(|i| !entry.parts.contains_key(i))
                .collect();
            // 组内已有数据片的最大长度：校验片必须不短于该长度，否则恢复会越界。
            let max_data_len = (block_start..block_end)
                .filter_map(|i| entry.parts.get(&i))
                .map(|p| p.len())
                .max()
                .unwrap_or(0);
            if missing.len() == 1 {
                let miss = missing[0];
                let recovered = if let Some(p0) = entry.parity.get(&(block_start, 0)).cloned() {
                    if p0.len() < max_data_len {
                        None
                    } else {
                        let mut rec = p0;
                        for i in block_start..block_end {
                            if let Some(part) = entry.parts.get(&i) {
                                for (j, b) in part.iter().enumerate() {
                                    rec[j] ^= *b;
                                }
                            }
                        }
                        Some(rec)
                    }
                } else if let Some(p1) = entry.parity.get(&(block_start, 1)).cloned() {
                    if p1.len() < max_data_len {
                        None
                    } else {
                        let mut acc = p1;
                        for i in block_start..block_end {
                            if let Some(part) = entry.parts.get(&i) {
                                let coeff = gf_coeff(1, i as usize);
                                for (j, b) in part.iter().enumerate() {
                                    acc[j] ^= gf_mul(*b, coeff);
                                }
                            }
                        }
                        let c = gf_coeff(1, miss as usize);
                        for v in acc.iter_mut() {
                            *v = gf_div(*v, c);
                        }
                        Some(acc)
                    }
                } else {
                    None
                };
                if let Some(mut rec) = recovered {
                    if miss + 1 == entry.count {
                        if let Some(last_len) = entry.last_len {
                            rec.truncate(last_len as usize);
                        }
                    }
                    entry.parts.insert(miss, rec);
                    recovered_shards += 1;
                }
            } else if missing.len() == 2 {
                let p0 = entry.parity.get(&(block_start, 0)).cloned();
                let p1 = entry.parity.get(&(block_start, 1)).cloned();
                if let (Some(p0), Some(p1)) = (p0, p1) {
                    if p0.len() != p1.len() || p0.len() < max_data_len {
                        continue;
                    }
                    let (a, b) = (missing[0], missing[1]);
                    let (ca, cb) = (gf_coeff(1, a as usize), gf_coeff(1, b as usize));
                    let denom = ca ^ cb;
                    let plen = p0.len();
                    let mut da = vec![0u8; plen];
                    let mut db = vec![0u8; plen];
                    for j in 0..plen {
                        let (mut s0, mut s1) = (p0[j], p1[j]);
                        for i in block_start..block_end {
                            if let Some(part) = entry.parts.get(&i) {
                                let v = part.get(j).copied().unwrap_or(0);
                                s0 ^= v;
                                s1 ^= gf_mul(v, gf_coeff(1, i as usize));
                            }
                        }
                        let da_j = gf_div(s1 ^ gf_mul(s0, cb), denom);
                        da[j] = da_j;
                        db[j] = s0 ^ da_j;
                    }
                    if a + 1 == entry.count {
                        if let Some(last_len) = entry.last_len {
                            da.truncate(last_len as usize);
                        }
                    }
                    if b + 1 == entry.count {
                        if let Some(last_len) = entry.last_len {
                            db.truncate(last_len as usize);
                        }
                    }
                    entry.parts.insert(a, da);
                    entry.parts.insert(b, db);
                    recovered_shards += 2;
                }
            }
        }
        if new_data_shard {
            self.fec_window_data = self.fec_window_data.saturating_add(1);
        }
        if recovered_shards > 0 {
            self.fec_window_missing = self.fec_window_missing.saturating_add(recovered_shards);
            self.fec_window_recovered = self.fec_window_recovered.saturating_add(recovered_shards);
        }
        let completed = entry.parts.len() == entry.count as usize;
        if completed {
            let done = self.pending.remove(&frag.frame_id).expect("present");
            let mut data = Vec::new();
            for (_, part) in done.parts {
                data.extend_from_slice(&part);
            }
            // 宽限窗外的旧帧才作废（窗内迟到分片仍可补完乱序帧）；水位只前进不后退。
            let stale: Vec<u32> = self
                .pending
                .keys()
                .copied()
                .filter(|id| {
                    let diff = frag.frame_id.wrapping_sub(*id);
                    diff > REORDER_GRACE && diff < 0x8000_0000
                })
                .collect();
            for id in stale {
                self.account_missing_pending(id);
                self.dropped_frames += 1;
                if self.next_deliver == Some(id) {
                    self.next_deliver = Some(self.next_candidate(id));
                }
            }
            if self.next_deliver.is_none() {
                self.next_deliver = Some(frag.frame_id);
            }
            self.ready.insert(
                frag.frame_id,
                Reassembled {
                    frame_id: frag.frame_id,
                    keyframe: done.keyframe,
                    data,
                },
            );
            // ready 滞留过多（头部缺帧迟迟不齐）时强制跳到最老就绪帧，防无限等。
            // 注意按 u32 回绕语义选最旧 id，不能直接取 BTreeMap 的数值最小 key。
            if self.ready.len() > self.max_inflight * 2 {
                let smallest = oldest_id(self.ready.keys()).expect("non-empty");
                self.next_deliver = Some(smallest);
                let pre: Vec<u32> = self
                    .pending
                    .keys()
                    .copied()
                    .filter(|id| is_older(*id, smallest))
                    .collect();
                for id in pre {
                    self.account_missing_pending(id);
                    self.dropped_frames += 1;
                }
            }
        }
        while self.pending.len() > self.max_inflight
            || (!self.pending.is_empty() && self.pending_bytes() > self.max_pending_bytes)
        {
            let oldest = oldest_id(self.pending.keys()).expect("non-empty");
            self.account_missing_pending(oldest);
            self.dropped_frames += 1;
            if self.next_deliver == Some(oldest) {
                self.next_deliver = Some(self.next_candidate(oldest));
            }
        }
        Ok(self.drain_ready())
    }

    /// 按序交付 `ready` 中从 `next_deliver` 起连续就绪的全部帧；
    /// 同时清掉已落后于 `next_deliver` 的就绪帧（迟到补完者静默丢弃）。
    fn drain_ready(&mut self) -> Vec<Reassembled> {
        let mut out = Vec::new();
        while let Some(nd) = self.next_deliver {
            if let Some(done) = self.ready.remove(&nd) {
                self.next_deliver = Some(nd.wrapping_add(1));
                out.push(done);
                continue;
            }
            let stale_ready: Vec<u32> = self
                .ready
                .keys()
                .copied()
                .filter(|id| {
                    let diff = nd.wrapping_sub(*id);
                    diff != 0 && diff < 0x8000_0000
                })
                .collect();
            for id in stale_ready {
                self.ready.remove(&id);
            }
            break;
        }
        out
    }

    /// uni-stream 回退帧直接交付时调用：同步推进 `next_deliver` 越过该帧，
    /// 清理该帧残留分片与更旧的未完成帧，并按序带回原本滞留在 `ready` 的后续连续就绪帧。
    ///
    /// 返回的首个元素恒为 `frame`（若该帧已交付/已作废则返回空）。
    pub fn push_external(&mut self, frame: Reassembled) -> Vec<Reassembled> {
        if let Some(nd) = self.next_deliver {
            let diff = nd.wrapping_sub(frame.frame_id);
            if diff != 0 && diff < 0x8000_0000 {
                // datagram 路径已交付更晚的帧：丢弃迟到的流回退副本，保持解码顺序。
                return Vec::new();
            }
        }
        // 整帧已由可靠流交付：该帧残留的 pending 分片直接作废（不算缺片，因为并非丢包）。
        self.pending.remove(&frame.frame_id);
        self.ready.remove(&frame.frame_id);
        let older_pending: Vec<u32> = self
            .pending
            .keys()
            .copied()
            .filter(|id| is_older(*id, frame.frame_id))
            .collect();
        for id in older_pending {
            self.account_missing_pending(id);
            self.dropped_frames += 1;
        }
        let older_ready: Vec<u32> = self
            .ready
            .keys()
            .copied()
            .filter(|id| is_older(*id, frame.frame_id))
            .collect();
        for id in older_ready {
            self.ready.remove(&id);
            self.dropped_frames += 1;
        }
        let next = frame.frame_id.wrapping_add(1);
        let mut out = vec![frame];
        self.next_deliver = Some(next);
        out.extend(self.drain_ready());
        out
    }
}

/// 一组 frame_id 中按 u32 回绕语义最旧的 id。
fn oldest_id<'a>(ids: impl Iterator<Item = &'a u32>) -> Option<u32> {
    ids.copied()
        .reduce(|a, b| if is_older(a, b) { a } else { b })
}

/// `a` 是否比 `b` 更旧（u32 回绕安全）。
fn is_older(a: u32, b: u32) -> bool {
    a != b && b.wrapping_sub(a) < 0x8000_0000
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// 单帧测试辅助：断言一次 push 最多交付一帧并取出该帧。
    fn push1(r: &mut Reassembler, d: &[u8]) -> Option<Reassembled> {
        let mut out = r.push(d).unwrap();
        assert!(out.len() <= 1, "single frame push delivered {}", out.len());
        out.pop()
    }

    fn push1_at(r: &mut Reassembler, d: &[u8], now_ms: u64) -> Option<Reassembled> {
        let mut out = r.push_at(d, now_ms).unwrap();
        assert!(out.len() <= 1, "single frame push delivered {}", out.len());
        out.pop()
    }

    #[test]
    fn small_frame_is_single_datagram() {
        let out = fragment(7, true, &frame(100)).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].len(), FRAG_HEADER_LEN + 100);
        let frag = parse(&out[0]).unwrap();
        assert!(frag.keyframe);
        assert_eq!((frag.frame_id, frag.index, frag.count), (7, 0, 1));
    }

    #[test]
    fn datagrams_never_exceed_budget() {
        let out = fragment(1, false, &frame(50_000)).unwrap();
        assert!(out.iter().all(|d| d.len() <= MAX_DATAGRAM));
        // 数据片数不变；校验片另计（每 FEC_BLOCK 片 1 片）。
        let data_count = out.iter().filter(|d| !parse(d).unwrap().parity).count();
        assert_eq!(
            data_count,
            50_000usize.div_ceil(MAX_DATAGRAM - FRAG_HEADER_LEN)
        );
        assert!(out.len() > data_count, "应附带校验片");
    }

    #[test]
    fn fec_recovers_single_loss_per_block() {
        // 30_000 字节 = 28 数据片（4 组）；丢第 2 组的一片，其余（含校验）全到 → 应能重构。
        let data = frame(30_000);
        let parts = fragment(9, false, &data).unwrap();
        let drop_index: u16 = 17;
        let mut r = Reassembler::new(4);
        let mut result = None;
        for d in &parts {
            let f = parse(d).unwrap();
            if !f.parity && f.index == drop_index {
                continue;
            }
            if let Some(done) = push1(&mut r, d) {
                result = Some(done);
            }
        }
        let done = result.expect("单片丢失应被 FEC 恢复");
        assert_eq!(done.data, data);
    }

    #[test]
    fn fec_recovers_two_losses_same_block() {
        // RD21.14 RS 双校验：同组丢 2 片可解方程组恢复（含尾组与尾片截断路径）。
        let data = frame(30_000);
        let parts = fragment(9, false, &data).unwrap();
        for (d1, d2) in [(17u16, 18u16), (16, 23), (24, 25), (26, 27)] {
            let mut r = Reassembler::new(4);
            let mut result = None;
            for d in &parts {
                let f = parse(d).unwrap();
                if !f.parity && (f.index == d1 || f.index == d2) {
                    continue;
                }
                if let Some(done) = push1(&mut r, d) {
                    result = Some(done);
                }
            }
            assert_eq!(
                result.expect("同组丢两片应被 RS 恢复").data,
                data,
                "drop {d1},{d2}"
            );
        }
    }

    #[test]
    fn dynamic_fec_parity_controls_redundancy_and_reports_window() {
        let data = frame(30_000);
        let zero = fragment_with_fec_parity(21, false, &data, MAX_DATAGRAM, 0).unwrap();
        let one = fragment_with_fec_parity(22, false, &data, MAX_DATAGRAM, 1).unwrap();
        let two = fragment_with_fec_parity(23, false, &data, MAX_DATAGRAM, 2).unwrap();
        let parity_count = |parts: &[Vec<u8>]| -> usize {
            parts.iter().filter(|p| parse(p).unwrap().parity).count()
        };
        assert_eq!(parity_count(&zero), 0);
        assert!(parity_count(&one) > 0);
        assert!(parity_count(&two) > parity_count(&one));

        // 丢 1 片，parity=1 应能恢复并计数。
        let mut r = Reassembler::new(4);
        let mut done = None;
        let mut dropped = false;
        for d in &one {
            let f = parse(d).unwrap();
            if !f.parity && f.index == 9 && !dropped {
                dropped = true;
                continue;
            }
            if let Some(frame) = push1(&mut r, d) {
                done = Some(frame);
            }
        }
        assert_eq!(done.expect("1 parity recovers 1 loss").data, data);
        let win = r.take_fec_window();
        assert!(win.data_shards > 0);
        assert!(win.missing_shards >= 1);
        assert!(win.recovered_shards >= 1);
    }

    #[test]
    fn fec_three_losses_same_block_not_recovered() {
        let data = frame(30_000);
        let parts = fragment(9, false, &data).unwrap();
        let mut r = Reassembler::new(4);
        let mut result = None;
        for d in &parts {
            let f = parse(d).unwrap();
            if !f.parity && (f.index == 17 || f.index == 18 || f.index == 19) {
                continue;
            }
            if let Some(done) = push1(&mut r, d) {
                result = Some(done);
            }
        }
        assert!(result.is_none(), "同组丢三片应放弃整帧");
    }

    #[test]
    fn parity_loss_still_completes_from_data() {
        let data = frame(30_000);
        let parts = fragment(9, false, &data).unwrap();
        let mut r = Reassembler::new(4);
        let mut result = None;
        for d in &parts {
            if parse(d).unwrap().parity {
                continue;
            }
            if let Some(done) = push1(&mut r, d) {
                result = Some(done);
            }
        }
        assert_eq!(result.expect("数据全到应完成").data, data);
    }

    #[test]
    fn roundtrip_in_order_and_reversed() {
        let data = frame(9_999);
        let parts = fragment(42, true, &data).unwrap();
        for order in [false, true] {
            let mut r = Reassembler::new(4);
            let mut iter: Box<dyn Iterator<Item = &Vec<u8>>> = if order {
                Box::new(parts.iter().rev())
            } else {
                Box::new(parts.iter())
            };
            let mut result = None;
            for d in iter.by_ref() {
                if let Some(done) = push1(&mut r, d) {
                    result = Some(done);
                }
            }
            let done = result.expect("reassembled");
            assert_eq!(done.data, data);
            assert!(done.keyframe);
            assert_eq!(done.frame_id, 42);
        }
    }

    #[test]
    fn oversized_and_empty_frames_are_rejected() {
        assert_eq!(fragment(1, false, &[]), Err(FragError::EmptyFrame));
        let too_big = vec![0u8; max_frame_bytes() + 1];
        assert!(matches!(
            fragment(1, false, &too_big),
            Err(FragError::FrameTooLarge { .. })
        ));
        assert!(fragment(1, false, &vec![0u8; max_frame_bytes()]).is_ok());
    }

    #[test]
    fn malformed_datagrams_are_rejected() {
        assert!(parse(&[1, 0, 0]).is_err());
        let mut d = fragment(1, false, &frame(10)).unwrap().remove(0);
        d[0] = 9;
        assert!(parse(&d).is_err());
        let mut d = fragment(1, false, &frame(10)).unwrap().remove(0);
        d[8] = 0;
        d[9] = 0; // count = 0
        assert!(parse(&d).is_err());
        let mut d = fragment(1, false, &frame(10)).unwrap().remove(0);
        d[6] = 0;
        d[7] = 5; // index >= count
        assert!(parse(&d).is_err());
    }

    #[test]
    fn lost_fragment_drops_after_grace_window() {
        // RD21.15：新帧完成后旧帧在宽限窗（REORDER_GRACE 帧）内不作废，超出才丢弃。
        let mut r = Reassembler::new(16);
        let a = fragment(1, true, &frame(3_000)).unwrap();
        let a_data: Vec<&Vec<u8>> = a.iter().filter(|d| !parse(d).unwrap().parity).collect();
        // 帧 1 只到第一片；其余帧完整。
        assert!(r.push(a_data[0]).unwrap().is_empty());
        for id in 2..=6u32 {
            let b = fragment(id, false, &frame(3_000)).unwrap();
            let mut done = None;
            for d in &b {
                for f in r.push(d).unwrap() {
                    done = Some(f);
                }
            }
            assert_eq!(done.unwrap().frame_id, id);
        }
        assert_eq!(r.dropped_frames, 1, "帧1 应在宽限窗外被作废");
        // 帧 1 的迟到分片被忽略，不会"复活"。
        assert!(r.push(a_data[1]).unwrap().is_empty());
        assert!(r.push(a_data[2]).unwrap().is_empty());
    }

    #[test]
    fn out_of_order_frame_completes_within_grace() {
        // 帧 2 先完成、帧 1 的最后一片迟到 → 严格顺序下帧1 已落后交付点，不再交付（防解码乱序）。
        let mut r = Reassembler::new(16);
        let data_a = frame(3_000);
        let a = fragment(1, false, &data_a).unwrap();
        let a_data: Vec<&Vec<u8>> = a.iter().filter(|d| !parse(d).unwrap().parity).collect();
        for d in &a_data[..a_data.len() - 1] {
            assert!(r.push(d).unwrap().is_empty());
        }
        let b = fragment(2, false, &frame(3_000)).unwrap();
        let mut done_b = None;
        for d in &b {
            for f in r.push(d).unwrap() {
                done_b = Some(f);
            }
        }
        assert_eq!(done_b.unwrap().frame_id, 2);
        assert!(r.push(a_data[a_data.len() - 1]).unwrap().is_empty());
        let _ = data_a;
        assert_eq!(r.dropped_frames, 0);
    }

    #[test]
    fn inflight_window_is_bounded() {
        let mut r = Reassembler::new(2);
        for id in 1..=10u32 {
            let parts = fragment(id, false, &frame(3_000)).unwrap();
            assert!(r.push(&parts[0]).unwrap().is_empty());
        }
        assert!(r.pending.len() <= 2);
        assert!(r.dropped_frames >= 8);
    }

    #[test]
    fn frame_id_wraparound_is_ordered() {
        assert!(is_older(u32::MAX, 1));
        assert!(!is_older(1, u32::MAX));
        let mut r = Reassembler::new(4);
        let last = fragment(u32::MAX, true, &frame(10)).unwrap();
        let next = fragment(0, false, &frame(10)).unwrap();
        assert_eq!(r.push(&last[0]).unwrap()[0].frame_id, u32::MAX);
        assert_eq!(r.push(&next[0]).unwrap()[0].frame_id, 0);
    }

    #[test]
    fn custom_mtu_fragmentation_and_frame_budget_follow_mtu() {
        // 自定义外层 MTU 分片 + 关闭 FEC 时不产生任何校验片
        let parts = fragment_with_options(7, true, &frame(2_000), 600, false).unwrap();
        assert!(parts.iter().all(|p| p.len() <= 600));
        assert!(parts.iter().all(|p| !parse(p).unwrap().parity));
        // max_frame_bytes_for 必须与分片器的钳制/上限一致
        assert_eq!(
            max_frame_bytes_for(600),
            MAX_FRAGMENTS * (600 - FRAG_HEADER_LEN)
        );
        assert_eq!(max_frame_bytes_for(1), MAX_FRAGMENTS * 64);
        assert_eq!(max_frame_bytes_for(MAX_DATAGRAM * 4), max_frame_bytes());
        assert!(
            fragment_with_fec_parity(8, false, &vec![0u8; max_frame_bytes_for(600)], 600, 0)
                .is_ok()
        );
        assert!(matches!(
            fragment_with_fec_parity(8, false, &vec![0u8; max_frame_bytes_for(600) + 1], 600, 0),
            Err(FragError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn push_at_batch_drains_all_consecutive_ready_frames() {
        // 帧 0 已交付（水位锚在 1）；帧 1 缺失期间帧 2、3 已完整就绪；
        // 帧 1 最后一片到达后应一次交付 1、2、3，而不是只交付 1、其余滞留 ready。
        let mut r = Reassembler::new(8);
        let mut got0 = Vec::new();
        for d in &fragment(0, true, &frame(200)).unwrap() {
            got0.extend(r.push(d).unwrap());
        }
        assert_eq!(got0.iter().map(|f| f.frame_id).collect::<Vec<_>>(), vec![0]);
        let f1 = fragment(1, false, &frame(3_000)).unwrap();
        let f1_data: Vec<&Vec<u8>> = f1.iter().filter(|d| !parse(d).unwrap().parity).collect();
        for d in &f1_data[..f1_data.len() - 1] {
            assert!(r.push(d).unwrap().is_empty());
        }
        let mut early = Vec::new();
        for d in fragment(2, false, &frame(3_000))
            .unwrap()
            .iter()
            .chain(fragment(3, false, &frame(3_000)).unwrap().iter())
        {
            early.extend(r.push(d).unwrap());
        }
        assert!(early.is_empty(), "帧 2/3 必须等帧 1，不得越过乱序交付");
        let batch = r.push(f1_data[f1_data.len() - 1]).unwrap();
        let ids: Vec<u32> = batch.iter().map(|f| f.frame_id).collect();
        assert_eq!(ids, vec![1, 2, 3], "一次 push 必须排空全部连续就绪帧");
        assert!(r.ready.is_empty());
    }

    #[test]
    fn uni_stream_external_delivery_advances_watermark_and_drains_ready() {
        // 帧 1 大帧 datagram 回退到 uni-stream；帧 2 已由 datagram 乱序完整就绪，
        // 帧 1 经流交付后必须推进 next_deliver 并把帧 2 一并交付，不能滞留在 ready 等 33 帧。
        let mut r = Reassembler::new(8);
        let f0 = fragment(0, true, &frame(200)).unwrap();
        let f2 = fragment(2, false, &frame(3_000)).unwrap();
        let mut got = Vec::new();
        for d in &f0 {
            got.extend(r.push(d).unwrap());
        }
        assert_eq!(got.iter().map(|f| f.frame_id).collect::<Vec<_>>(), vec![0]);
        // 帧 1 只到达部分分片（发送一半失败后回退）
        let f1 = fragment(1, false, &frame(4_000)).unwrap();
        let f1_data: Vec<&Vec<u8>> = f1.iter().filter(|d| !parse(d).unwrap().parity).collect();
        assert!(r.push(f1_data[0]).unwrap().is_empty());
        // 帧 2 完整到达：锚在 next_deliver=1，滞留 ready
        let mut later = Vec::new();
        for d in &f2 {
            later.extend(r.push(d).unwrap());
        }
        assert!(later.is_empty(), "帧 2 必须等帧 1 交付后才能按序交付");
        let external = Reassembled {
            frame_id: 1,
            keyframe: false,
            data: frame(17),
        };
        let delivered = r.push_external(external.clone());
        let ids: Vec<u32> = delivered.iter().map(|f| f.frame_id).collect();
        assert_eq!(ids, vec![1, 2], "外部交付应同步推进水位并排空 ready");
        assert_eq!(delivered[0].data, external.data);
        assert_eq!(delivered[1].data, frame(3_000));
        assert!(r.pending.is_empty(), "帧 1 的残留分片应被清理");
        // 帧 1 迟到的 datagram 分片被忽略，不重复交付
        assert!(r.push(f1_data[1]).unwrap().is_empty());
        // 帧 3 正常按序立即交付
        let f3 = fragment(3, false, &frame(3_000)).unwrap();
        let mut got3 = Vec::new();
        for d in &f3 {
            got3.extend(r.push(d).unwrap());
        }
        assert_eq!(got3.iter().map(|f| f.frame_id).collect::<Vec<_>>(), vec![3]);
    }

    #[test]
    fn external_delivery_of_stale_frame_is_ignored_and_overflow_uses_wrapping_order() {
        // 1) 已交付更晚帧后，迟到的流回退副本不得倒退水位
        let mut r = Reassembler::new(8);
        let mut got = Vec::new();
        for d in &fragment(5, false, &frame(50)).unwrap() {
            got.extend(r.push(d).unwrap());
        }
        assert_eq!(got.iter().map(|f| f.frame_id).collect::<Vec<_>>(), vec![5]);
        assert!(r
            .push_external(Reassembled {
                frame_id: 4,
                keyframe: false,
                data: vec![1],
            })
            .is_empty());

        // 2) u32 回绕场景下 ready 溢出必须按回绕语义选择最旧的 MAX 而不是数值最小的 0
        let mut w = Reassembler::new(1);
        let ext = w.push_external(Reassembled {
            frame_id: u32::MAX - 2,
            keyframe: true,
            data: vec![0],
        });
        assert_eq!(
            ext.iter().map(|f| f.frame_id).collect::<Vec<_>>(),
            vec![u32::MAX - 2]
        );
        // next_deliver = MAX-1；完成 MAX、0、1 → ready 超过 max_inflight*2=2 时强制跳到最旧帧 MAX
        for (idx, id) in [u32::MAX, 0, 1].into_iter().enumerate() {
            let mut out = Vec::new();
            for d in &fragment(id, false, &frame(64)).unwrap() {
                out.extend(w.push(d).unwrap());
            }
            if idx < 2 {
                assert!(out.is_empty(), "应等待 MAX-1，不得越过乱序交付 {out:?}");
            } else {
                // 溢出保护按回绕语义选出最旧就绪帧 MAX（而非 BTreeMap 数值最小 key 0），并批量排空连续就绪帧。
                let ids: Vec<u32> = out.iter().map(|f| f.frame_id).collect();
                assert_eq!(ids, vec![u32::MAX, 0, 1]);
            }
        }
        // 被跳过的 MAX-1 迟到后只经 datagram 完成，也已落后于水位，不再交付。
        let mut late = Vec::new();
        for d in &fragment(u32::MAX - 1, false, &frame(64)).unwrap() {
            late.extend(w.push(d).unwrap());
        }
        assert!(late.is_empty());
        assert!(w
            .push_external(Reassembled {
                frame_id: u32::MAX - 1,
                keyframe: false,
                data: vec![9],
            })
            .is_empty());
    }

    #[test]
    fn phase_d_reassembler_enforces_byte_budget_and_age_deadline() {
        // 1) 单帧超期（> 200ms）淘汰
        let mut r = Reassembler::with_limits(8, 1024 * 1024, 200);
        let f1 = fragment_with_options(1, false, &frame(2_500), MAX_DATAGRAM, false).unwrap();
        let f2 = fragment_with_options(2, false, &frame(2_500), MAX_DATAGRAM, false).unwrap();
        assert!(push1_at(&mut r, &f1[0], 1_000).is_none());
        assert!(push1_at(&mut r, &f2[0], 1_250).is_none());
        assert_eq!(r.dropped_frames, 1, "frame 1 exceeded 200ms age deadline");

        // 2) 字节预算上限淘汰最旧未完成帧
        let mut rb = Reassembler::with_limits(16, MAX_DATAGRAM * 2, 10_000);
        for id in 1..=5u32 {
            let parts =
                fragment_with_options(id, false, &frame(2_200), MAX_DATAGRAM, false).unwrap();
            let _ = rb.push_at(&parts[0], 1_000 + id as u64 * 10).unwrap();
        }
        assert!(rb.pending_bytes() <= MAX_DATAGRAM * 2);
        assert!(rb.dropped_frames >= 3);
    }
}
