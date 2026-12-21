//! 2048 位滑动窗口防重放（PROTOCOL_DESIGN §3.2）。
//!
//! 每会话每接收方向维护一个窗口：接受 `counter > highest`（推进窗口），
//! 窗口内（`highest - counter < 2048`）查位图去重，窗口外旧包拒绝。
//! rekey 时 [`ReplayWindow::reset`] 清空（新 epoch 独立计数）。

/// 窗口宽度（位）。
pub const WINDOW_BITS: usize = 2048;
/// 位图字数（2048 / 64）。
const WORDS: usize = WINDOW_BITS / 64;

/// 滑动窗口防重放判定器。
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: [u64; WORDS],
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// 构造空窗口（尚未接受任何 counter）。
    pub fn new() -> Self {
        Self {
            highest: 0,
            bitmap: [0; WORDS],
        }
    }

    /// 当前已接受的最高 counter。
    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// 清空窗口（rekey 新 epoch 时调用）。
    pub fn reset(&mut self) {
        self.highest = 0;
        self.bitmap = [0; WORDS];
    }

    /// 判定 `counter` 是否可接受；可接受则记录并返回 `true`，
    /// 重复或过旧返回 `false`。调用方应在 AEAD 校验**之后**调用，
    /// 避免伪造包污染窗口状态。
    pub fn check_and_update(&mut self, counter: u64) -> bool {
        if counter > self.highest {
            self.shift(counter - self.highest);
            self.highest = counter;
            self.set_bit(0);
            return true;
        }
        let diff = self.highest - counter;
        if diff >= WINDOW_BITS as u64 {
            return false; // 落在窗口之外（过旧）
        }
        let idx = diff as usize;
        if self.get_bit(idx) {
            return false; // 窗口内重复
        }
        self.set_bit(idx);
        true
    }

    /// 窗口向更高 counter 推进 `n`：原位 `i` 移至 `i + n`，溢出位丢弃。
    ///
    /// 原地移位（从高字到低字，避免覆盖尚未读取的源位），不再每包新建/拷贝
    /// 一份 256 B 的临时位图 —— 顺序到达（`n = 1`）是数据面最常见路径。
    fn shift(&mut self, n: u64) {
        if n >= WINDOW_BITS as u64 {
            self.bitmap = [0; WORDS];
            return;
        }
        let n = n as usize;
        let word_shift = n / 64;
        let bit_shift = n % 64;
        if word_shift > 0 {
            self.bitmap.copy_within(0..WORDS - word_shift, word_shift);
            self.bitmap[..word_shift].fill(0);
        }
        if bit_shift != 0 {
            // 高字依赖「尚未被改写」的低一字，故必须自高向低遍历。
            for i in (1..WORDS).rev() {
                self.bitmap[i] =
                    (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> (64 - bit_shift));
            }
            self.bitmap[0] <<= bit_shift;
        }
    }

    fn get_bit(&self, idx: usize) -> bool {
        self.bitmap[idx / 64] & (1u64 << (idx % 64)) != 0
    }

    fn set_bit(&mut self, idx: usize) {
        self.bitmap[idx / 64] |= 1u64 << (idx % 64);
    }
}
