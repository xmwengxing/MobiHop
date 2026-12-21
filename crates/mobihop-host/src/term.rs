//! 终端查询应答（DSR / DA）与最小光标跟踪。
//!
//! ConPTY 启动后会先向「终端」发 `ESC[6n`（DSR：报告光标位置），不少 TUI 也会在绘制前
//! 这样问一次；不回应时子进程要么停在初始化，要么按错误的原点重绘（表现为残影、错位）。
//! 这一层在 PTY 读取线程里就地补上应答，客户端（xterm.js、自有板端）不再需要模拟终端。
//!
//! 职责边界：
//! - 只维护**光标位置 + 尺寸**，用于生成应答；不做渲染、不改写输出字节
//!   （输出仍按原始字节广播给客户端）。
//! - 只应答**查询**类序列，其他 CSI/OSC 只用于更新光标状态。
//!
//! 已知近似（都会写进 `Agent Host 说明` §10）：宽字符按 1 格计（未接 `unicode-width`）、
//! 制表位固定 8、滚动区（DECSTBM）不参与光标换算、保存/恢复光标（DECSC/DECRC）不建模。

/// 未终止的转义序列最多缓存多少字节；超过就丢弃，避免被畸形输出撑爆内存。
const MAX_PENDING: usize = 1024;

/// CSI / OSC 的终止判定结果。
enum Step {
    /// 本序列结束，下一个字节下标。
    Next(usize),
    /// 序列跨块截断，剩余字节留到下一块。
    Incomplete,
    /// 字符串型序列超长仍未终止：当作普通数据丢弃这一段。
    Oversized,
}

/// 终端状态机 + 查询应答。
pub(crate) struct TerminalResponder {
    cols: u16,
    rows: u16,
    /// 0 基光标行 / 列。
    row: u16,
    col: u16,
    /// 上一块末尾未解析完的转义序列。
    pending: Vec<u8>,
    answered: u64,
}

impl TerminalResponder {
    pub(crate) fn new(cols: u16, rows: u16) -> Self {
        Self {
            cols: cols.max(1),
            rows: rows.max(1),
            row: 0,
            col: 0,
            pending: Vec::new(),
            answered: 0,
        }
    }

    pub(crate) fn resize(&mut self, cols: u16, rows: u16) {
        self.cols = cols.max(1);
        self.rows = rows.max(1);
        self.row = self.row.min(self.rows - 1);
        self.col = self.col.min(self.cols - 1);
    }

    /// 已应答的查询数（诊断与测试用）。
    pub(crate) fn answered(&self) -> u64 {
        self.answered
    }

    /// 喂入一段输出，返回需要写回 PTY 的应答字节（通常为空）。
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        if chunk.is_empty() {
            return Vec::new();
        }
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(chunk);

        let mut replies = Vec::new();
        let mut i = 0;
        while i < data.len() {
            let byte = data[i];
            match byte {
                0x1b => match self.escape(&data, i, &mut replies) {
                    Step::Next(next) => i = next,
                    Step::Incomplete => {
                        self.stash(&data[i..]);
                        break;
                    }
                    Step::Oversized => break,
                },
                0x08 => {
                    self.col = self.col.saturating_sub(1);
                    i += 1;
                }
                b'\r' => {
                    self.col = 0;
                    i += 1;
                }
                b'\n' => {
                    self.line_feed();
                    i += 1;
                }
                0x0b | 0x0c => {
                    self.line_feed();
                    i += 1;
                }
                b'\t' => {
                    self.tab();
                    i += 1;
                }
                b if b < 0x20 || b == 0x7f => i += 1,
                b => {
                    // 一个字符占一格（宽字符近似，见模块注释）；跳过 UTF-8 后续字节。
                    let len = utf8_len(b).min(data.len() - i);
                    self.advance(1);
                    i += len;
                }
            }
        }
        replies
    }

    fn stash(&mut self, tail: &[u8]) {
        if tail.len() > MAX_PENDING {
            self.pending.clear();
        } else {
            self.pending = tail.to_vec();
        }
    }

    fn escape(&mut self, data: &[u8], start: usize, replies: &mut Vec<u8>) -> Step {
        let Some(&kind) = data.get(start + 1) else {
            return Step::Incomplete;
        };
        match kind {
            b'[' => {
                let mut end = start + 2;
                while end < data.len() && !(0x40..=0x7e).contains(&data[end]) {
                    end += 1;
                }
                if end >= data.len() {
                    return Step::Incomplete;
                }
                self.csi(&data[start + 2..end], data[end], replies);
                Step::Next(end + 1)
            }
            // OSC / DCS / APC / PM / SOS：BEL 或 ESC \ 终止。
            b']' | b'P' | b'_' | b'^' | b'X' => {
                let mut end = start + 2;
                while end < data.len() {
                    match data[end] {
                        0x07 => return Step::Next(end + 1),
                        0x1b => match data.get(end + 1) {
                            Some(b'\\') => return Step::Next(end + 2),
                            Some(_) => {}
                            None => return Step::Incomplete,
                        },
                        _ => {}
                    }
                    end += 1;
                }
                if data.len() - start > MAX_PENDING {
                    Step::Oversized
                } else {
                    Step::Incomplete
                }
            }
            // 字符集指定（ESC ( B 等）：恰好再吃一个字节。
            b'(' | b')' | b'*' | b'+' | b'-' | b'.' | b'/' => {
                if start + 2 >= data.len() {
                    Step::Incomplete
                } else {
                    Step::Next(start + 3)
                }
            }
            other => {
                match other {
                    b'c' => {
                        // RIS：完全重置。
                        self.row = 0;
                        self.col = 0;
                    }
                    b'M' => self.reverse_index(),
                    b'D' => self.line_feed(),
                    b'E' => {
                        self.col = 0;
                        self.line_feed();
                    }
                    _ => {}
                }
                Step::Next(start + 2)
            }
        }
    }

    fn csi(&mut self, params: &[u8], final_byte: u8, replies: &mut Vec<u8>) {
        let mut body = params;
        let mut prefix = None;
        if let Some(&first) = params.first() {
            if matches!(first, b'?' | b'>' | b'=') {
                prefix = Some(first);
                body = &params[1..];
            }
        }
        let nums: Vec<u16> = body
            .split(|&b| b == b';')
            .map(|part| {
                std::str::from_utf8(part)
                    .ok()
                    .and_then(|text| text.parse::<u16>().ok())
                    .unwrap_or(0)
            })
            .collect();
        // CSI 缺省参数的含义是 1（0 也按缺省处理），与 DEC 一致。
        let arg = |idx: usize, default: u16| {
            nums.get(idx)
                .copied()
                .filter(|value| *value > 0)
                .unwrap_or(default)
        };
        let first = nums.first().copied().unwrap_or(0);

        match prefix {
            Some(b'?') => match final_byte {
                // 进入备用屏（1049 / 1047 / 47）：新屏从原点开始绘制。
                b'h' if nums.iter().any(|mode| matches!(mode, 47 | 1047 | 1049)) => {
                    self.row = 0;
                    self.col = 0;
                }
                b'n' if first == 6 => {
                    // DECXCPR：`ESC[?6n` → 行;列;页。
                    let reply = format!("\x1b[?{};{};1R", self.row + 1, self.col + 1);
                    replies.extend_from_slice(reply.as_bytes());
                    self.answered += 1;
                }
                _ => {}
            },
            Some(b'>') => {
                if final_byte == b'c' {
                    // DA2：VT100 级别设备属性。
                    replies.extend_from_slice(b"\x1b[>0;10;1c");
                    self.answered += 1;
                }
            }
            Some(b'=') => {
                if final_byte == b'c' {
                    // DA3：等同 VT100 + AVO。
                    replies.extend_from_slice(b"\x1b[?1;2c");
                    self.answered += 1;
                }
            }
            _ => match final_byte {
                b'n' => match first {
                    5 => {
                        replies.extend_from_slice(b"\x1b[0n");
                        self.answered += 1;
                    }
                    6 => {
                        let reply = format!("\x1b[{};{}R", self.row + 1, self.col + 1);
                        replies.extend_from_slice(reply.as_bytes());
                        self.answered += 1;
                    }
                    _ => {}
                },
                // DA1：`ESC[c` / `ESC[0c` → VT100 with advanced video。
                b'c' => {
                    if first == 0 || first == 1 {
                        replies.extend_from_slice(b"\x1b[?1;2c");
                        self.answered += 1;
                    }
                }
                b'H' | b'f' => {
                    self.row = (arg(0, 1) - 1).min(self.rows - 1);
                    self.col = (arg(1, 1) - 1).min(self.cols - 1);
                }
                b'A' => self.row = self.row.saturating_sub(arg(0, 1)),
                b'B' => self.row = self.row.saturating_add(arg(0, 1)).min(self.rows - 1),
                b'C' => self.col = self.col.saturating_add(arg(0, 1)).min(self.cols - 1),
                b'D' => self.col = self.col.saturating_sub(arg(0, 1)),
                b'E' => {
                    self.row = self.row.saturating_add(arg(0, 1)).min(self.rows - 1);
                    self.col = 0;
                }
                b'F' => {
                    self.row = self.row.saturating_sub(arg(0, 1));
                    self.col = 0;
                }
                b'G' | b'`' => self.col = (arg(0, 1) - 1).min(self.cols - 1),
                b'd' => self.row = (arg(0, 1) - 1).min(self.rows - 1),
                // ED：清屏（2 / 3）后光标回原点。
                b'J' if matches!(first, 2 | 3) => {
                    self.row = 0;
                    self.col = 0;
                }
                _ => {}
            },
        }
    }

    fn advance(&mut self, cells: u16) {
        let next = u32::from(self.col) + u32::from(cells);
        if next >= u32::from(self.cols) {
            self.col = 0;
            self.line_feed();
        } else {
            self.col = next as u16;
        }
    }

    fn line_feed(&mut self) {
        if self.row + 1 < self.rows {
            self.row += 1;
        }
    }

    fn reverse_index(&mut self) {
        self.row = self.row.saturating_sub(1);
    }

    fn tab(&mut self) {
        let next = (u32::from(self.col) / 8 + 1) * 8;
        self.col = (next.min(u32::from(self.cols - 1))) as u16;
    }
}

fn utf8_len(lead: u8) -> usize {
    match lead {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn responder() -> TerminalResponder {
        TerminalResponder::new(80, 24)
    }

    #[test]
    fn dsr_reports_tracked_cursor() {
        let mut term = responder();
        assert!(term.feed(b"abc").is_empty());
        assert!(term.feed(b"\x1b[5;10H").is_empty());
        assert!(term.feed(b"xy").is_empty());
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[5;12R");
        assert_eq!(term.answered(), 1);
    }

    #[test]
    fn dsr_survives_chunk_boundary() {
        let mut term = responder();
        assert!(term.feed(b"ok\x1b[").is_empty());
        assert!(term.feed(b"").is_empty());
        assert_eq!(term.feed(b"6n"), b"\x1b[1;3R");
    }

    #[test]
    fn queries_answer_with_standard_replies() {
        let mut term = responder();
        assert_eq!(term.feed(b"\x1b[c"), b"\x1b[?1;2c");
        assert_eq!(term.feed(b"\x1b[0c"), b"\x1b[?1;2c");
        assert_eq!(term.feed(b"\x1b[>c"), b"\x1b[>0;10;1c");
        assert_eq!(term.feed(b"\x1b[5n"), b"\x1b[0n");
        assert_eq!(term.feed(b"\x1b[?6n"), b"\x1b[?1;1;1R");
        assert_eq!(term.answered(), 5);
    }

    #[test]
    fn text_wraps_and_line_feeds() {
        let mut term = TerminalResponder::new(10, 4);
        term.feed(b"0123456789ab");
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[2;3R");
        term.feed(b"\r\n");
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[3;1R");
        // 超出底部不再下行（滚动区行为由子进程负责）。
        term.feed(b"\x1b[99;1H");
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[4;1R");
    }

    #[test]
    fn clears_and_alt_screen_rehome_cursor() {
        let mut term = responder();
        term.feed(b"\x1b[10;20H");
        term.feed(b"\x1b[2J");
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[1;1R");
        term.feed(b"\x1b[7;7H\x1b[?1049h");
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[1;1R");
    }

    #[test]
    fn osc_and_utf8_do_not_corrupt_tracking() {
        let mut term = responder();
        term.feed("\x1b]0;标题 window\x07".as_bytes());
        term.feed("你好".as_bytes());
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[1;3R");
        // 跨块的 OSC 也能正常收尾。
        term.feed(b"\x1b]2;partial");
        assert_eq!(term.feed(b"-rest\x07Z\x1b[6n"), b"\x1b[1;4R");
    }

    #[test]
    fn resize_clamps_and_query_cache_is_bounded() {
        let mut term = TerminalResponder::new(80, 24);
        term.feed(b"\x1b[20;70H");
        term.resize(20, 10);
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[10;20R");
        // 畸形长序列不会无限缓存。
        let junk = format!("\x1b]{}", "x".repeat(MAX_PENDING + 10));
        assert!(term.feed(junk.as_bytes()).is_empty());
        assert!(term.feed(b"tail").is_empty());
        // 光标在最后一行第 20 列：首字符环绕回行首，随后 3 格。
        assert_eq!(term.feed(b"\x1b[6n"), b"\x1b[10;4R");
    }

    #[test]
    fn large_csi_parameters_saturate_instead_of_overflowing() {
        let mut term = TerminalResponder::new(80, 24);
        let replies = term.feed(b"\x1b[10;10H\x1b[65535B\x1b[65535C\x1b[65535A\x1b[65535D\x1b[6n");
        assert_eq!(replies, b"\x1b[1;1R");
    }
}
