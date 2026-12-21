//! 测试用的「坏 Companion」：一启动就失败退出。
//!
//! 用途：验证宿主侧**不会把 Companion 启动失败当成成功**——
//! - 子进程立刻退出 ⇒ `NativeCompanion::start` 必须返回错误；
//! - 错误里必须带上子进程的退出码与 stderr（宿主以前直接丢掉 stderr，
//!   等于把「为什么没起来」吞了）。

fn main() {
    eprintln!("[companion-broken] simulated startup failure: cannot open the capture device");
    std::process::exit(3);
}
