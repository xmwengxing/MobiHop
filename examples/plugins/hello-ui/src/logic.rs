//! 与宿主无关的业务逻辑。测试里注入 `MockHost`，不需要节点或 Wasm 运行时。

pub trait HostSink {
    fn log(&mut self, level: &str, message: &str);
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// 收到事件时只做一件可断言的事：把 topic 与 payload 长度写给宿主。
/// 真实插件应在这里调用 `host::*`，而不是在业务逻辑里直接依赖全局状态。
pub fn dispatch_event(sink: &mut impl HostSink, topic: &str, payload: &str) {
    sink.log(
        "info",
        &format!("event {topic} ({} bytes)", payload.len()),
    );
}
