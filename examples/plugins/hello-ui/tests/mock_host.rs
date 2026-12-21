//! 无节点、无 Wasm 运行时的 Mock Host：断言插件确实调用了宿主接口。

use hello_ui_plugin::logic::{self, HostSink};

#[derive(Default)]
struct MockHost {
    calls: Vec<(String, String)>,
}

impl HostSink for MockHost {
    fn log(&mut self, level: &str, message: &str) {
        self.calls.push((level.to_string(), message.to_string()));
    }
}

#[test]
fn event_is_reported_to_the_host() {
    let mut host = MockHost::default();
    logic::dispatch_event(&mut host, "peer-up", "{\"id\":1}");
    assert_eq!(host.calls.len(), 1);
    assert_eq!(host.calls[0].0, "info");
    assert!(host.calls[0].1.contains("peer-up"));
}

#[test]
fn add_is_pure() {
    assert_eq!(logic::add(2, 3), 5);
}
