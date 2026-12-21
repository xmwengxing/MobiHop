//! 无节点、无 Wasm 运行时的 Mock Host：断言插件确实调用了宿主接口。

use mhop_event_counter_plugin::logic::{self, EventCounter, HostSink};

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
    let mut counter = EventCounter::default();
    counter.on_event(&mut host, "peer-up", "{\"id\":1}");
    counter.on_event(&mut host, "peer-up", "{\"id\":2}");
    assert_eq!(counter.count(), 2);
    assert_eq!(host.calls.len(), 2);
    assert_eq!(host.calls[0].0, "info");
    assert!(host.calls[1].1.contains("event #2"));
}

#[test]
fn add_is_pure() {
    assert_eq!(logic::add(2, 3), 5);
}
