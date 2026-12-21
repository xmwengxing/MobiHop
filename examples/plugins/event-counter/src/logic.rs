//! 与宿主无关的业务逻辑：把事件折叠成一个可断言的计数器。

pub trait HostSink {
    fn log(&mut self, level: &str, message: &str);
}

pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

/// 事件计数器；宿主无关，可在 tests/mock_host.rs 里直接断言。
#[derive(Debug, Default)]
pub struct EventCounter {
    count: u64,
}

impl EventCounter {
    pub fn on_event(&mut self, sink: &mut impl HostSink, topic: &str, payload: &str) {
        self.count += 1;
        sink.log(
            "info",
            &format!(
                "event #{count} {topic} ({} bytes)",
                payload.len(),
                count = self.count
            ),
        );
    }

    pub fn count(&self) -> u64 {
        self.count
    }
}
