#![allow(linker_messages)]
//! MobiHop Wasm Component 插件模板（Rust + wit-bindgen）。
//!
//! 业务逻辑放在 `logic`，可在普通主机上跑单元测试；只有 wasm32 目标才编译
//! WIT 绑定，所以 `cargo test` 不需要 Wasmtime，也不需要节点。

pub mod logic;

#[cfg(target_arch = "wasm32")]
mod guest {
    wit_bindgen::generate!({
        path: "wit",
        world: "plugin",
        generate_all,
    });

    use super::logic::{self, HostSink};

    struct WasmSink;

    impl HostSink for WasmSink {
        fn log(&mut self, level: &str, message: &str) {
            mhop::plugin::host::log(level, message);
        }
    }

    struct Component;

    impl Guest for Component {
        fn ping() {
            mhop::plugin::host::log("info", "plugin ping");
        }

        fn add(a: i32, b: i32) -> i32 {
            logic::add(a, b)
        }

        fn shutdown() {
            mhop::plugin::host::log("info", "plugin shutdown");
        }

        fn on_event(topic: String, payload: String) {
            logic::dispatch_event(&mut WasmSink, &topic, &payload);
        }
    }

    export!(Component);
}
