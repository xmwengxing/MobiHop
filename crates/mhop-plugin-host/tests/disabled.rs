#![cfg(not(feature = "plugin-wasm"))]

use mhop_plugin_host::{HostConfig, HostError, WasmPluginHost};

#[test]
fn wasm_feature_is_off_by_default() {
    assert!(matches!(
        WasmPluginHost::new(HostConfig::default()),
        Err(HostError::FeatureDisabled)
    ));
}
