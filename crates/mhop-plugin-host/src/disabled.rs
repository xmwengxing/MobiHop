//! Feature-disabled placeholder. Keeps the public API shape without Wasmtime.

use std::sync::Arc;

use mhop_plugin::PluginStore;

use crate::{EventDispatchReport, HostConfig, HostError, HostServices, LoadedPluginInfo};

/// Placeholder host when `plugin-wasm` is off.
pub struct WasmPluginHost;

impl WasmPluginHost {
    pub fn new(_config: HostConfig) -> Result<Self, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn with_services(
        _config: HostConfig,
        _services: Arc<dyn HostServices>,
    ) -> Result<Self, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn load(&mut self, _store: &PluginStore, _id: &str) -> Result<LoadedPluginInfo, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn unload(&mut self, _id: &str) -> Result<(), HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn reload(
        &mut self,
        _store: &PluginStore,
        _id: &str,
    ) -> Result<LoadedPluginInfo, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn call_ping(&mut self, _id: &str) -> Result<(), HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn call_add(&mut self, _id: &str, _a: i32, _b: i32) -> Result<i32, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn dispatch_event(
        &mut self,
        _topic: &str,
        _payload: &str,
    ) -> Result<EventDispatchReport, HostError> {
        Err(HostError::FeatureDisabled)
    }

    /// 与启用 `plugin-wasm` 的宿主保持同一套公开方法：未启用时同样返回
    /// `FeatureDisabled`，调用方无需按 feature 写两套分支。
    pub fn dispatch_event_to<F>(
        &mut self,
        _topic: &str,
        _payload: &str,
        _audience: F,
    ) -> Result<EventDispatchReport, HostError>
    where
        F: Fn(&str) -> bool,
    {
        Err(HostError::FeatureDisabled)
    }

    pub fn call_agent_request(
        &mut self,
        _id: &str,
        _method: &str,
        _args_json: &str,
    ) -> Result<String, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn list_plugin_tools(&mut self, _id: &str) -> Result<String, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn call_plugin_tool(
        &mut self,
        _id: &str,
        _name: &str,
        _args_json: &str,
    ) -> Result<String, HostError> {
        Err(HostError::FeatureDisabled)
    }

    pub fn is_loaded(&self, _id: &str) -> bool {
        false
    }

    pub fn loaded_ids(&self) -> Vec<String> {
        Vec::new()
    }
}
