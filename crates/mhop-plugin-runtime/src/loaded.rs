//! 统一加载门禁：运行时只能执行已启用、已授权且包目录存在的插件。

use std::path::{Component, Path, PathBuf};

use mhop_plugin::{
    InstalledPlugin, PluginIdentity, PluginManifest, PluginState, PluginStore, Runtime,
};

use crate::error::RuntimeError;

/// 已通过启用/授权检查的插件。
#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub plugin: InstalledPlugin,
    /// `plugins/packages/<id>/<version>`，入口只能从这里解析。
    pub root: PathBuf,
    /// 数据目录（`plugins/` 的父目录），用于运行期重新读取 Registry。
    data_dir: PathBuf,
    /// 加载瞬间的包身份；插件被升级或包被替换后据此识别“过期实例”。
    identity: PluginIdentity,
}

impl LoadedPlugin {
    /// 从数据目录加载并验证状态/授权/包目录。
    pub fn load(data_dir: impl AsRef<Path>, id: &str) -> Result<Self, RuntimeError> {
        let data_dir = data_dir.as_ref().to_path_buf();
        let store = PluginStore::new(&data_dir);
        let plugin = store
            .get(id)?
            .ok_or_else(|| mhop_plugin::PluginError::NotFound(id.to_string()))?;
        if plugin.state != PluginState::Enabled {
            return Err(RuntimeError::NotEnabled(id.to_string()));
        }
        if !plugin.granted.covers(&plugin.manifest.permissions) {
            return Err(RuntimeError::PermissionDenied(
                id.to_string(),
                "all requested permissions".into(),
            ));
        }
        let root = store.installed_root(id)?;
        // 运行时不能信任安装后可能被替换的文件：启用时校验过的包哈希要在这里
        // 再算一次。旧 registry 没有哈希时仍校验 Manifest 自带的签名哈希。
        let actual_hash = mhop_plugin::package_hash(&root)?;
        if !plugin.package_hash.is_empty()
            && !plugin.package_hash.eq_ignore_ascii_case(&actual_hash)
        {
            return Err(RuntimeError::Integrity(format!(
                "plugin {id} package hash changed since install"
            )));
        }
        mhop_plugin::verify_manifest_hash(&plugin.manifest, &actual_hash)?;
        // 依赖必须仍然成立（缺失/被撤销/版本不匹配时不得运行）。
        store.check_dependencies(&plugin.manifest)?;
        Ok(Self {
            identity: PluginIdentity::of(&plugin),
            plugin,
            root,
            data_dir,
        })
    }

    /// 运行期复核授权：**撤销立即生效**。
    ///
    /// 加载时的授权是快照；用户在另一个进程里撤销/停用插件后，正在运行
    /// 的声明式服务、Native Companion 与外部服务必须停止继续行使旧权限。
    /// 每次关键动作前调用本方法即可。
    pub fn revalidate(&self) -> Result<(), RuntimeError> {
        let store = PluginStore::new(&self.data_dir);
        let current = store
            .get(&self.plugin.manifest.id)?
            .ok_or_else(|| RuntimeError::NotEnabled(self.plugin.manifest.id.clone()))?;
        if current.state != PluginState::Enabled {
            return Err(RuntimeError::NotEnabled(self.plugin.manifest.id.clone()));
        }
        // **包身份**复核：升级（或换包）之后，旧实例仍在运行，但当前安装的
        // 已经不是它加载的那份包。旧实例必须停止服务，不能用旧代码/旧权限
        // 继续对外提供能力（同步拒绝）。
        if !self.identity.matches(&current) {
            return Err(RuntimeError::StaleInstance {
                id: self.plugin.manifest.id.clone(),
                loaded_version: self.identity.version.clone(),
                current_version: current.manifest.version.clone(),
            });
        }
        if !current.granted.covers(&current.manifest.permissions) {
            return Err(RuntimeError::PermissionDenied(
                self.plugin.manifest.id.clone(),
                "all requested permissions".into(),
            ));
        }
        store.check_dependencies(&current.manifest)?;
        Ok(())
    }

    pub fn manifest(&self) -> &PluginManifest {
        &self.plugin.manifest
    }

    /// 宿主数据目录（`plugins/` 的父目录）。仅用于受控数据目录注入等明确声明场景。
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// 本实例加载时的包身份（id / 版本 / 包哈希）。
    pub fn identity(&self) -> &PluginIdentity {
        &self.identity
    }

    pub fn require_runtime(&self, expected: Runtime) -> Result<(), RuntimeError> {
        if self.manifest().runtime != expected {
            return Err(RuntimeError::WrongRuntime {
                id: self.manifest().id.clone(),
                actual: self.manifest().runtime.as_str().into(),
                expected: expected.as_str().into(),
            });
        }
        Ok(())
    }

    /// 检查已授予权限（不是 Manifest 请求，而是用户实际批准的范围）。
    pub fn require(&self, key: &str) -> Result<(), RuntimeError> {
        let granted = &self.plugin.granted;
        let allowed = granted.allows(key);
        if !allowed {
            return Err(RuntimeError::PermissionDenied(
                self.manifest().id.clone(),
                key.into(),
            ));
        }
        Ok(())
    }

    /// 解析 Manifest 中的相对入口，并确认它是包目录内的普通文件。
    pub fn entrypoint(&self) -> Result<PathBuf, RuntimeError> {
        let raw = self
            .manifest()
            .entrypoint
            .as_deref()
            .ok_or_else(|| RuntimeError::Config("missing entrypoint".into()))?;
        if raw.is_empty()
            || raw.contains('\0')
            || raw.contains('\\')
            || Path::new(raw).is_absolute()
            || Path::new(raw)
                .components()
                .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(RuntimeError::Entrypoint(PathBuf::from(raw)));
        }
        let path = self.root.join(raw);
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(RuntimeError::Entrypoint(path));
        }
        Ok(path)
    }
}
