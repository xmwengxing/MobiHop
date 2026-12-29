//! `mobihop-bundle`：生成安装包（NSIS / deb / AppImage）与 SBOM。
//!
//! 用法：
//! ```text
//! mobihop-bundle --target windows|linux --version 0.0.1 --out dist/bundle
//! mobihop-bundle --target linux --cli-bin target/release/mobihop \
//!   --desktop-bin .../mhop-desktop --plugins-dir .../plugins-bundled \
//!   --icon crates/mhop-desktop/icons/icon.png --docs . \
//!   --depends 'libgtk-3-0t64,libwebkit2gtk-4.1-0' --recommends 'gstreamer1.0-tools' \
//!   --libc-floor 2.39 --out dist/bundle
//! mobihop-bundle --sbom --out dist/sbom
//! ```

use std::path::{Path, PathBuf};

use mobihop_bundle::{BundleSpec, Target, WindowsArch};

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let get = |name: &str| -> Option<String> {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let csv = |value: String| -> Vec<String> {
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };

    let out = PathBuf::from(get("--out").unwrap_or_else(|| "dist/bundle".into()));
    std::fs::create_dir_all(&out)?;

    if args.iter().any(|a| a == "--sbom") {
        // SBOM 由 `tools/gen-sbom.sh` 生成（依赖 cargo metadata + python3）。
        let script = PathBuf::from("tools/gen-sbom.sh");
        if !script.exists() {
            anyhow::bail!("未找到 tools/gen-sbom.sh，请在仓库根目录运行");
        }
        let status = std::process::Command::new("bash")
            .arg(&script)
            .arg(&out)
            .status()?;
        if !status.success() {
            anyhow::bail!("SBOM 生成失败");
        }
        return Ok(());
    }

    // 默认版本跟随 crate 版本（= workspace 版本），不再硬编码过期号（P3-04）。
    let version = get("--version").unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let target = match get("--target").as_deref() {
        Some("windows") => Target::Windows,
        Some("linux") => Target::Linux,
        Some(other) => anyhow::bail!("未知平台: {other}"),
        None => Target::host(),
    };

    let docs_dir = get("--docs").map(PathBuf::from);
    let mut spec = BundleSpec::new("MobiHop", &version, target);
    if let Some(value) = get("--windows-arch") {
        if !matches!(target, Target::Windows) {
            anyhow::bail!("--windows-arch 仅适用于 --target windows");
        }
        spec.windows_arch = WindowsArch::parse(&value)
            .ok_or_else(|| anyhow::anyhow!("未知 Windows 架构: {value}（支持 amd64 / arm64）"))?;
    }
    if let Some(p) = get("--config") {
        spec.default_config = std::fs::read_to_string(&p)?;
    }
    // --desktop-exe <name>: 附带桌面托盘客户端（Windows 客户端套装）。
    if let Some(desktop) = get("--desktop-exe") {
        spec.desktop_binary = Some(desktop);
        // 客户端套装默认启用本地控制 API（托盘/控制台需要 127.0.0.1:19900）；
        // 显式给 --config 时以用户配置为准。
        if get("--config").is_none() {
            spec.default_config = mobihop_bundle::default_client_config_for(&spec.data_dir);
        }
    }
    // --bundled-dir <name>: 随包分发的内置插件目录（相对安装目录；内容由
    // tools/stage-bundled-plugins.ps1 预先生成在 --out 下）。
    if let Some(dir) = get("--bundled-dir") {
        if dir.is_empty()
            || dir.contains("..")
            || dir.contains('/')
            || dir.contains('\\')
            || std::path::Path::new(&dir).is_absolute()
        {
            anyhow::bail!("--bundled-dir 必须是安装目录下的单层目录名: {dir:?}");
        }
        spec.bundled_dir = Some(dir);
    }
    if let Some(value) = get("--libc-floor") {
        spec.libc_floor = Some(value);
    }
    if let Some(value) = get("--depends") {
        spec.extra_depends.extend(csv(value));
    }
    if let Some(value) = get("--recommends") {
        spec.extra_recommends.extend(csv(value));
    }

    // --desktop-bin <path>（Linux）：把桌面端二进制放入 usr/bin/ 并按客户端形态启用本地 API。
    let mut desktop_bin_override: Option<PathBuf> = None;
    if matches!(target, Target::Linux) {
        if let Some(path) = get("--desktop-bin") {
            let path = PathBuf::from(path);
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .ok_or_else(|| anyhow::anyhow!("--desktop-bin 缺少文件名: {}", path.display()))?;
            spec.desktop_binary = Some(name);
            if get("--config").is_none() {
                spec.default_config = mobihop_bundle::default_client_config_for(&spec.data_dir);
            }
            desktop_bin_override = Some(path);
        }
    }

    match target {
        Target::Windows => {
            // 随包文档：拷进打包目录的 docs/，NSIS 用 `File "docs/README.md"` 引用。
            if let Some(docs) = &docs_dir {
                let staging = out.join("docs");
                std::fs::create_dir_all(&staging)?;
                for name in ["README.md", "LICENSE"] {
                    let src = docs.join(name);
                    if src.exists() {
                        let dest = staging.join(name);
                        std::fs::copy(&src, &dest)?;
                        spec.extra_files.insert(format!("docs/{name}"), dest);
                    }
                }
            }
            let path = out.join(format!("{}-setup.nsi", spec.artifact_stem()));
            mobihop_bundle::write_nsis_script(&path, &spec)?;
            // 默认配置随包分发的源文件（NSIS 用 `File /oname=node.toml "node.toml.default"`）。
            // 直接由 spec 写出，确保客户端套装拿到启用 local_api 的版本。
            let cfg = out.join("node.toml.default");
            std::fs::write(&cfg, &spec.default_config)?;
            println!("已生成 NSIS 脚本（UTF-8 BOM，全英文）: {}", path.display());
            println!("已写出默认配置: {}", cfg.display());
            println!(
                "  Windows {}: 先用 tools/stage-wintun.ps1 -Architecture {} 准备随包 DLL、许可证和 SBOM",
                spec.windows_arch.label().to_ascii_uppercase(),
                spec.windows_arch.label()
            );
            println!("  下一步: makensis {} （需安装 NSIS）", path.display());
        }
        Target::Linux => {
            let dir = out.join(spec.artifact_stem());
            // 预建全部目标目录（deb 打包树需要完整目录结构）。
            for sub in [
                "DEBIAN",
                "lib/systemd/system",
                "etc/mobihop",
                "usr/bin",
                "usr/share/applications",
                "usr/share/doc/mobihop",
                "usr/share/mobihop",
                "usr/share/icons/hicolor/512x512/apps",
                "etc/xdg/autostart",
            ] {
                std::fs::create_dir_all(dir.join(sub))?;
            }
            std::fs::write(
                dir.join("DEBIAN/control"),
                mobihop_bundle::deb_control(&spec),
            )?;
            std::fs::write(
                dir.join("DEBIAN/postinst"),
                mobihop_bundle::deb_postinst(&spec),
            )?;
            std::fs::write(dir.join("DEBIAN/prerm"), mobihop_bundle::deb_prerm())?;
            std::fs::write(dir.join("DEBIAN/postrm"), mobihop_bundle::deb_postrm())?;
            std::fs::write(
                dir.join("DEBIAN/conffiles"),
                "/etc/mobihop/node.toml.default\n",
            )?;
            std::fs::write(
                dir.join("lib/systemd/system/mobihop.service"),
                mobihop_bundle::deb_systemd_unit(&spec),
            )?;
            std::fs::write(
                dir.join("etc/mobihop/node.toml.default"),
                &spec.default_config,
            )?;

            // 主二进制 / 桌面端二进制（若调用方传入了路径）。
            if let Some(cli) = get("--cli-bin").map(PathBuf::from) {
                if !cli.is_file() {
                    anyhow::bail!("--cli-bin 不存在: {}", cli.display());
                }
                let dest = dir.join("usr/bin").join(&spec.binary_name);
                std::fs::copy(&cli, &dest)?;
                set_mode(&dest, 0o755)?;
            }
            if let Some(desktop) = &desktop_bin_override {
                if !desktop.is_file() {
                    anyhow::bail!("--desktop-bin 不存在: {}", desktop.display());
                }
                let name = spec.desktop_binary.as_deref().unwrap_or("mhop-desktop");
                let dest = dir.join("usr/bin").join(name);
                std::fs::copy(desktop, &dest)?;
                set_mode(&dest, 0o755)?;
            }

            // 图标（512x512 png）。
            if let Some(icon) = get("--icon").map(PathBuf::from) {
                if !icon.is_file() {
                    anyhow::bail!("--icon 不存在: {}", icon.display());
                }
                let dest = dir.join("usr/share/icons/hicolor/512x512/apps/mobihop.png");
                std::fs::copy(&icon, &dest)?;
            }

            // 内置插件目录：优先 --plugins-dir，否则旧的 --bundled-dir（位于 --out 下）。
            let plugins_src = get("--plugins-dir")
                .map(PathBuf::from)
                .or_else(|| spec.bundled_dir.as_ref().map(|name| out.join(name)));
            if let Some(src) = plugins_src {
                if !src.is_dir() {
                    anyhow::bail!("内置插件目录不存在: {}", src.display());
                }
                copy_dir_recursive(&src, &dir.join("usr/share/mobihop/plugins-bundled"))?;
            }

            // 应用菜单入口（有桌面端 → mhop-desktop；纯 CLI 保持守护进程入口）。
            let desktop_path = dir.join("usr/share/applications/mobihop.desktop");
            let desktop_entry = if spec.desktop_binary.is_some() {
                mobihop_bundle::deb_desktop_entry(&spec)
            } else {
                mobihop_bundle::appimage_desktop(&spec)
            };
            std::fs::write(&desktop_path, desktop_entry)?;

            // 登录自启托盘（仅桌面端套装）。
            if spec.desktop_binary.is_some() {
                let autostart = dir.join("etc/xdg/autostart/mobihop-desktop.desktop");
                std::fs::write(autostart, mobihop_bundle::deb_autostart_entry(&spec))?;
            }

            // 随包文档：deb 的 /usr/share/doc/mobihop/
            if let Some(docs) = &docs_dir {
                let doc_dest = dir.join("usr/share/doc/mobihop");
                for name in ["README.md", "LICENSE"] {
                    let src = docs.join(name);
                    if src.exists() {
                        std::fs::copy(&src, doc_dest.join(name))?;
                    }
                }
            }
            println!("已生成 deb 打包树: {}", dir.display());
            println!(
                "  下一步: dpkg-deb --build {} {}",
                dir.display(),
                spec.artifact_stem()
            );
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> anyhow::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dest = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dest)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &dest)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    std::fs::set_permissions(path, perms)
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}
