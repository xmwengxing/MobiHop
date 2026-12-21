//! 单网卡 → 受控多网并发模式的磁盘初始化。
//!
//! 多实例 supervisor 以 `mhop multi --manifest` 为启动入口，但桌面端与系统
//! 服务的启动命令始终是 `mhop up --config <node.toml>`。这里用 `node.toml`
//! 同目录的 `multi-mode.json` 标记把“本次启动应进入清单模式”持久化：
//! 启动链读取到标记后交给 [`crate::multi::run_manifest`]，退出多网并发时
//! 只删除标记并在下次重启恢复单网卡启动，不破坏原始 `node.toml`。
//!
//! 启用时生成两份独立实例配置：
//! - 主实例仍使用原始 `node.toml`（若开启 `virtual_ipv4_auto`，先固化为当前
//!   已派生的显式地址，因为多实例隔离域需要在启动前确定）；
//! - 第二实例从所选网络档案生成，自动分配独立 UDP 端口、TUN 接口名、数据
//!   目录与虚拟网段，并剥离多实例 PoC 不支持的子网宣告/出口/额外路由等项。

use std::fs;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use ipnet::IpNet;
use mhop_rpc::config::ConfigStoreError;
use mhop_rpc::multi::{MultiSetupProfile, MultiSetupResult, MultiSetupView};
use mobihop_proto::NodeId;
use serde::{Deserialize, Serialize};
use toml_edit::{value, DocumentMut};

use crate::config::Config;

pub const MULTI_MODE_MARKER: &str = "multi-mode.json";
pub const MANAGED_MANIFEST_NAME: &str = "multi-instance.toml";
pub const MANAGED_INSTANCES_DIR: &str = "multi-instances";
const MARKER_VERSION: u32 = 1;
const PRIMARY_ID: &str = "primary";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MultiModeMarker {
    version: u32,
    enabled: bool,
    /// 相对标记文件所在目录，或绝对路径。
    manifest: PathBuf,
}

fn absolute_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    }
}

fn marker_path_for(config_path: &Path) -> PathBuf {
    let absolute = absolute_path(config_path);
    absolute
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(MULTI_MODE_MARKER)
}

fn read_marker(config_path: &Path) -> anyhow::Result<Option<MultiModeMarker>> {
    let path = marker_path_for(config_path);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("读取多网并发标记失败: {}", path.display()))
        }
    };
    let marker: MultiModeMarker = serde_json::from_str(&text)
        .with_context(|| format!("解析多网并发标记失败: {}", path.display()))?;
    if marker.version != MARKER_VERSION {
        bail!(
            "多网并发标记版本不受支持: {}（期望 {MARKER_VERSION}）",
            marker.version
        );
    }
    Ok(Some(marker))
}

/// 启动时调用：若存在已启用的受控标记，返回应交给清单 supervisor 的清单路径。
///
/// 标记不存在或 `enabled = false` 返回 `None`（保持单网卡启动）。标记损坏或
/// 指向缺失清单时返回错误，避免静默退回单网卡而与标记预期的实例配置冲突。
pub fn active_manifest_for(config_path: &Path) -> anyhow::Result<Option<PathBuf>> {
    let Some(marker) = read_marker(config_path)? else {
        return Ok(None);
    };
    if !marker.enabled {
        return Ok(None);
    }
    let base = config_path.parent().unwrap_or_else(|| Path::new("."));
    let manifest = if marker.manifest.is_absolute() {
        marker.manifest.clone()
    } else {
        base.join(&marker.manifest)
    };
    if !manifest.is_file() {
        bail!("多网并发标记指向的清单不存在: {}", manifest.display());
    }
    Ok(Some(fs::canonicalize(&manifest).unwrap_or(manifest)))
}

fn map_fs(error: io::Error, what: &str, path: &Path) -> ConfigStoreError {
    if error.kind() == io::ErrorKind::NotFound {
        ConfigStoreError::NotFound(format!("{what}不存在: {}", path.display()))
    } else {
        ConfigStoreError::Unavailable(format!("{what}失败: {}（{error}）", path.display()))
    }
}

fn read_config_text(path: &Path) -> Result<String, ConfigStoreError> {
    fs::read_to_string(path).map_err(|error| map_fs(error, "读取配置文件", path))
}

fn parse_config(text: &str) -> Result<Config, ConfigStoreError> {
    let config: Config = toml::from_str(text)
        .map_err(|error| ConfigStoreError::Invalid(format!("当前配置文件解析失败: {error}")))?;
    config
        .validate_static()
        .map_err(|error| ConfigStoreError::Invalid(format!("当前配置校验失败: {error}")))?;
    Ok(config)
}

fn profile_store(profiles_path: &Path) -> crate::profiles::ProfileStore {
    crate::profiles::ProfileStore::new(profiles_path)
}

fn resolve_profile_cidr(
    profile: &crate::profiles::StoredProfile,
    node_id: Option<NodeId>,
) -> Result<IpNet, String> {
    let parsed = crate::profiles::parse_virtual_ipv4(&profile.virtual_ipv4)
        .map_err(|_| format!("虚拟网段无效：{}", profile.virtual_ipv4));
    match parsed {
        Ok(cidr) if !cidr.addr().is_unspecified() => Ok(cidr),
        _ if profile.virtual_ipv4_auto => {
            let node_id = node_id.ok_or_else(|| "自动派生虚拟网段需要本机 NodeId".to_string())?;
            let key = mobihop_crypto::kdf::psk(&profile.network_name, &profile.psk);
            Ok(IpNet::V4(crate::vnet::derive_virtual_ipv4(&key, &node_id)))
        }
        Err(error) => Err(error),
        _ => Err("虚拟网段是 0.0.0.0（尚未派生具体地址）".into()),
    }
}

/// 当前主配置会阻止多网并发的项（与 `validate_multi_instances` 的约束对应）。
fn current_blockers(config: &Config) -> Vec<String> {
    let mut blockers = Vec::new();
    if !config.is_network_configured() {
        blockers.push("当前节点尚未入网：请先创建或加入主网络".into());
    }
    if !config.advertise_subnets.is_empty() {
        blockers
            .push("当前主网络启用了子网宣告（advertise_subnets），多网并发暂不支持子网网关".into());
    }
    if config.exit_node.is_some() {
        blockers.push("当前主网络配置了出口节点（exit_node），多网并发暂不支持".into());
    }
    if config.unified_tunnel {
        blockers.push("当前主网络启用了统一隧道（unified_tunnel），多网并发暂不支持".into());
    }
    if !config.routes.is_empty() {
        blockers.push("当前主网络配置了额外系统路由（routes），多网并发暂不支持".into());
    }
    blockers
}

fn explicit_primary_cidr(
    config: &Config,
    node_id: Option<NodeId>,
) -> Result<IpNet, ConfigStoreError> {
    match config.virtual_ipv4 {
        Some(cidr) if !cidr.addr().is_unspecified() => Ok(cidr),
        _ if config.virtual_ipv4_auto => {
            let node_id = node_id.ok_or_else(|| {
                ConfigStoreError::Invalid(
                    "当前虚拟地址为自动派生，但缺少本机 NodeId；请先重启节点后重试".into(),
                )
            })?;
            let key = mobihop_crypto::kdf::psk(&config.network_name, &config.psk);
            Ok(IpNet::V4(crate::vnet::derive_virtual_ipv4(&key, &node_id)))
        }
        _ => Err(ConfigStoreError::Invalid(
            "当前主网络没有可用的 IPv4 地址，无法确定多实例隔离域".into(),
        )),
    }
}

fn profile_virtual_cidr(
    profile: &crate::profiles::StoredProfile,
    node_id: Option<NodeId>,
) -> Result<IpNet, String> {
    resolve_profile_cidr(profile, node_id)
}

fn setup_profiles(
    profiles: &[crate::profiles::StoredProfile],
    current_network: &str,
    node_id: Option<NodeId>,
) -> Vec<MultiSetupProfile> {
    profiles
        .iter()
        .filter(|profile| profile.network_name != current_network)
        .map(|profile| {
            let mut note = None;
            if profile.temporary {
                note = Some("临时协助档案不能作为并发实例".into());
            } else if profile.network_name.trim().is_empty() || profile.psk.trim().is_empty() {
                note = Some("档案缺少网络名或入网凭据，请先补全".into());
            } else if !mhop_rpc::profiles::is_known_scenario(&profile.scenario) {
                note = Some("档案场景不受支持".into());
            } else if let Err(error) = profile_virtual_cidr(profile, node_id) {
                note = Some(error);
            }
            MultiSetupProfile {
                id: profile.id.clone(),
                name: profile.name.clone(),
                network_name: profile.network_name.clone(),
                virtual_ipv4: profile.virtual_ipv4.clone(),
                virtual_ipv4_auto: profile.virtual_ipv4_auto,
                selectable: note.is_none(),
                note,
            }
        })
        .collect()
}

/// `GET /api/v1/multi/setup` 的本地实现。
pub fn setup_view(
    config_path: &Path,
    profiles_path: &Path,
    node_id: Option<NodeId>,
) -> Result<MultiSetupView, ConfigStoreError> {
    let text = read_config_text(config_path)?;
    let config = parse_config(&text)?;
    let profile_file = profile_store(profiles_path).load()?;
    let managed = read_marker(config_path)
        .map_err(|error| ConfigStoreError::Unavailable(format!("{error:#}")))?
        .is_some_and(|marker| marker.enabled);
    let config_path = absolute_path(config_path);
    let config_dir = config_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf();
    let manifest_path = config_dir.join(MANAGED_MANIFEST_NAME);
    Ok(MultiSetupView {
        managed,
        config_path: config_path.display().to_string(),
        manifest_path: manifest_path.display().to_string(),
        current_network_name: config.network_name.clone(),
        current_virtual_ipv4: config.virtual_ipv4.map(|cidr| cidr.to_string()),
        current_virtual_ipv4_auto: config.virtual_ipv4_auto,
        blockers: current_blockers(&config),
        profiles: setup_profiles(&profile_file.profiles, &config.network_name, node_id),
    })
}

fn sanitize_instance_id(profile_id: &str, existing: &[String]) -> String {
    let mut id: String = profile_id
        .chars()
        .filter_map(|ch| {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' || lower == '_'
            {
                Some(lower)
            } else {
                None
            }
        })
        .take(48)
        .collect();
    if id.is_empty()
        || !id
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
    {
        id = format!("net-{id}");
    }
    if id == PRIMARY_ID || existing.iter().any(|item| item == &id) {
        id = format!("net-{id}");
    }
    id
}

fn allocate_udp_port(avoid: u16) -> Result<u16, ConfigStoreError> {
    for _ in 0..64 {
        let socket = UdpSocket::bind(("0.0.0.0", 0)).map_err(|error| {
            ConfigStoreError::Unavailable(format!("分配多网实例 UDP 端口失败: {error}"))
        })?;
        let port = socket
            .local_addr()
            .map_err(|error| {
                ConfigStoreError::Unavailable(format!("读取临时 UDP 端口失败: {error}"))
            })?
            .port();
        if port != 0 && port != avoid {
            return Ok(port);
        }
    }
    Err(ConfigStoreError::Unavailable(
        "无法为多网实例分配可用的 UDP 端口，请稍后重试".into(),
    ))
}

fn unique_interface_name(base: &str, avoid: &str) -> String {
    let cleaned: String = base
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .take(11)
        .collect();
    let stem = if cleaned.is_empty() {
        "mh".to_string()
    } else {
        cleaned
    };
    for index in 1..=99 {
        let candidate = format!("{stem}{index}");
        if candidate.len() <= 15 && !candidate.eq_ignore_ascii_case(avoid) {
            return candidate;
        }
    }
    format!("mh{}", std::process::id() % 1000)
}

fn toml_string(value: &str) -> String {
    toml::Value::String(value.to_string()).to_string()
}

fn set_string(doc: &mut DocumentMut, key: &str, text: &str) -> Result<(), ConfigStoreError> {
    doc[key] = value(text);
    Ok(())
}

fn remove_keys(doc: &mut DocumentMut, keys: &[&str]) {
    for key in keys {
        doc.remove(key);
    }
}

fn normalize_primary_text(
    text: &str,
    old_config: &Config,
    node_id: Option<NodeId>,
) -> Result<(String, Config), ConfigStoreError> {
    let primary_cidr = explicit_primary_cidr(old_config, node_id)?;
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|error| ConfigStoreError::Unavailable(format!("解析配置文件失败: {error}")))?;
    if old_config.virtual_ipv4_auto || old_config.virtual_ipv4.is_none() {
        doc["virtual_ipv4"] = value(primary_cidr.to_string());
        doc.remove("virtual_ipv4_auto");
    }
    let updated = doc.to_string();
    let parsed = parse_config(&updated)?;
    Ok((updated, parsed))
}

struct SecondarySpec<'a> {
    id: &'a str,
    interface_name: &'a str,
    udp_port: u16,
    data_dir: &'a Path,
}

fn build_secondary_text(
    current_text: &str,
    primary: &Config,
    profile: &crate::profiles::StoredProfile,
    secondary_cidr: IpNet,
    spec: &SecondarySpec<'_>,
) -> Result<(String, Config), ConfigStoreError> {
    let activated = crate::profiles::activate_candidate(current_text, profile)
        .map_err(|error| ConfigStoreError::Invalid(format!("生成第二网络配置失败: {error}")))?;
    let mut doc: DocumentMut = activated
        .parse()
        .map_err(|error| ConfigStoreError::Unavailable(format!("解析第二网络配置失败: {error}")))?;

    remove_keys(
        &mut doc,
        &[
            "virtual_ipv4_auto",
            "virtual_ipv6",
            "local_api_listen",
            "dns_listen",
            "dns_configure_system",
            "tcp_listen",
            "ws_listen",
            "public_addr",
            "advertise_subnets",
            "exit_node",
            "routes",
            "unified_tunnel",
            "gateway_mode",
            "gateway_lan_ip",
            "gateway_lan_interface",
            "tunnel_bypass_cidrs",
            "tunnel_local_cidrs",
            "tunnel_proxy_cidrs",
            "tunnel_dns_egress",
        ],
    );
    let listen = SocketAddr::new(primary.listen.ip(), spec.udp_port).to_string();
    set_string(&mut doc, "virtual_ipv4", &secondary_cidr.to_string())?;
    set_string(&mut doc, "listen", &listen)?;
    doc["listen_dual"] = value(true);
    set_string(&mut doc, "interface_name", spec.interface_name)?;
    set_string(&mut doc, "data_dir", &spec.data_dir.to_string_lossy())?;
    set_string(&mut doc, "instance_id", spec.id)?;
    set_string(&mut doc, "port_mapping", "off")?;

    let secondary_text = doc.to_string();
    let secondary = parse_config(&secondary_text)?;
    Ok((secondary_text, secondary))
}

fn marker_json(manifest: &str) -> Result<Vec<u8>, ConfigStoreError> {
    let marker = MultiModeMarker {
        version: MARKER_VERSION,
        enabled: true,
        manifest: PathBuf::from(manifest),
    };
    let mut bytes = serde_json::to_vec_pretty(&marker)
        .map_err(|error| ConfigStoreError::Internal(format!("序列化多网并发标记失败: {error}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// 启用受控多网并发（写入实例配置、清单与启动标记；重启后生效）。
pub fn enable_multi_mode(
    config_path: &Path,
    profiles_path: &Path,
    node_id: Option<NodeId>,
    profile_id: &str,
) -> Result<MultiSetupResult, ConfigStoreError> {
    if active_manifest_for(config_path)
        .map_err(|error| ConfigStoreError::Unavailable(format!("{error:#}")))?
        .is_some()
    {
        return Err(ConfigStoreError::Conflict(
            "当前已经处于多网并发模式，无需重复启用".into(),
        ));
    }
    let config_path = absolute_path(config_path);
    let current_text = read_config_text(&config_path)?;
    let old_config = parse_config(&current_text)?;
    let blockers = current_blockers(&old_config);
    if !blockers.is_empty() {
        return Err(ConfigStoreError::Invalid(blockers.join("；")));
    }
    let profile_file = profile_store(profiles_path).load()?;
    let profile = profile_file
        .profiles
        .iter()
        .find(|item| item.id == profile_id)
        .ok_or_else(|| ConfigStoreError::NotFound(format!("网络配置档案 {profile_id} 不存在")))?;
    if profile.temporary {
        return Err(ConfigStoreError::Invalid(
            "临时协助档案不能作为并发实例".into(),
        ));
    }
    if profile.network_name == old_config.network_name {
        return Err(ConfigStoreError::Invalid(
            "第二实例必须使用与主网络不同的 network_name".into(),
        ));
    }
    if profile.psk.trim().is_empty() {
        return Err(ConfigStoreError::Invalid(
            "所选档案缺少入网凭据，请先在网络配置档案中补全".into(),
        ));
    }
    let secondary_cidr =
        profile_virtual_cidr(profile, node_id).map_err(ConfigStoreError::Invalid)?;
    let primary_cidr = explicit_primary_cidr(&old_config, node_id)?;
    if crate::profiles::overlaps(&primary_cidr, &secondary_cidr) {
        return Err(ConfigStoreError::Conflict(format!(
            "第二网络虚拟网段 {} 与主网络 {} 重叠，请先修改档案网段",
            crate::profiles::network_of(&secondary_cidr),
            crate::profiles::network_of(&primary_cidr)
        )));
    }

    let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
    let config_dir = config_dir.to_path_buf();
    let instances_dir = config_dir.join(MANAGED_INSTANCES_DIR);
    let existing_ids = vec![PRIMARY_ID.to_string()];
    let id = sanitize_instance_id(profile_id, &existing_ids);
    let instance_config_path = instances_dir.join(format!("{id}.toml"));
    let instance_data_dir = instances_dir.join(format!("{id}.data"));
    let interface_name =
        unique_interface_name(&old_config.interface_name, &old_config.interface_name);
    let udp_port = allocate_udp_port(old_config.listen.port())?;

    let (primary_text, primary_config) =
        normalize_primary_text(&current_text, &old_config, node_id)?;
    let (secondary_text, secondary_config) = build_secondary_text(
        &current_text,
        &primary_config,
        profile,
        secondary_cidr,
        &SecondarySpec {
            id: &id,
            interface_name: &interface_name,
            udp_port,
            data_dir: &instance_data_dir,
        },
    )?;
    crate::node::validate_multi_instances(&[primary_config.clone(), secondary_config])
        .map_err(|error| ConfigStoreError::Invalid(format!("多网并发配置校验失败: {error}")))?;

    let manifest_path = config_dir.join(MANAGED_MANIFEST_NAME);
    let absolute_primary = fs::canonicalize(&config_path).unwrap_or_else(|_| config_path.clone());
    let manifest = format!(
        "# 由 MobiHop 控制台生成的多网并发清单\nstatus_file = \"multi-status.json\"\n\n[[instances]]\nid = \"{PRIMARY_ID}\"\nname = {}\nconfig = {}\nenabled = true\n\n[[instances]]\nid = {}\nname = {}\nconfig = {}\nenabled = true\n",
        toml_string(&old_config.network_name),
        toml_string(&absolute_primary.display().to_string()),
        toml_string(&id),
        toml_string(if profile.name.trim().is_empty() {
            profile.network_name.as_str()
        } else {
            profile.name.as_str()
        }),
        toml_string(&instance_config_path.display().to_string()),
    );

    crate::config_store::atomic_write(&instance_config_path, secondary_text.as_bytes())
        .map_err(|error| ConfigStoreError::Internal(format!("写入第二实例配置失败: {error}")))?;
    if primary_text != current_text {
        crate::config_store::atomic_write(&config_path, primary_text.as_bytes()).map_err(
            |error| ConfigStoreError::Internal(format!("固化主实例虚拟地址失败: {error}")),
        )?;
        let mut file = profile_file.clone();
        if crate::profiles::sync_active_profile(&mut file, &old_config, &primary_config) {
            profile_store(profiles_path).save(&file)?;
        }
    }
    crate::config_store::atomic_write(&manifest_path, manifest.as_bytes())
        .map_err(|error| ConfigStoreError::Internal(format!("写入多网并发清单失败: {error}")))?;
    let marker_path = marker_path_for(&config_path);
    let marker_bytes = marker_json(MANAGED_MANIFEST_NAME)?;
    crate::config_store::atomic_write(&marker_path, &marker_bytes)
        .map_err(|error| ConfigStoreError::Internal(format!("写入多网并发标记失败: {error}")))?;

    Ok(MultiSetupResult {
        enabled: true,
        restart_required: true,
        manifest_path: manifest_path.display().to_string(),
        instance_ids: vec![PRIMARY_ID.to_string(), id],
        message: "已生成多网并发配置；请重启节点以进入多网并发模式。".into(),
    })
}

/// 退出受控多网并发：只移除启动标记，不删除实例配置与清单。
pub fn disable_multi_mode(config_path: &Path) -> Result<MultiSetupResult, ConfigStoreError> {
    let config_path = absolute_path(config_path);
    let marker_path = marker_path_for(&config_path);
    let marker = read_marker(&config_path)
        .map_err(|error| ConfigStoreError::Unavailable(format!("{error:#}")))?;
    let Some(marker) = marker else {
        return Err(ConfigStoreError::Invalid(
            "当前不是由控制台管理的多网并发模式（未找到 multi-mode.json）".into(),
        ));
    };
    if !marker.enabled {
        return Err(ConfigStoreError::Invalid("当前已经处于单网卡模式".into()));
    }
    match fs::remove_file(&marker_path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ConfigStoreError::Internal(format!(
                "移除多网并发标记失败: {error}"
            )))
        }
    }
    let base = config_path.parent().unwrap_or_else(|| Path::new("."));
    let manifest = if marker.manifest.is_absolute() {
        marker.manifest
    } else {
        base.join(marker.manifest)
    };
    Ok(MultiSetupResult {
        enabled: false,
        restart_required: true,
        manifest_path: manifest.display().to_string(),
        instance_ids: Vec::new(),
        message: "已移除多网并发启动标记；请重启节点恢复单网卡主网络。".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mhop_rpc::profiles::NetworkProfileCreateRequest;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn scratch(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "mobihop-multi-setup-{name}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_primary(dir: &Path, extra: &str) -> PathBuf {
        let path = dir.join("node.toml");
        let data_dir = dir.join("data");
        let text = format!(
            "network_name = \"primary-net\"\npsk = \"primary-psk\"\nlisten = \"127.0.0.1:52018\"\nvirtual_ipv4 = \"10.77.1.1/24\"\nvirtual_ipv4_auto = true\ninterface_name = \"mobihop0\"\nlocal_api_listen = \"127.0.0.1:19900\"\ndata_dir = {}\n{extra}",
            toml_string(&data_dir.display().to_string())
        );
        fs::write(&path, text).unwrap();
        path
    }

    fn add_profile(profiles_path: &Path, name: &str, net: &str, cidr: &str) -> String {
        let mut file = crate::profiles::ProfileFile::default();
        let created = crate::profiles::create_profile(
            &mut file,
            &NetworkProfileCreateRequest {
                name: name.into(),
                network_name: Some(net.into()),
                psk: Some(format!("{net}-psk")),
                virtual_ipv4: Some(cidr.into()),
                confirm: true,
                ..Default::default()
            },
            None,
            &[],
        )
        .unwrap();
        profile_store(profiles_path).save(&file).unwrap();
        created.id
    }

    #[test]
    fn enable_generates_valid_manifest_and_disable_restores_single_mode() {
        let dir = scratch("enable");
        let config_path = write_primary(&dir, "");
        let profiles_path = dir.join("network-profiles.json");
        let profile_id = add_profile(&profiles_path, "公司网络", "office-net", "10.77.2.1/24");
        // 模拟真实档案存储：读取目录前会自动把当前生效配置登记为激活档案。
        let current = Config::load(&config_path).unwrap();
        let mut profile_file = profile_store(&profiles_path).load().unwrap();
        crate::profiles::ensure_profile_for_current(&mut profile_file, &current, &[]).unwrap();
        profile_store(&profiles_path).save(&profile_file).unwrap();

        let view = setup_view(&config_path, &profiles_path, None).unwrap();
        assert!(!view.managed);
        assert!(view.blockers.is_empty());
        assert_eq!(view.profiles.len(), 1);
        assert!(view.profiles[0].selectable);
        assert!(view.current_virtual_ipv4_auto);

        let result = enable_multi_mode(&config_path, &profiles_path, None, &profile_id).unwrap();
        assert!(result.enabled);
        assert!(result.restart_required);
        assert_eq!(result.instance_ids.len(), 2);

        // 主配置固化自动地址，移除自动派生开关。
        let primary_text = fs::read_to_string(&config_path).unwrap();
        assert!(!primary_text.contains("virtual_ipv4_auto"));
        assert!(primary_text.contains("10.77.1.1/24"));

        // 启动标记可被启动链识别。
        let manifest = active_manifest_for(&config_path).unwrap().unwrap();
        assert_eq!(
            fs::canonicalize(&manifest).unwrap(),
            fs::canonicalize(dir.join(MANAGED_MANIFEST_NAME)).unwrap()
        );

        // 清单能通过正式加载与多实例静态校验。
        let loaded = crate::multi::load_manifest(&manifest).unwrap();
        assert_eq!(loaded.entries.len(), 2);
        let secondary = loaded
            .entries
            .iter()
            .find(|entry| entry.id != PRIMARY_ID)
            .unwrap();
        let secondary_cfg = secondary.config.as_ref().unwrap();
        assert_eq!(secondary_cfg.network_name, "office-net");
        assert_eq!(
            secondary_cfg.virtual_ipv4.unwrap().to_string(),
            "10.77.2.1/24"
        );
        assert!(!secondary_cfg.virtual_ipv4_auto);
        assert!(secondary_cfg.local_api_listen.is_none());
        assert!(secondary_cfg.dns_listen.is_none());
        assert_ne!(secondary_cfg.listen.port(), 52018);
        assert_ne!(secondary_cfg.interface_name, "mobihop0");
        assert_ne!(
            fs::canonicalize(&secondary_cfg.data_dir).unwrap_or(secondary_cfg.data_dir.clone()),
            dir.join("data")
        );

        // 档案里的主网络自动派生标记也同步关闭，避免档案页与磁盘漂移。
        let profile_file = profile_store(&profiles_path).load().unwrap();
        let active = profile_file
            .profiles
            .iter()
            .find(|profile| profile.network_name == "primary-net")
            .unwrap();
        assert!(!active.virtual_ipv4_auto);

        let view = setup_view(&config_path, &profiles_path, None).unwrap();
        assert!(view.managed);

        let disabled = disable_multi_mode(&config_path).unwrap();
        assert!(!disabled.enabled);
        assert!(active_manifest_for(&config_path).unwrap().is_none());
    }

    #[test]
    fn blockers_and_overlapping_subnet_are_rejected() {
        let dir = scratch("blockers");
        let config_path = write_primary(&dir, "routes = [\"192.168.50.0/24\"]\n");
        let profiles_path = dir.join("network-profiles.json");
        let profile_id = add_profile(&profiles_path, "公司网络", "office-net", "10.77.2.1/24");

        let view = setup_view(&config_path, &profiles_path, None).unwrap();
        assert_eq!(view.blockers.len(), 1);
        let error = enable_multi_mode(&config_path, &profiles_path, None, &profile_id).unwrap_err();
        assert!(matches!(error, ConfigStoreError::Invalid(_)));
        assert!(!dir.join(MULTI_MODE_MARKER).exists());

        // 清理主配置阻塞项后，再用与主网络重叠的网段校验。
        let config_path = write_primary(&dir, "");
        let overlap_dir = scratch("overlap");
        let overlap_config = write_primary(&overlap_dir, "");
        let overlap_profiles = overlap_dir.join("network-profiles.json");
        let overlap_id = add_profile(&overlap_profiles, "重叠网络", "overlap-net", "10.77.1.2/24");
        let error =
            enable_multi_mode(&overlap_config, &overlap_profiles, None, &overlap_id).unwrap_err();
        assert!(matches!(error, ConfigStoreError::Conflict(_)));
        assert!(!overlap_dir.join(MULTI_MODE_MARKER).exists());
        assert!(config_path.exists());
    }

    #[test]
    fn unmanaged_disable_is_rejected() {
        let dir = scratch("unmanaged");
        let config_path = write_primary(&dir, "");
        let error = disable_multi_mode(&config_path).unwrap_err();
        assert!(matches!(error, ConfigStoreError::Invalid(_)));
    }
}
