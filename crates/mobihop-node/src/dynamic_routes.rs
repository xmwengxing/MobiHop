//! 本机 Mesh 路由事务：显式保存的条目进入 LPM；不更改系统路由或签名描述符。

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ipnet::IpNet;
use mhop_rpc::model::RouteSource;
use mhop_rpc::server::DynRouteStore;
use mhop_rpc::{ConfigStoreError as Error, RouteEntry};
use mobihop_proto::NodeId;
use mobihop_routing::Router;

pub struct FileDynRouteStore {
    path: PathBuf,
    router: Router,
    published: Mutex<Option<Vec<RouteEntry>>>,
}

impl FileDynRouteStore {
    pub fn new(dir: &Path, router: Router) -> Self {
        Self {
            path: dir.join("dynamic-routes.json"),
            router,
            published: Mutex::new(None),
        }
    }

    fn read(&self) -> Result<Vec<RouteEntry>, Error> {
        match fs::read(&self.path) {
            Ok(data) => serde_json::from_slice(&data)
                .map_err(|_| Error::Unavailable("动态路由文件损坏；请恢复原文件后重试".into())),
            Err(e)
                if e.kind() == ErrorKind::NotFound
                    && fs::symlink_metadata(&self.path)
                        .is_err_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                Ok(Vec::new())
            }
            Err(e) => Err(Error::Unavailable(format!("无法读取动态路由: {e}"))),
        }
    }

    fn validate(&self, entries: &mut [RouteEntry]) -> Result<Vec<(IpNet, NodeId)>, Error> {
        let mut routes = Vec::new();
        let mut seen = HashSet::new();
        for e in entries {
            let net = e
                .prefix
                .parse::<IpNet>()
                .map_err(|_| Error::Unavailable("磁盘动态路由 CIDR 非法".into()))?
                .trunc();
            if !seen.insert(net) {
                return Err(Error::Unavailable(
                    "磁盘动态路由有重复前缀，未覆盖原文件".into(),
                ));
            }
            e.prefix = net.to_string();
            e.next_hop = None;
            e.kind = if net.prefix_len() == net.max_prefix_len() {
                "host".into()
            } else {
                "subnet".into()
            };
            match e.source {
                RouteSource::Saved => {
                    e.effective = false;
                    e.shadowed_by = None;
                }
                RouteSource::Learned => {
                    return Err(Error::Unavailable("动态路由文件不应含学习项".into()))
                }
                RouteSource::Local => {
                    let owner = crate::config::parse_node_id(&e.node_id)
                        .map_err(|_| Error::Unavailable("磁盘动态路由含非法节点 ID".into()))?;
                    if owner == self.router.self_id() || owner.is_broadcast() {
                        return Err(Error::Invalid("动态路由需要远端单播目的地".into()));
                    }
                    e.effective = true;
                    e.shadowed_by = None;
                    routes.push((net, owner));
                }
            }
        }
        Ok(routes)
    }

    /// 无论是否开启 HTTP 控制台，启动时都恢复到同一张数据面转发表。
    pub fn restore(&self) -> Result<(), Error> {
        let mut published = self.published.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries = self.read()?;
        let routes = self.validate(&mut entries)?;
        self.router.tables().set_local_routes(routes);
        *published = Some(entries);
        Ok(())
    }
}

impl DynRouteStore for FileDynRouteStore {
    fn entries(&self) -> Result<Vec<RouteEntry>, Error> {
        let published = self.published.lock().unwrap_or_else(|e| e.into_inner());
        if published.is_none() {
            return Err(Error::Unavailable("动态路由未恢复；请检查配置文件".into()));
        }
        // 每次列表都读取磁盘并校验：运行中文件被改坏时必须如实报错让控制台降级，
        // 不能拿内存里的旧成功快照假装文件仍然可用（数据面仍按上次恢复的路由转发）。
        let mut entries = self.read()?;
        self.validate(&mut entries)?;
        Ok(entries)
    }

    fn update(&self, net: IpNet, owner: Option<NodeId>) -> Result<(), Error> {
        let mut published = self.published.lock().unwrap_or_else(|e| e.into_inner());
        let mut entries = self.read()?;
        self.validate(&mut entries)?;
        let prefix = net.trunc().to_string();
        let old_len = entries.len();
        entries.retain(|e| e.prefix != prefix);
        if let Some(owner) = owner {
            entries.push(RouteEntry {
                prefix,
                node_id: owner.to_string(),
                next_hop: None,
                kind: if net.prefix_len() == net.max_prefix_len() {
                    "host"
                } else {
                    "subnet"
                }
                .into(),
                source: RouteSource::Local,
                effective: true,
                shadowed_by: None,
            });
        } else if old_len == entries.len() {
            return Err(Error::NotFound("没有该手工路由；学习路由不可删除".into()));
        }
        let routes = self.validate(&mut entries)?;
        let data = serde_json::to_vec_pretty(&entries)
            .map_err(|_| Error::Internal("路由序列化失败".into()))?;
        crate::config_store::atomic_write(&self.path, &data)
            .map_err(|e| Error::Unavailable(format!("动态路由未保存: {e}")))?;
        self.router.tables().set_local_routes(routes);
        *published = Some(entries);
        Ok(())
    }
}
