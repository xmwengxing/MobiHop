//! Phase D：把数据面已安装的策略暴露给控制 API（ACL 模拟器）。
//!
//! 控制 API 不能反向依赖节点，因此这里用一个小适配器实现
//! [`mhop_rpc::acl_sim::AclSimulator`]：读的是**同一份**已验签安装的策略，
//! 与真实裁决共用匹配函数（见 `mobihop_dataplane::acl::simulate`）。

use mhop_rpc::acl_sim::AclSimulator;
use mobihop_dataplane::SessionManager;
use mobihop_proto::SignedAcl;

/// 数据面策略视图（只读）。
pub struct SessionAclView {
    sessions: SessionManager,
}

impl SessionAclView {
    pub fn new(sessions: SessionManager) -> Self {
        Self { sessions }
    }
}

#[async_trait::async_trait]
impl AclSimulator for SessionAclView {
    fn acl(&self) -> Option<SignedAcl> {
        self.sessions.acl_snapshot()
    }
}
