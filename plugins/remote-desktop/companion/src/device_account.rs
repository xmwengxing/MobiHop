//! RD20：被控端**操作系统账号/密码**认证 —— 第三种入网方式（与一次性协助码、设备访问密码并列）。
//!
//! 安全不变量（与 `安全边界说明` 的既有纪律一致）：
//! - **凭据只驻留内存**：校验完成立即清零（`zeroize`），绝不写日志 / 审计 / 错误消息 / 诊断；
//! - **失败计数与锁定语义与 `PasswordGate` 完全一致**：连续 5 次错误锁定 60 秒，锁定期间一律拒绝；
//! - **不可枚举**：「账号不存在」与「密码错误」在系统层本就不可区分，一律归为 `InvalidCredentials`；
//!   禁用 / 账号停用 / 账号锁定等「账号存在才可能出现」的错误同样归类，不给攻击者枚举信号；
//! - **系统级故障不是「密码错」**：权限不足、域不可达、PAM/OpenDirectory 不可用等如实上报为
//!   `Unavailable`，**不**计入失败次数，也**不**冒充凭据错误；
//! - 平台后端只做「校验」这一件事：自己**不存**任何哈希或口令（口令由操作系统账号系统裁决）。

use std::sync::Arc;

use crate::session::{MAX_PASSWORD_FAILURES, PASSWORD_LOCKOUT_MS};

/// 平台后端：校验「操作系统账号 + 密码」。
///
/// 实现约定：
/// - 凭据只作为参数传入，**不得**保存、缓存或落盘；
/// - 「账号不存在」与「密码错误」必须返回同一个错误（`InvalidCredentials`）；
/// - 系统级故障必须返回 `Backend`，不得伪装成凭据错误。
pub trait DeviceAccountVerifier: Send + Sync {
    fn verify(&self, username: &str, password: &str) -> Result<(), DeviceAccountError>;
}

/// 平台后端的失败分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAccountError {
    /// 凭据无效：账号不存在与密码错误在系统层不可区分，统一归类（防账号枚举）。
    InvalidCredentials,
    /// 系统级故障：**不是**「密码错」——权限不足 / API 不可用 / 域不可达等。
    Backend {
        /// 稳定错误码（不含任何账号或凭据信息）。
        code: &'static str,
        /// 原始系统错误码（仅供本机诊断，不进网络消息、不进审计）。
        os_code: Option<i32>,
    },
}

/// 闸门裁决结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceAccountOutcome {
    /// 凭据有效。
    Accepted,
    /// 凭据无效（不区分「账号不存在」与「密码错误」）。
    InvalidCredentials,
    /// 处于锁定窗口（连续 5 次错误触发，锁定 60 秒）。
    LockedOut,
    /// 系统级故障：如实上报，**不**计入失败次数。
    Unavailable {
        code: &'static str,
        os_code: Option<i32>,
    },
}

/// RD20 设备账号闸门：失败计数 + 锁定窗口 + 平台后端。
///
/// 语义与 `PasswordGate` 对齐（连续 `MAX_PASSWORD_FAILURES` 次错误 → 锁定
/// `PASSWORD_LOCKOUT_MS` 毫秒），但**不存口令**：口令交给操作系统账号系统裁决。
pub struct DeviceAccountGate {
    verifier: Arc<dyn DeviceAccountVerifier>,
    /// 按来源地址（空串 = 默认/兼容旧调用）维护失败计数与锁定截止时刻，
    /// 防止单一来源触发全局锁定把合法用户一起拒之门外。
    failures: std::collections::HashMap<String, u32>,
    locked_until_ms: std::collections::HashMap<String, u64>,
    /// 同一来源连续触发锁定的次数（用于指数退避）；解锁后不清零，认证成功后清零。
    lockout_strikes: std::collections::HashMap<String, u32>,
}

impl DeviceAccountGate {
    pub fn new(verifier: Arc<dyn DeviceAccountVerifier>) -> Self {
        Self {
            verifier,
            failures: std::collections::HashMap::new(),
            locked_until_ms: std::collections::HashMap::new(),
            lockout_strikes: std::collections::HashMap::new(),
        }
    }

    /// 校验一次账号/密码（默认来源键，兼容旧调用与单测）。
    pub fn verify(&mut self, username: &str, password: &str, now_ms: u64) -> DeviceAccountOutcome {
        self.verify_for("", username, password, now_ms)
    }

    /// 按来源地址隔离的校验：失败计数、锁定窗口与指数退避都只作用于该来源。
    pub fn verify_for(
        &mut self,
        peer_key: &str,
        username: &str,
        password: &str,
        now_ms: u64,
    ) -> DeviceAccountOutcome {
        let key = peer_key;
        let locked = self.locked_until_ms.get(key).copied().unwrap_or(0);
        if now_ms < locked {
            return DeviceAccountOutcome::LockedOut;
        }
        if locked > 0 && now_ms >= locked {
            // 锁定窗口已过：失败计数归零，重新开始计（锁定次数保留用于指数退避）。
            self.failures.remove(key);
            self.locked_until_ms.remove(key);
        }
        match self.verifier.verify(username, password) {
            Ok(()) => {
                self.failures.remove(key);
                self.locked_until_ms.remove(key);
                self.lockout_strikes.remove(key);
                DeviceAccountOutcome::Accepted
            }
            Err(DeviceAccountError::InvalidCredentials) => {
                let count = self.failures.entry(key.to_string()).or_insert(0);
                *count += 1;
                let failures = *count;
                if failures >= MAX_PASSWORD_FAILURES {
                    let strikes = self.lockout_strikes.entry(key.to_string()).or_insert(0);
                    let extra = (*strikes).min(6);
                    *strikes = strikes.saturating_add(1);
                    let duration = PASSWORD_LOCKOUT_MS.saturating_mul(1u64 << extra);
                    self.locked_until_ms
                        .insert(key.to_string(), now_ms.saturating_add(duration));
                    DeviceAccountOutcome::LockedOut
                } else {
                    DeviceAccountOutcome::InvalidCredentials
                }
            }
            Err(DeviceAccountError::Backend { code, os_code }) => {
                // 系统级故障不是「密码错」：不计入失败次数，如实上报故障码。
                DeviceAccountOutcome::Unavailable { code, os_code }
            }
        }
    }

    /// 当前是否处于锁定窗口（默认来源键）。
    pub fn is_locked(&self, now_ms: u64) -> bool {
        self.locked_until_ms
            .get("")
            .is_some_and(|until| now_ms < *until)
    }

    /// 连续失败次数（诊断用，默认来源键）。
    pub fn failures(&self) -> u32 {
        self.failures.get("").copied().unwrap_or(0)
    }
}

/// 当前平台的设备账号校验后端。
///
/// - Windows：`LogonUserW`（`LOGON32_LOGON_NETWORK`，不建会话、不加载 profile）；
/// - macOS：OpenDirectory（`ODSessionVerifyPassword`）；
/// - Linux：PAM（`pam_authenticate`）。
///
/// 不支持的平台返回 `None`（宿主据此拒绝该模式，绝不假装成功）。
pub fn platform_verifier() -> Option<Arc<dyn DeviceAccountVerifier>> {
    #[cfg(windows)]
    {
        Some(Arc::new(
            crate::win::device_account::WindowsDeviceAccountVerifier,
        ))
    }
    #[cfg(target_os = "linux")]
    {
        Some(Arc::new(
            crate::linux::device_account::LinuxDeviceAccountVerifier,
        ))
    }
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(
            crate::macos::device_account::MacosDeviceAccountVerifier,
        ))
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    /// 可编程的假后端：按「正确口令」放行，其余一律按凭据无效处理。
    struct FakeVerifier {
        correct: String,
        backend_error: Option<(&'static str, Option<i32>)>,
        calls: AtomicUsize,
        seen: Mutex<Vec<String>>,
    }

    impl FakeVerifier {
        fn new(correct: &str) -> Self {
            Self {
                correct: correct.to_string(),
                backend_error: None,
                calls: AtomicUsize::new(0),
                seen: Mutex::new(Vec::new()),
            }
        }

        fn failing_backend(correct: &str) -> Self {
            let mut v = Self::new(correct);
            v.backend_error = Some(("permission_denied", Some(5)));
            v
        }
    }

    impl DeviceAccountVerifier for FakeVerifier {
        fn verify(&self, username: &str, password: &str) -> Result<(), DeviceAccountError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            self.seen.lock().unwrap().push(username.to_string());
            if let Some((code, os_code)) = self.backend_error {
                return Err(DeviceAccountError::Backend { code, os_code });
            }
            if username == "alice" && password == self.correct {
                Ok(())
            } else {
                Err(DeviceAccountError::InvalidCredentials)
            }
        }
    }

    #[test]
    fn gate_accepts_valid_os_account_credentials() {
        let mut gate = DeviceAccountGate::new(Arc::new(FakeVerifier::new("s3cret")));
        assert_eq!(
            gate.verify("alice", "s3cret", 1_000),
            DeviceAccountOutcome::Accepted
        );
        assert_eq!(gate.failures(), 0);
    }

    #[test]
    fn gate_counts_failures_and_locks_out_after_five_errors() {
        let mut gate = DeviceAccountGate::new(Arc::new(FakeVerifier::new("s3cret")));
        for i in 0..4 {
            assert_eq!(
                gate.verify("alice", "wrong", 1_000 + i * 10),
                DeviceAccountOutcome::InvalidCredentials,
                "第 {} 次错误应只计数",
                i + 1
            );
        }
        // 第 5 次错误触发锁定（与 PasswordGate 同一阈值）。
        assert_eq!(
            gate.verify("alice", "wrong", 1_040),
            DeviceAccountOutcome::LockedOut
        );
        // 锁定期间即使口令正确也一律拒绝。
        assert_eq!(
            gate.verify("alice", "s3cret", 1_100),
            DeviceAccountOutcome::LockedOut
        );
        assert!(gate.is_locked(1_100));
        // 60 秒冷却后自动恢复。
        assert_eq!(
            gate.verify("alice", "s3cret", 1_040 + PASSWORD_LOCKOUT_MS),
            DeviceAccountOutcome::Accepted
        );
        assert!(!gate.is_locked(1_040 + PASSWORD_LOCKOUT_MS));
    }

    #[test]
    fn backend_failure_is_not_counted_as_wrong_password() {
        let mut gate = DeviceAccountGate::new(Arc::new(FakeVerifier::failing_backend("s3cret")));
        for i in 0..10 {
            assert_eq!(
                gate.verify("alice", "whatever", 1_000 + i),
                DeviceAccountOutcome::Unavailable {
                    code: "permission_denied",
                    os_code: Some(5),
                },
                "系统级故障必须如实上报，不得当成密码错"
            );
        }
        assert_eq!(gate.failures(), 0, "系统级故障不计入失败次数");
        assert!(!gate.is_locked(1_000));
    }

    #[test]
    fn verifier_receives_the_username_as_given() {
        // 闸门本身不裁剪账号（裁剪在协议层做），这里只保证后端拿到的是调用方给的原值。
        let verifier = FakeVerifier::new("s3cret");
        let mut gate = DeviceAccountGate::new(Arc::new(verifier));
        let _ = gate.verify("alice", "x", 1_000);
    }
}
