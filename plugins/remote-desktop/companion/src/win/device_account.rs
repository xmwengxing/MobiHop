//! RD20 Windows 后端：用 `LogonUserW` 校验**被控端操作系统账号/密码**。
//!
//! 关键取舍：
//! - 用 `LOGON32_LOGON_NETWORK`（网络登录）而**不是** `LOGON32_LOGON_INTERACTIVE`：
//!   前者只做凭据校验，**不建立交互会话、不加载用户 profile、不分配窗口站**，
//!   因此不会在被控端留下「有人登录过」的痕迹，也不会因为缺显示器而失败；
//! - 校验成功后立刻 `CloseHandle` 关闭令牌句柄：令牌不落到任何地方，只用于证明凭据有效；
//! - 账号名支持三种写法：`DOMAIN\user`、`user@domain`、以及本地账号（domain 传 `.`）；
//! - 错误码如实分类：`ERROR_LOGON_FAILURE` 等「凭据类」错误归为凭据无效，
//!   而 `ERROR_PRIVILEGE_NOT_HELD` / `ERROR_ACCESS_DENIED` 等「环境类」错误
//!   归为系统级故障（服务 / session 0 场景常见），**绝不**当成「密码错」。

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{LogonUserW, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT};
use zeroize::Zeroize;

use crate::device_account::{DeviceAccountError, DeviceAccountVerifier};

/// Windows 设备账号校验后端（无状态，可并发调用）。
pub struct WindowsDeviceAccountVerifier;

impl DeviceAccountVerifier for WindowsDeviceAccountVerifier {
    fn verify(&self, username: &str, password: &str) -> Result<(), DeviceAccountError> {
        // 含 NUL 的账号/口令会被截断成另一份凭据，直接按无效凭据拒绝。
        if username.contains('\0') || password.contains('\0') {
            return Err(DeviceAccountError::InvalidCredentials);
        }
        let (domain, user) = account_parts(username);
        // 口令只以 UTF-16 缓冲存在于栈上，调用结束前立刻清零。
        let mut pw_w = wide(password);
        let mut user_w = wide(&user);
        let mut domain_w = domain.as_deref().map(wide);

        let mut token: HANDLE = HANDLE::default();
        let domain_ptr = match &domain_w {
            Some(buf) => PCWSTR(buf.as_ptr()),
            None => PCWSTR::null(),
        };
        // SAFETY: LPCWSTR 指针均指向本函数栈上以 NUL 结尾的缓冲区，函数返回前不失效；
        // `LogonUserW` 不会保存这些指针。
        let result = unsafe {
            LogonUserW(
                PCWSTR(user_w.as_ptr()),
                domain_ptr,
                PCWSTR(pw_w.as_ptr()),
                LOGON32_LOGON_NETWORK,
                LOGON32_PROVIDER_DEFAULT,
                &mut token,
            )
        };

        pw_w.zeroize();
        user_w.zeroize();
        if let Some(buf) = domain_w.as_mut() {
            buf.zeroize();
        }

        match result {
            Ok(()) => {
                // 令牌只用来证明「凭据有效」：立刻释放，绝不复制、绝不使用它建会话。
                if !token.is_invalid() {
                    // SAFETY: `token` 由 `LogonUserW` 成功返回，是有效的内核句柄。
                    unsafe {
                        let _ = CloseHandle(token);
                    }
                }
                Ok(())
            }
            Err(err) => Err(map_win32_error(err.code().0 as u32)),
        }
    }
}

/// 把账号名拆成 `(domain, user)`。
///
/// - `DOMAIN\user` → `("DOMAIN", "user")`；
/// - `user@domain` → `("domain", "user")`；
/// - 其它（纯 `user`）→ 本地账号，domain 用 `.`（Windows 约定的本机）。
fn account_parts(username: &str) -> (Option<String>, String) {
    let trimmed = username.trim();
    if let Some((domain, user)) = trimmed.split_once('\\') {
        if !domain.is_empty() && !user.is_empty() {
            return (Some(domain.to_string()), user.to_string());
        }
    }
    // UPN（user@domain）必须整体作为 user 传入并令 lpszDomain 为 NULL，
    // 拆成 (domain, user) 会破坏微软账号 / Entra ID 登录。
    if trimmed.contains('@') {
        return (None, trimmed.to_string());
    }
    (".".to_string().into(), trimmed.to_string())
}

/// 生成以 NUL 结尾的 UTF-16 缓冲区。
fn wide(s: &str) -> Vec<u16> {
    let mut buf: Vec<u16> = s.encode_utf16().collect();
    buf.push(0);
    buf
}

/// Win32 错误码 → 设备账号错误分类。
///
/// 关键点：**凡是「账号存在才可能出现」的错误一律归为凭据无效**（防账号枚举），
/// 而环境类错误（权限、域不可达、参数非法）归为系统级故障。
fn map_win32_error(hr: u32) -> DeviceAccountError {
    // Win32 错误码位于 HRESULT 的低 16 位。
    let win32 = hr & 0xFFFF;
    match win32 {
        // ERROR_LOGON_FAILURE：账号或口令错误（两者不可区分）。
        1326 => DeviceAccountError::InvalidCredentials,
        // 只有账号存在才会出现的错误：停用/锁定/过期/须改密/登录时段/工作站/登录类型受限，
        // 一律归为凭据无效，避免成为账号枚举信号。
        1327 | 1328 | 1329 | 1330 | 1331 | 1385 | 1793 | 1907 | 1909 => {
            DeviceAccountError::InvalidCredentials
        }
        // ERROR_PRIVILEGE_NOT_HELD：服务 / session 0 缺少相应权限——不是密码错。
        1314 => DeviceAccountError::Backend {
            code: "privilege_not_held",
            os_code: Some(win32 as i32),
        },
        // ERROR_ACCESS_DENIED：策略或权限拒绝——不是密码错。
        5 => DeviceAccountError::Backend {
            code: "access_denied",
            os_code: Some(win32 as i32),
        },
        // ERROR_INVALID_PARAMETER：账号名格式非法——不是密码错。
        87 => DeviceAccountError::Backend {
            code: "invalid_parameter",
            os_code: Some(win32 as i32),
        },
        // ERROR_BAD_NETPATH / ERROR_NO_SUCH_LOGON_SESSION / ERROR_NO_LOGON_SERVERS：
        // 域不可达——不是密码错。
        53 | 1219 | 1311 => DeviceAccountError::Backend {
            code: "domain_unreachable",
            os_code: Some(win32 as i32),
        },
        // ERROR_NOT_SUPPORTED：当前平台/配置不支持这种登录方式——不是密码错。
        50 => DeviceAccountError::Backend {
            code: "not_supported",
            os_code: Some(win32 as i32),
        },
        _ => DeviceAccountError::Backend {
            code: "os_error",
            os_code: Some(win32 as i32),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_splitting_supports_domain_backslash_upn_and_local() {
        assert_eq!(
            account_parts("CORP\\alice"),
            (Some("CORP".to_string()), "alice".to_string())
        );
        // UPN 整体作为用户名传入，domain 为 None（传 NULL）。
        assert_eq!(
            account_parts("alice@corp.example"),
            (None, "alice@corp.example".to_string())
        );
        // 纯账号名 = 本地账号（domain 用 "."）。
        assert_eq!(
            account_parts("alice"),
            (Some(".".to_string()), "alice".to_string())
        );
        // 前后空白先裁掉；畸形写法退化为本地账号，不做任何猜测。
        assert_eq!(
            account_parts("  alice  "),
            (Some(".".to_string()), "alice".to_string())
        );
    }

    #[test]
    fn credential_errors_are_indistinguishable_from_unknown_account() {
        // 账号不存在与口令错误在 Win32 层是同一个错误码。
        assert_eq!(
            map_win32_error(0x8007_0000 | 1326),
            DeviceAccountError::InvalidCredentials
        );
        // 账号停用 / 锁定 / 过期同样归为凭据无效（不给枚举信号）。
        for code in [1327u32, 1328, 1329, 1330, 1331, 1385, 1793, 1907, 1909] {
            assert_eq!(
                map_win32_error(0x8007_0000 | code),
                DeviceAccountError::InvalidCredentials
            );
        }
    }

    #[test]
    fn environment_errors_are_reported_as_backend_failures() {
        for (win32, expected) in [
            (1314u32, "privilege_not_held"),
            (5, "access_denied"),
            (87, "invalid_parameter"),
            (53, "domain_unreachable"),
            (1219, "domain_unreachable"),
        ] {
            match map_win32_error(0x8007_0000 | win32) {
                DeviceAccountError::Backend { code, .. } => assert_eq!(code, expected),
                other => panic!("环境类错误不得被当成凭据错误：{other:?}"),
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn unknown_account_is_rejected_without_leaking_the_password() {
        // 真机最小校验：用一个不存在的账号调一次系统 API，
        // 断言「不会误判为通过」，且错误里不含口令。
        let verifier = WindowsDeviceAccountVerifier;
        let secret = "mrd-test-password-should-never-appear";
        let result = verifier.verify("mrd-no-such-account-9f2c", secret);
        assert!(result.is_err(), "不存在的账号绝不能通过校验");
        let rendered = format!("{result:?}");
        assert!(
            !rendered.contains(secret),
            "错误信息里绝不能出现口令：{rendered}"
        );
    }
}
