//! RD20 Linux 后端：用 **PAM**（`pam_authenticate`）校验被控端操作系统账号/密码。
//!
//! 设计要点：
//! - PAM 库经 `dlopen` 运行时加载（`libpam.so.0`），不引入编译期 C 头文件依赖，
//!   缺库时返回结构化错误而不是崩溃或假成功；
//! - 口令通过 `pam_set_item(PAM_AUTHTOK)` 交给 PAM，**不**走交互式对话回调
//!   （避免任何模块弹出提示导致挂起），也不进命令行参数、不进环境变量；
//! - `PAM_AUTH_ERR` / `PAM_USER_UNKNOWN` / `PAM_PERM_DENIED` 等一律归为「凭据无效」
//!   （账号不存在与口令错误不可区分，防账号枚举）；
//! - `PAM_AUTHINFO_UNAVAIL` / `PAM_ABORT` / `PAM_SYSTEM_ERR` 等归为系统级故障，
//!   **不**当成「密码错」，也不计入失败次数。

use std::ffi::{c_char, c_int, c_void};
use std::ptr;
use std::sync::OnceLock;

use libc::{dlclose, dlopen, dlsym, RTLD_NOW};
use zeroize::Zeroize;

use crate::device_account::{DeviceAccountError, DeviceAccountVerifier};

// ── PAM 返回码（libpam 的 pam_ah.h） ──────────────────────────────────────
const PAM_SUCCESS: c_int = 0;
const PAM_SYSTEM_ERR: c_int = 4;
const PAM_BUF_ERR: c_int = 5;
const PAM_PERM_DENIED: c_int = 6;
const PAM_AUTH_ERR: c_int = 7;
const PAM_CRED_INSUFFICIENT: c_int = 8;
const PAM_AUTHINFO_UNAVAIL: c_int = 9;
const PAM_USER_UNKNOWN: c_int = 10;
const PAM_MAXTRIES: c_int = 11;
const PAM_AUTHTOK_ERR: c_int = 21;
const PAM_IGNORE: c_int = 25;
const PAM_ABORT: c_int = 26;

// ── pam_item 类型（libpam 的 pam_appl.h） ─────────────────────────────────
const PAM_AUTHTOK: c_int = 6;

/// PAM 服务名：标准本地登录服务（`/etc/pam.d/login`），校验系统本地账号口令。
const PAM_SERVICE: &str = "login";

/// `struct pam_conv`（libpam 的 pam_appl.h）：会话对话回调。
#[repr(C)]
struct PamConv {
    conv: Option<
        unsafe extern "C" fn(
            num_msg: c_int,
            msg: *mut *mut PamMessage,
            resp: *mut *mut PamResponse,
            appdata: *mut c_void,
        ) -> c_int,
    >,
    appdata_ptr: *mut c_void,
}

/// `struct pam_message`。
#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

/// `struct pam_response`。
#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
}

/// PAM 会话对话回调：**永不提示**。
///
/// 一旦某个模块试图交互式提问（例如要求改密码），直接回 `PAM_CONV_ERR`，
/// 绝不阻塞宿主的事件循环，也绝不把口令回显到任何终端。
unsafe extern "C" fn no_conversation(
    _num_msg: c_int,
    _msg: *mut *mut PamMessage,
    _resp: *mut *mut PamResponse,
    _appdata: *mut c_void,
) -> c_int {
    // PAM_CONV_ERR == 19
    19
}

type PamStartFn = unsafe extern "C" fn(
    service: *const c_char,
    user: *const c_char,
    conv: *const PamConv,
    pamh: *mut *mut c_void,
) -> c_int;
type PamAuthenticateFn = unsafe extern "C" fn(pamh: *mut c_void, flags: c_int) -> c_int;
type PamSetItemFn =
    unsafe extern "C" fn(pamh: *mut c_void, item_type: c_int, item: *const c_void) -> c_int;
type PamEndFn = unsafe extern "C" fn(pamh: *mut c_void, status: c_int) -> c_int;

struct PamApi {
    pam_start: PamStartFn,
    pam_authenticate: PamAuthenticateFn,
    pam_set_item: PamSetItemFn,
    pam_end: PamEndFn,
}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn pam_api() -> Option<&'static PamApi> {
    static API: OnceLock<Option<PamApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        // 依次尝试常见 soname（Debian/Ubuntu、Fedora、Alpine 命名不同）。
        let mut handle = ptr::null_mut();
        for soname in [b"libpam.so.0\0".as_slice(), b"libpam.so\0".as_slice()] {
            handle = dlopen(soname.as_ptr() as *const c_char, RTLD_NOW);
            if !handle.is_null() {
                break;
            }
        }
        if handle.is_null() {
            return None;
        }
        let api = (|| {
            Some(PamApi {
                pam_start: dl_sym(handle, b"pam_start\0")?,
                pam_authenticate: dl_sym(handle, b"pam_authenticate\0")?,
                pam_set_item: dl_sym(handle, b"pam_set_item\0")?,
                pam_end: dl_sym(handle, b"pam_end\0")?,
            })
        })();
        if api.is_none() {
            // 符号不全：立即卸载，绝不留下悬空句柄。
            let _ = dlclose(handle);
        }
        api
    })
    .as_ref()
}

/// Linux 设备账号校验后端（无状态，可并发调用）。
pub struct LinuxDeviceAccountVerifier;

impl DeviceAccountVerifier for LinuxDeviceAccountVerifier {
    fn verify(&self, username: &str, password: &str) -> Result<(), DeviceAccountError> {
        let Some(api) = pam_api() else {
            return Err(DeviceAccountError::Backend {
                code: "pam_unavailable",
                os_code: None,
            });
        };
        let user = username.trim();
        if user.is_empty() {
            // 空账号按凭据无效处理（协议层已拦，这里只是兜底）。
            return Err(DeviceAccountError::InvalidCredentials);
        }
        let service = cstr(PAM_SERVICE);
        let user_c = cstr(user);
        // 口令只以 C 字符串缓冲存在于栈上，调用结束前立刻清零。
        let mut pw = cstr(password);
        let conv = PamConv {
            conv: Some(no_conversation),
            appdata_ptr: ptr::null_mut(),
        };
        let mut pamh: *mut c_void = ptr::null_mut();
        // SAFETY: 指针均指向本函数栈上的 NUL 结尾缓冲；`pamh` 由 `pam_start` 写入。
        let rc = unsafe {
            (api.pam_start)(
                service.as_ptr(),
                user_c.as_ptr(),
                &conv as *const PamConv,
                &mut pamh,
            )
        };
        if rc != PAM_SUCCESS {
            pw.zeroize();
            return Err(map_pam_error(rc));
        }
        // 用 pam_set_item 交接口令（不走对话回调，避免任何交互式提示）。
        // SAFETY: `pamh` 由 `pam_start` 成功返回；`pw` 是有效的 NUL 结尾 C 字符串。
        let set_rc = unsafe { (api.pam_set_item)(pamh, PAM_AUTHTOK, pw.as_ptr() as *const c_void) };
        pw.zeroize();
        if set_rc != PAM_SUCCESS {
            // SAFETY: 与上面配对的 `pam_start`。
            unsafe {
                (api.pam_end)(pamh, set_rc);
            }
            return Err(map_pam_error(set_rc));
        }
        // SAFETY: `pamh` 有效；flags = 0（不进入静默模式，保持标准语义）。
        let auth_rc = unsafe { (api.pam_authenticate)(pamh, 0) };
        // SAFETY: 与上面配对的 `pam_start`；结束时一并释放 PAM 会话。
        unsafe {
            (api.pam_end)(pamh, auth_rc);
        }
        if auth_rc == PAM_SUCCESS {
            Ok(())
        } else {
            Err(map_pam_error(auth_rc))
        }
    }
}

/// 生成以 NUL 结尾的 C 字符串缓冲。
fn cstr(s: &str) -> Vec<c_char> {
    let mut buf: Vec<c_char> = s.as_bytes().iter().map(|&b| b as c_char).collect();
    buf.push(0);
    buf
}

/// PAM 返回码 → 设备账号错误分类。
///
/// 「账号存在才可能出现」的错误一律归为凭据无效（防账号枚举）；
/// 「环境不可用」归为系统级故障（如实上报，不计入失败次数）。
fn map_pam_error(rc: c_int) -> DeviceAccountError {
    match rc {
        // 凭据类：账号不存在与口令错误在 PAM 层同样不可区分。
        PAM_AUTH_ERR
        | PAM_USER_UNKNOWN
        | PAM_CRED_INSUFFICIENT
        | PAM_MAXTRIES
        | PAM_AUTHTOK_ERR
        | PAM_PERM_DENIED => DeviceAccountError::InvalidCredentials,
        // 环境类：认证信息不可取 / PAM 内部故障 / 服务配置错误 —— 不是密码错。
        PAM_AUTHINFO_UNAVAIL => DeviceAccountError::Backend {
            code: "pam_authinfo_unavailable",
            os_code: Some(rc),
        },
        PAM_ABORT => DeviceAccountError::Backend {
            code: "pam_aborted",
            os_code: Some(rc),
        },
        PAM_SYSTEM_ERR | PAM_BUF_ERR | PAM_IGNORE => DeviceAccountError::Backend {
            code: "pam_error",
            os_code: Some(rc),
        },
        _ => DeviceAccountError::Backend {
            code: "pam_error",
            os_code: Some(rc),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn credential_errors_are_indistinguishable_from_unknown_account() {
        // 账号不存在（PAM_USER_UNKNOWN）与口令错误（PAM_AUTH_ERR）必须同一归类。
        assert_eq!(
            map_pam_error(PAM_AUTH_ERR),
            DeviceAccountError::InvalidCredentials
        );
        assert_eq!(
            map_pam_error(PAM_USER_UNKNOWN),
            DeviceAccountError::InvalidCredentials
        );
        assert_eq!(
            map_pam_error(PAM_PERM_DENIED),
            DeviceAccountError::InvalidCredentials
        );
    }

    #[test]
    fn environment_errors_are_reported_as_backend_failures() {
        for rc in [PAM_AUTHINFO_UNAVAIL, PAM_ABORT, PAM_SYSTEM_ERR, PAM_BUF_ERR] {
            match map_pam_error(rc) {
                DeviceAccountError::Backend { .. } => {}
                other => panic!("环境类错误不得被当成凭据错误：{other:?}"),
            }
        }
    }

    #[test]
    fn cstr_buffer_is_nul_terminated() {
        let buf = cstr("alice");
        assert_eq!(buf.last(), Some(&0));
        // SAFETY: buf 以 NUL 结尾。
        let s = unsafe { CStr::from_ptr(buf.as_ptr()) };
        assert_eq!(s.to_str().unwrap(), "alice");
    }
}
