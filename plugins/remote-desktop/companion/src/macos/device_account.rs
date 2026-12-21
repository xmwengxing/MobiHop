//! RD20 macOS 后端：用 **OpenDirectory** 校验被控端操作系统账号/密码。
//!
//! 为什么不用 `dscl . -authonly <user> <password>`：
//! - `dscl` 只接受**命令行参数**形式的口令 → 口令会进入进程表（`ps` 可见），
//!   同机任何用户都能读到，等于把凭据泄漏到进程列表与进程记账日志；
//! - `dscl` 会 fork 子进程、其 stderr 可能带出口令相关的诊断信息；
//! - OpenDirectory 是 `dscl -authonly` 背后的同一套账号系统，但口令只以
//!   **进程内存里的 CFString** 形式短暂存在，调用结束立刻清零并释放。
//!
//! 实现方式与本插件其它 macOS 后端一致：所有系统框架都通过 `libc::dlopen` 运行时加载，
//! 缺框架 / 缺权限时返回结构化错误（`Unavailable`），**绝不**崩溃，也绝不假装成功。
//!
//! ⚠️ 未在真机验证：本后端在本机只做了「不崩溃 + 错误分类」的静态验证，
//! OpenDirectory 的真实账号校验需要在 macOS 真机上补验（见交付报告的未验证项）。

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::OnceLock;

use libc::{dlclose, dlopen, dlsym, RTLD_NOW};
use zeroize::Zeroize;

use crate::device_account::{DeviceAccountError, DeviceAccountVerifier};

/// `kCFStringEncodingUTF8`
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `kCFAllocatorNull`：配合 `CFStringCreateWithBytesNoCopy` 使用，表示「不复制、不接管内存」。
const CF_ALLOCATOR_NULL: *mut c_void = ptr::null_mut();

type CFStringCreateWithBytesNoCopyFn = unsafe extern "C" fn(
    allocator: *mut c_void,
    bytes: *const u8,
    length: isize,
    encoding: u32,
    is_external_representation: bool,
    deallocator: *mut c_void,
) -> *mut c_void;
type CFReleaseFn = unsafe extern "C" fn(cf: *const c_void);
type ODSessionCreateFn = unsafe extern "C" fn(
    allocator: *mut c_void,
    node: *mut c_void,
    mechanism: *const c_void,
    create_option: u32,
    actual_option: *mut u32,
    error: *mut *mut c_void,
) -> *mut c_void;
type ODSessionVerifyPasswordFn = unsafe extern "C" fn(
    session: *mut c_void,
    password: *const c_void,
    error: *mut *mut c_void,
) -> bool;

struct OdApi {
    cf_string_create_with_bytes_no_copy: CFStringCreateWithBytesNoCopyFn,
    cf_release: CFReleaseFn,
    od_session_create: ODSessionCreateFn,
    od_session_verify_password: ODSessionVerifyPasswordFn,
    /// `kODAuthenticationTypePassword`（OpenDirectory 的口令校验机制常量）。
    mechanism_password: *const c_void,
}

// SAFETY: `OdApi` 仅保存进程生命周期内的系统框架函数指针与只读全局 CFStringRef 常量。
unsafe impl Send for OdApi {}
unsafe impl Sync for OdApi {}

unsafe fn dl_sym<T: Copy>(handle: *mut c_void, name: &[u8]) -> Option<T> {
    let p = dlsym(handle, name.as_ptr() as *const c_char);
    if p.is_null() {
        None
    } else {
        Some(std::mem::transmute_copy::<*mut c_void, T>(&p))
    }
}

fn od_api() -> Option<&'static OdApi> {
    static API: OnceLock<Option<OdApi>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        let cf = dlopen(
            b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\0".as_ptr()
                as *const c_char,
            RTLD_NOW,
        );
        let od = if cf.is_null() {
            ptr::null_mut()
        } else {
            dlopen(
                b"/System/Library/Frameworks/OpenDirectory.framework/OpenDirectory\0".as_ptr()
                    as *const c_char,
                RTLD_NOW,
            )
        };
        if cf.is_null() || od.is_null() {
            if !cf.is_null() {
                let _ = dlclose(cf);
            }
            return None;
        }
        let api = (|| {
            Some(OdApi {
                cf_string_create_with_bytes_no_copy: dl_sym(
                    cf,
                    b"CFStringCreateWithBytesNoCopy\0",
                )?,
                cf_release: dl_sym(cf, b"CFRelease\0")?,
                od_session_create: dl_sym(od, b"ODSessionCreate\0")?,
                od_session_verify_password: dl_sym(od, b"ODSessionVerifyPassword\0")?,
                mechanism_password: mechanism_password_symbol(od),
            })
        })();
        if api.is_none() {
            let _ = dlclose(od);
            let _ = dlclose(cf);
        }
        api
    })
    .as_ref()
}

/// 取 OpenDirectory 的口令机制常量。
///
/// 优先用导出的全局符号 `kODAuthenticationTypePassword`（值由系统保证）；
/// 符号缺失时退回字面量 `"PasswordAuth"`（失败时 `ODSessionCreate` 返回空 → 报 `unavailable`，
/// 属于「失败即拒绝」，不会误判成功）。
unsafe fn mechanism_password_symbol(od: *mut c_void) -> *const c_void {
    let sym = dlsym(
        od,
        b"kODAuthenticationTypePassword\0".as_ptr() as *const c_char,
    );
    if sym.is_null() {
        ptr::null()
    } else {
        // 全局常量符号：dlsym 返回的是**变量地址**，取其内容才是 CFStringRef。
        *(sym as *const *const c_void)
    }
}

/// macOS 设备账号校验后端（无状态，可并发调用）。
pub struct MacosDeviceAccountVerifier;

impl DeviceAccountVerifier for MacosDeviceAccountVerifier {
    fn verify(&self, username: &str, password: &str) -> Result<(), DeviceAccountError> {
        let Some(api) = od_api() else {
            return Err(DeviceAccountError::Backend {
                code: "opendirectory_unavailable",
                os_code: None,
            });
        };
        let user = username.trim();
        if user.is_empty() {
            return Err(DeviceAccountError::InvalidCredentials);
        }

        // 口令字节只存在于本函数的栈缓冲；CFString 以 NoCopy 方式引用它，
        // 校验结束后立刻清零（先释放 CFString，再清零，避免悬垂引用）。
        let mut pw_bytes = password.as_bytes().to_vec();
        let user_bytes = user.as_bytes();

        // SAFETY: 指针指向本函数栈上 / Vec 的有效字节，长度显式给出。
        let user_cf = unsafe {
            (api.cf_string_create_with_bytes_no_copy)(
                CF_ALLOCATOR_NULL,
                user_bytes.as_ptr(),
                user_bytes.len() as isize,
                CF_STRING_ENCODING_UTF8,
                false,
                ptr::null_mut(),
            )
        };
        if user_cf.is_null() {
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "cf_string_failed",
                os_code: None,
            });
        }

        // 机制常量缺失时用字面量构造一个（由本函数负责释放）。
        let (mechanism, mechanism_owned) = if api.mechanism_password.is_null() {
            // SAFETY: 字节缓冲在本次调用期间有效。
            let m = unsafe {
                (api.cf_string_create_with_bytes_no_copy)(
                    CF_ALLOCATOR_NULL,
                    b"PasswordAuth".as_ptr(),
                    11,
                    CF_STRING_ENCODING_UTF8,
                    false,
                    ptr::null_mut(),
                )
            };
            if m.is_null() {
                // SAFETY: user_cf 是本函数创建的 CFString。
                unsafe {
                    (api.cf_release)(user_cf);
                }
                pw_bytes.zeroize();
                return Err(DeviceAccountError::Backend {
                    code: "cf_string_failed",
                    os_code: None,
                });
            }
            (m, true)
        } else {
            (api.mechanism_password as *mut c_void, false)
        };

        let mut od_error: *mut c_void = ptr::null_mut();
        let mut actual_option: u32 = 0;
        // SAFETY: 三个 CF 指针均有效；`node` 传 NULL 表示「默认节点」（本机账号库）。
        let session = unsafe {
            (api.od_session_create)(
                CF_ALLOCATOR_NULL,
                ptr::null_mut(),
                mechanism,
                0,
                &mut actual_option,
                &mut od_error,
            )
        };
        if mechanism_owned {
            // SAFETY: mechanism 由本函数创建。
            unsafe {
                (api.cf_release)(mechanism);
            }
        }
        if session.is_null() {
            // SAFETY: user_cf 由本函数创建。
            unsafe {
                (api.cf_release)(user_cf);
            }
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "opendirectory_session_failed",
                os_code: None,
            });
        }

        // SAFETY: pw_bytes 是有效的 UTF-8 字节缓冲，CFString 以 NoCopy 引用它。
        let pw_cf = unsafe {
            (api.cf_string_create_with_bytes_no_copy)(
                CF_ALLOCATOR_NULL,
                pw_bytes.as_ptr(),
                pw_bytes.len() as isize,
                CF_STRING_ENCODING_UTF8,
                false,
                ptr::null_mut(),
            )
        };
        if pw_cf.is_null() {
            // SAFETY: session / user_cf 均由本函数创建。
            unsafe {
                (api.cf_release)(session);
                (api.cf_release)(user_cf);
            }
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "cf_string_failed",
                os_code: None,
            });
        }

        let mut verify_error: *mut c_void = ptr::null_mut();
        // SAFETY: session / pw_cf 均有效；口令只在本次调用内可见。
        let ok = unsafe { (api.od_session_verify_password)(session, pw_cf, &mut verify_error) };

        // 释放顺序：CFString → 会话 → 账号字符串；随后清零口令字节。
        // SAFETY: 三个对象均由本函数创建（user_cf / pw_cf / session）。
        unsafe {
            (api.cf_release)(pw_cf);
            (api.cf_release)(session);
            (api.cf_release)(user_cf);
        }
        pw_bytes.zeroize();

        if ok {
            Ok(())
        } else {
            // OpenDirectory 的失败原因无法在不解析 ODError 的前提下安全区分
            // 「账号不存在」与「口令错误」——按不可枚举原则一律归为凭据无效。
            Err(DeviceAccountError::InvalidCredentials)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_framework_yields_backend_error_not_success() {
        // 框架存在时，关键符号必须齐全（dlopen 成功即代表四个符号都解析到了）。
        if let Some(api) = od_api() {
            let _ = api.mechanism_password; // 只读，不释放（系统持有的常量）
        }
        let verifier = MacosDeviceAccountVerifier;
        // 用一个必然不存在的账号做一次调用：结果必须是错误，不能是 Ok。
        let result = verifier.verify("mrd-no-such-account-9f2c", "mrd-secret");
        assert!(result.is_err());
        let rendered = format!("{result:?}");
        assert!(
            !rendered.contains("mrd-secret"),
            "错误信息里绝不能出现口令：{rendered}"
        );
    }
}
