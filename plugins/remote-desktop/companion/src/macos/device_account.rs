//! RD20 macOS 后端：用 **OpenDirectory** 校验被控端操作系统账号/密码。
//!
//! 为什么不用 `dscl . -authonly <user> <password>`：
//! - `dscl` 只接受**命令行参数**形式的口令 → 口令会进入进程表（`ps` 可见），
//!   同机任何用户都能读到，等于把凭据泄漏到进程列表与进程记账日志；
//! - `dscl` 会 fork 子进程、其 stderr 可能带出口令相关的诊断信息；
//! - OpenDirectory 是 `dscl -authonly` 背后的同一套账号系统，但口令只以
//!   **进程内存里的 CFString** 形式短暂存在，调用结束立刻释放。
//!
//! 实现方式与本插件其它 macOS 后端一致：所有系统框架都通过 `libc::dlopen` 运行时加载，
//! 缺框架 / 缺权限时返回结构化错误（`Unavailable`），**绝不**崩溃，也绝不假装成功。
//!
//! P0-9：旧实现虚构了不存在的 `ODSessionVerifyPassword`、按错误签名声明
//! `ODSessionCreate`、丢弃 `user_cf`，并把 `CFAllocatorNull`（实为 `kCFAllocatorNull` 指针）
//! 误当分配器传给 `CFStringCreateWithBytesNoCopy`，`CFRelease` 随后对 Rust 内存 `free()` 必崩。
//! 现严格按 Apple `CFOpenDirectory.h` 实现：
//! `ODSessionCreate` → `ODNodeCreateWithNodeType(kODNodeTypeAuthentication)` →
//! `ODNodeCopyRecord("dsRecTypeStandard:Users")` → `ODRecordVerifyPassword`，
//! 字符串统一用拷贝式 `CFStringCreateWithCString`。

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::OnceLock;

use libc::{dlclose, dlopen, dlsym, RTLD_NOW};
use zeroize::Zeroize;

use crate::device_account::{DeviceAccountError, DeviceAccountVerifier};

/// `kCFStringEncodingUTF8`
const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
/// `kODNodeTypeAuthentication`（ODNodeTypes.h）
const OD_NODE_TYPE_AUTHENTICATION: u32 = 2;

type CFStringCreateWithCStringFn = unsafe extern "C" fn(
    allocator: *mut c_void,
    c_str: *const c_char,
    encoding: u32,
) -> *mut c_void;
type CFReleaseFn = unsafe extern "C" fn(cf: *const c_void);
type ODSessionCreateFn = unsafe extern "C" fn(
    allocator: *mut c_void,
    options: *mut c_void,
    error: *mut *mut c_void,
) -> *mut c_void;
type ODNodeCreateWithNodeTypeFn = unsafe extern "C" fn(
    allocator: *mut c_void,
    session: *mut c_void,
    node_type: u32,
    error: *mut *mut c_void,
) -> *mut c_void;
type ODNodeCopyRecordFn = unsafe extern "C" fn(
    node: *mut c_void,
    record_type: *const c_void,
    record_name: *const c_void,
    attributes: *mut c_void,
    error: *mut *mut c_void,
) -> *mut c_void;
type ODRecordVerifyPasswordFn = unsafe extern "C" fn(
    record: *mut c_void,
    password: *const c_void,
    error: *mut *mut c_void,
) -> bool;

struct OdApi {
    cf_string_create_with_c_string: CFStringCreateWithCStringFn,
    cf_release: CFReleaseFn,
    od_session_create: ODSessionCreateFn,
    od_node_create_with_node_type: ODNodeCreateWithNodeTypeFn,
    od_node_copy_record: ODNodeCopyRecordFn,
    od_record_verify_password: ODRecordVerifyPasswordFn,
}

// SAFETY: `OdApi` 仅保存进程生命周期内的系统框架函数指针。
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
            if !od.is_null() {
                let _ = dlclose(od);
            }
            return None;
        }
        let api = (|| {
            Some(OdApi {
                cf_string_create_with_c_string: dl_sym(cf, b"CFStringCreateWithCString\0")?,
                cf_release: dl_sym(cf, b"CFRelease\0")?,
                od_session_create: dl_sym(od, b"ODSessionCreate\0")?,
                od_node_create_with_node_type: dl_sym(od, b"ODNodeCreateWithNodeType\0")?,
                od_node_copy_record: dl_sym(od, b"ODNodeCopyRecord\0")?,
                od_record_verify_password: dl_sym(od, b"ODRecordVerifyPassword\0")?,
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

/// 拷贝式创建 UTF-8 CFString；调用方负责 `CFRelease`。失败返回空指针。
unsafe fn cf_string(api: &OdApi, bytes: &[u8]) -> *mut c_void {
    // CFStringCreateWithCString 要求 NUL 结尾；在本地临时缓冲里补 0。
    let mut buf = Vec::with_capacity(bytes.len() + 1);
    buf.extend_from_slice(bytes);
    buf.push(0);
    let s = (api.cf_string_create_with_c_string)(
        ptr::null_mut(), // kCFAllocatorDefault（默认分配器，由 CF 自己管理内存）
        buf.as_ptr() as *const c_char,
        CF_STRING_ENCODING_UTF8,
    );
    buf.zeroize();
    s
}

/// 释放 OpenDirectory 返回的错误对象（CFErrorRef），避免每次失败泄漏。
unsafe fn release_error(api: &OdApi, err: *mut c_void) {
    if !err.is_null() {
        (api.cf_release)(err);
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
        // 拒绝内嵌 NUL 的输入，避免 C 字符串截断。
        if user.is_empty() || user.contains('\0') || password.contains('\0') {
            return Err(DeviceAccountError::InvalidCredentials);
        }

        let mut pw_bytes = password.as_bytes().to_vec();
        let mut error: *mut c_void = ptr::null_mut();

        // 1) ODSessionCreate(allocator, options, &error)
        let session =
            unsafe { (api.od_session_create)(ptr::null_mut(), ptr::null_mut(), &mut error) };
        if session.is_null() {
            unsafe { release_error(api, error) };
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "opendirectory_session_failed",
                os_code: None,
            });
        }

        // 2) ODNodeCreateWithNodeType(alloc, session, kODNodeTypeAuthentication, &error)
        error = ptr::null_mut();
        let node = unsafe {
            (api.od_node_create_with_node_type)(
                ptr::null_mut(),
                session,
                OD_NODE_TYPE_AUTHENTICATION,
                &mut error,
            )
        };
        if node.is_null() {
            unsafe {
                release_error(api, error);
                (api.cf_release)(session);
            }
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "opendirectory_node_failed",
                os_code: None,
            });
        }

        // 3) 记录类型与用户名 CFString
        let record_type = unsafe { cf_string(api, b"dsRecTypeStandard:Users") };
        let user_cf = unsafe { cf_string(api, user.as_bytes()) };
        if record_type.is_null() || user_cf.is_null() {
            unsafe {
                if !record_type.is_null() {
                    (api.cf_release)(record_type);
                }
                if !user_cf.is_null() {
                    (api.cf_release)(user_cf);
                }
                (api.cf_release)(node);
                (api.cf_release)(session);
            }
            pw_bytes.zeroize();
            return Err(DeviceAccountError::Backend {
                code: "cf_string_failed",
                os_code: None,
            });
        }

        // 4) ODNodeCopyRecord(node, recordType, recordName, NULL, &error)
        error = ptr::null_mut();
        let record = unsafe {
            (api.od_node_copy_record)(node, record_type, user_cf, ptr::null_mut(), &mut error)
        };
        unsafe {
            (api.cf_release)(record_type);
            (api.cf_release)(user_cf);
        }
        if record.is_null() {
            // 账号不存在 / 节点不可用：按不可枚举原则统一归为凭据无效。
            unsafe {
                release_error(api, error);
                (api.cf_release)(node);
                (api.cf_release)(session);
            }
            pw_bytes.zeroize();
            return Err(DeviceAccountError::InvalidCredentials);
        }

        // 5) 口令 CFString（拷贝式，CF 自有内存；释放后清零本地字节）
        let pw_cf = unsafe { cf_string(api, &pw_bytes) };
        pw_bytes.zeroize();
        if pw_cf.is_null() {
            unsafe {
                (api.cf_release)(record);
                (api.cf_release)(node);
                (api.cf_release)(session);
            }
            return Err(DeviceAccountError::Backend {
                code: "cf_string_failed",
                os_code: None,
            });
        }

        // 6) ODRecordVerifyPassword(record, password, &error)
        error = ptr::null_mut();
        let ok = unsafe { (api.od_record_verify_password)(record, pw_cf, &mut error) };
        unsafe {
            release_error(api, error);
            (api.cf_release)(pw_cf);
            (api.cf_release)(record);
            (api.cf_release)(node);
            (api.cf_release)(session);
        }

        if ok {
            Ok(())
        } else {
            Err(DeviceAccountError::InvalidCredentials)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_framework_yields_backend_error_not_success() {
        if let Some(api) = od_api() {
            // 框架存在时关键符号必须齐全（dlopen 成功即代表已验证）。
            let _ = api;
        }
        let verifier = MacosDeviceAccountVerifier;
        let result = verifier.verify("mrd-no-such-account-9f2c", "mrd-secret");
        assert!(result.is_err());
        let rendered = format!("{result:?}");
        assert!(
            !rendered.contains("mrd-secret"),
            "错误信息里绝不能出现口令：{rendered}"
        );
    }

    #[test]
    fn nul_bytes_are_rejected() {
        let v = MacosDeviceAccountVerifier;
        assert!(v.verify("user\0x", "pw").is_err());
        assert!(v.verify("user", "pw\0x").is_err());
    }
}
