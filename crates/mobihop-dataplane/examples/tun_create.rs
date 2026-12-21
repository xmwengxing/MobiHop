//! 验证 tappers 经 `wintun-runtime` 创建并管理 TUN 设备。
//!
//! 运行：`cargo run -p mobihop-dataplane --example tun_create`
//! - Windows：需**管理员权限**；`wintun.dll` 须可被 `LoadLibraryA` 找到
//!   （将已验证的 DLL 放到运行目录或 `PATH`）。
//! - Linux：需 `/dev/net/tun` 访问权限（root 或 `CAP_NET_ADMIN`）。
//!
//! 说明：tappers 的 `add_addr` 仅在非 Windows 提供；Windows 的 IP  assignment 由 OS 工具完成（M3）。

use std::io;
use tappers::Tun;

fn main() {
    println!("creating TUN via tappers (wintun-runtime on Windows)...");
    let mut tun = match Tun::new() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[fail] Tun::new: {e}");
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!(
                    "hint: 创建虚拟网卡需管理员/root 权限。\
                     Windows 请以管理员身份运行；Linux 需 CAP_NET_ADMIN。\
                     若 DLL 已加载到此步，说明 wintun.dll 加载与 API 解析成功，仅权限不足。"
                );
            }
            std::process::exit(1);
        }
    };

    let name = tun
        .name()
        .map(|i| i.name().to_string_lossy().into_owned())
        .unwrap_or_else(|_| "<unknown>".to_string());
    println!("[ok] TUN created: name={name}");

    if let Ok(mtu) = tun.mtu() {
        println!("[ok] mtu={mtu}");
    }

    tun.set_up().expect("set_up");
    println!("[ok] device set up");

    #[cfg(not(target_os = "windows"))]
    {
        use std::net::Ipv4Addr;
        tun.add_addr(Ipv4Addr::new(10, 99, 0, 1)).expect("add_addr");
        println!("[ok] assigned 10.99.0.1 (non-Windows path)");
    }

    tun.set_nonblocking(true).expect("set_nonblocking");
    let mut buf = [0u8; 1500];
    match tun.recv(&mut buf) {
        Ok(n) => println!("[ok] recv {n} bytes"),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            println!("[ok] nonblocking recv: no packet yet (WouldBlock, expected)");
        }
        Err(e) => println!("[note] recv: {e}"),
    }

    println!("dropping TUN (adapter removed on drop)...");
    drop(tun);
    println!("spike B passed: tappers TUN lifecycle verified");
}
