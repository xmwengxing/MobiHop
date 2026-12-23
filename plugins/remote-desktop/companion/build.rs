//! ADR-014：在 Windows MSVC 上对所有 GUI/D2D/Shell DLL 启用延迟加载（`/DELAYLOAD`），
//! 确保 `mobihop-rd-host.exe` 在 Session 0 系统服务或受限沙箱启动时不会静态导入 `user32.dll`
//! 而触发 `STATUS_DLL_INIT_FAILED`，仅在交互式桌面真正打开原生查看器窗口时按需加载。

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" && target_env == "msvc" {
        println!("cargo:rustc-link-lib=delayimp");
        for dll in [
            "user32.dll",
            "gdi32.dll",
            "comdlg32.dll",
            "shell32.dll",
            "dwmapi.dll",
            "d2d1.dll",
            "dwrite.dll",
            "ole32.dll",
            "oleaut32.dll",
            "combase.dll",
            "api-ms-win-core-winrt-l1-1-0.dll",
            "api-ms-win-core-winrt-error-l1-1-0.dll",
            "d3d11.dll",
            "dxgi.dll",
            "mfplat.dll",
            "mmdevapi.dll",
            "propsys.dll",
        ] {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
        }
    }
    if target_os == "macos" {
        // macOS 后端（`src/macos/*.rs`）直接声明 CoreFoundation / CoreGraphics /
        // CoreMedia / CoreVideo / VideoToolbox / AudioToolbox 的 C 符号，需要显式
        // 链接系统框架（macOS 上系统框架不会默认参与链接）。
        for framework in [
            "CoreFoundation",
            "CoreGraphics",
            "CoreMedia",
            "CoreVideo",
            "VideoToolbox",
            "AudioToolbox",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
    }
}
