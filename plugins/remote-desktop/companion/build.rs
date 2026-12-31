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
        println!("cargo:rerun-if-changed=src/macos/sck_capture.m");
        println!("cargo:rerun-if-changed=src/macos/vt_bridge.m");
        println!("cargo:rerun-if-changed=src/macos/viewer_objc.m");
        // macOS 后端（`src/macos/*.rs`）直接声明系统框架符号，需要显式链接。
        for framework in [
            "AppKit",
            "AVFoundation",
            "CoreFoundation",
            "CoreGraphics",
            "CoreMedia",
            "CoreVideo",
            "Metal",
            "QuartzCore",
            "VideoToolbox",
            "AudioToolbox",
            "Foundation",
        ] {
            println!("cargo:rustc-link-lib=framework={framework}");
        }
        // ScreenCaptureKit 自 macOS 12.3 起可用；weak link 保证低版本仍能加载并回退 CoreGraphics。
        println!("cargo:rustc-link-arg=-Wl,-weak_framework,ScreenCaptureKit");
        println!("cargo:rustc-link-lib=objc");

        let out_dir = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
        let lib = out_dir.join("libmrd_sck.a");
        let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        let clang_arch = match target_arch.as_str() {
            "aarch64" => "arm64",
            "x86_64" => "x86_64",
            other => panic!("unsupported macOS target arch: {other}"),
        };
        let min_os =
            std::env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "11.0".to_string());
        let clang_target = format!("{clang_arch}-apple-macosx{min_os}");
        let sdk = std::process::Command::new("xcrun")
            .args(["--show-sdk-path"])
            .output()
            .expect("failed to invoke xcrun --show-sdk-path");
        assert!(sdk.status.success(), "xcrun --show-sdk-path failed");
        let sdk_path = String::from_utf8(sdk.stdout)
            .expect("xcrun sdk path utf8")
            .trim()
            .to_string();

        let sources = [
            ("src/macos/sck_capture.m", "sck_capture.o"),
            ("src/macos/vt_bridge.m", "vt_bridge.o"),
            ("src/macos/viewer_objc.m", "viewer_objc.o"),
        ];
        let mut objs = Vec::with_capacity(sources.len());
        for (src, obj_name) in sources {
            let obj = out_dir.join(obj_name);
            let status = std::process::Command::new("clang")
                .args([
                    "-c",
                    "-fobjc-arc",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Wno-unused-parameter",
                    "-target",
                    &clang_target,
                    "-isysroot",
                    &sdk_path,
                    "-o",
                ])
                .arg(&obj)
                .arg(src)
                .status()
                .unwrap_or_else(|e| panic!("failed to invoke clang for {src}: {e}"));
            assert!(status.success(), "clang failed to compile {src}");
            objs.push(obj);
        }

        let _ = std::fs::remove_file(&lib);
        let mut ar = std::process::Command::new("ar");
        ar.arg("rcs").arg(&lib);
        for obj in &objs {
            ar.arg(obj);
        }
        let ar_status = ar.status().expect("failed to invoke ar for libmrd_sck.a");
        assert!(ar_status.success(), "ar failed to create libmrd_sck.a");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=mrd_sck");
    }
}
