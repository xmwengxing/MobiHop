//! rc.d 启停脚本（群晖 DSM 等无 systemd 的 Linux）的生成与可执行性测试。

use mobihop_node::service::{
    rcd_script, sh_command_line, sh_quote, ServiceCommand, RC_D_SCRIPT_PATH,
};
use std::path::PathBuf;

fn sample_command() -> ServiceCommand {
    ServiceCommand::new(
        PathBuf::from("/volume1/@appstore/MobiHop/bin/mobihop"),
        vec![
            "up".to_string(),
            "--config".to_string(),
            "/volume1/@appstore/MobiHop/mobihop.toml".to_string(),
        ],
    )
}

#[test]
fn install_path_is_the_dsm_boot_hook() {
    // DSM 只执行 /usr/local/etc/rc.d/*.sh；装到别处等于没有开机自启。
    assert_eq!(RC_D_SCRIPT_PATH, "/usr/local/etc/rc.d/mobihop.sh");
}

#[test]
fn sh_quote_leaves_plain_paths_and_quotes_the_rest() {
    assert_eq!(
        sh_quote("/volume1/mobihop/bin/mobihop"),
        "/volume1/mobihop/bin/mobihop"
    );
    assert_eq!(sh_quote(""), "\"\"");
    assert_eq!(sh_quote("/volume 1/x"), "\"/volume 1/x\"");
    // 双引号内的 $ / 反引号必须转义，否则脚本会把路径当变量展开。
    assert_eq!(sh_quote("/a/$b"), "\"/a/\\$b\"");
}

#[test]
fn command_line_quotes_each_token() {
    let line = sh_command_line(&sample_command());
    assert_eq!(
        line,
        "/volume1/@appstore/MobiHop/bin/mobihop up --config /volume1/@appstore/MobiHop/mobihop.toml"
    );
    let spaced = ServiceCommand::new("/opt/my hop/bin/mobihop", vec!["up".into()]);
    assert_eq!(sh_command_line(&spaced), "\"/opt/my hop/bin/mobihop\" up");
}

#[test]
fn rcd_script_embeds_binary_config_and_actions() {
    let script = rcd_script(
        &sample_command(),
        "/volume1/@appstore/MobiHop/data",
        "/volume1/@appstore/MobiHop/data/mobihop.pid",
        "/volume1/@appstore/MobiHop/data/mobihop.log",
    );
    assert!(script.starts_with("#!/bin/sh"));
    assert!(script.contains("BIN=/volume1/@appstore/MobiHop/bin/mobihop"));
    assert!(script.contains("PID_FILE=/volume1/@appstore/MobiHop/data/mobihop.pid"));
    assert!(script.contains("LOG_FILE=/volume1/@appstore/MobiHop/data/mobihop.log"));
    // 开机上下文 PATH 可能不含 sbin：脚本必须自带，否则 ip/iptables 找不到。
    assert!(script.contains("/usr/sbin:/usr/bin:/sbin:/bin"));
    assert!(script.contains("export PATH"));
    assert!(script.contains("MHOP_SERVICE_MODE=1 nohup \"$BIN\" \"$@\""));
    // 参数必须作为位置参数传入，不能拼成 `EXEC=... --config ...`（会被当成命令执行）。
    assert!(script.contains("set -- up --config /volume1/@appstore/MobiHop/mobihop.toml"));
    assert!(!script.contains("EXEC="), "不得再拼一整行命令赋值给变量");
    // 四个动作都要有，DSM 开机调用 start、关机/停用调用 stop。
    for verb in ["start", "stop", "restart", "status"] {
        assert!(script.contains(verb), "缺少动作 {verb}");
    }
    // 占位符必须全部替换（路径里的 `@appstore` 是 DSM 正常目录，不算占位符）。
    for ph in ["@BIN@", "@DATA@", "@PID@", "@LOG@", "@EXEC@"] {
        assert!(!script.contains(ph), "脚本仍残留占位符 {ph}");
    }
}

#[test]
fn rcd_script_bootstraps_tun_device() {
    // DSM 默认不加载 tun 模块，且 /dev/net/tun 可能不存在；脚本必须兜底。
    let script = rcd_script(
        &sample_command(),
        "/data",
        "/data/mobihop.pid",
        "/data/mobihop.log",
    );
    assert!(script.contains("modprobe tun"));
    assert!(script.contains("mknod /dev/net/tun c 10 200"));
}

#[cfg(unix)]
#[test]
fn rcd_script_is_valid_posix_sh() {
    // 真机回归：用 sh -n 做语法检查（DSM 的 /bin/sh 是 ash，语法与 POSIX 一致）。
    let script = rcd_script(
        &sample_command(),
        "/data",
        "/data/mobihop.pid",
        "/data/mobihop.log",
    );
    let dir = std::env::temp_dir().join(format!("mh-rcd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mobihop.sh");
    std::fs::write(&path, &script).unwrap();
    let out = std::process::Command::new("/bin/sh")
        .arg("-n")
        .arg(&path)
        .output()
        .expect("spawn sh");
    assert!(
        out.status.success(),
        "sh -n 失败: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
