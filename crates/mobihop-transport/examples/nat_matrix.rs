//! M4：打印 NAT1–NAT4 × NAT1–NAT4 内存模拟打洞矩阵（Markdown 表格）。
//!
//! 运行：`cargo run -p mobihop-transport --example nat_matrix`
//! 结论为**内存模拟**推演，不等价于真实 NAT 设备矩阵。

use mobihop_transport::{NatLab, NAT_PROFILES};

fn short(name: &str) -> &str {
    name.split('(').next().unwrap_or(name)
}

fn main() {
    println!("# M4 内存 NAT 打洞矩阵（模拟推演，非真实设备）\n");
    println!("每跳模型化延迟 20ms；✅=直连成功，↩️=降级中继（中继路径始终可用）。\n");

    let mut header = String::from("| A \\ B |");
    for b in &NAT_PROFILES {
        header.push_str(&format!(" {} |", short(b.name())));
    }
    println!("{header}");
    let mut sep = String::from("|---|");
    for _ in &NAT_PROFILES {
        sep.push_str("---|");
    }
    println!("{sep}");

    let mut direct_total = 0usize;
    let mut relay_total = 0usize;
    for a in &NAT_PROFILES {
        let mut row = format!("| **{}** |", short(a.name()));
        for b in &NAT_PROFILES {
            let out = NatLab::new(*a, *b, 20).run();
            let mark = if out.direct { "✅" } else { "↩️" };
            if out.direct {
                direct_total += 1;
            } else {
                relay_total += 1;
            }
            row.push_str(&format!(" {} ({}ms) |", mark, out.elapsed_ms));
        }
        println!("{row}");
    }
    println!(
        "\n合计：16 组合中直连 {direct_total} / 降级中继 {relay_total}；中继兜底 16/16 可用。"
    );
    println!(
        "口径：本表为 `NatLab` 包级语义模拟，用于单元/场景测试，不得当作真实 NAT 成功率引用。"
    );
}
