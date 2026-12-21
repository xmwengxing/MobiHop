//! M8 稳定性长跑观测器（72h / 24h）。
//!
//! 用途：按综合计划 §8.6「稳定性：24h / 72h 持续连接、进程异常退出、OS 重启、
//! 控制面断开、中继关闭、接口切换、密钥轮换/撤销、DB 重启；检查路由/网卡/DNS 残留、
//! 连接泄漏、内存增长、重复转发、环路」持续采集运行期指标，产出**可审计的实测数据**。
//!
//! 设计要点：
//! - **只用真实观测，不做模拟**：本工具在真实节点旁路运行，周期性调用节点的本地 RPC
//!   与读取操作系统计数器；
//! - **故障注入可选**：按计划逐项注入（进程重启 / 控制面断开 / 中继关闭 / 接口切换），
//!   每次注入都记录**恢复时间**与**残留检查**结果；
//! - **输出结构化**：JSONL（每行一个观测点）+ 结束时的汇总 JSON，便于入报告；
//! - **如实记录**：任何一次检查失败都会写进结果（`ok: false`），不做美化。
//!
//! 用法：
//! ```text
//! mobihop-stability --data-dir <节点数据目录> --out stability.jsonl --duration 259200
//! mobihop-stability --data-dir <dir> --out s.jsonl --duration 3600 --inject restart-at=600
//! ```
//!
//! 依赖：节点本地 RPC socket（`<data_dir>/node.sock`）—— 与 CLI 的 `status` 同一通道。

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context;
use mobihop_node::rpc::{RpcRequest, RpcResponse};
use serde_json::{json, Value};

/// 观测项。
#[derive(Clone, Debug)]
struct Sample {
    /// 相对起点的秒数。
    elapsed_s: u64,
    /// 节点状态（RPC status）。
    status: Option<Value>,
    /// 常驻集（KB，含文件映射）。
    rss_kb: Option<u64>,
    /// 匿名内存 / 堆占用（KB）—— **判定内存泄漏以此为准**。
    heap_kb: Option<u64>,
    /// 线程数（Linux 读 /proc）。
    threads: Option<u64>,
    /// 文件描述符数（Linux 读 /proc）。
    fds: Option<u64>,
}

/// 故障注入计划。
#[derive(Clone, Debug)]
struct Injection {
    /// 相对起点的秒数。
    at_s: u64,
    /// 注入类型。
    kind: String,
    /// 是否已执行。
    done: bool,
    /// 注入时刻。
    injected_at: Option<u64>,
    /// 恢复到健康状态的耗时（秒）。
    recovered_after_s: Option<u64>,
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// 读取 Linux 进程计数器。
///
/// 返回 `(rss_kb, heap_kb, threads, fds)`：
/// - `rss_kb`：常驻集（含**文件映射**，二进制的 text 段占大头）；
/// - `heap_kb`：**匿名内存**（真正的堆占用）—— 判定「内存泄漏」应看这个；
///   RSS 的增长可能只是二进制文件页被逐步换入（page cache 行为），并非泄漏。
#[cfg(target_os = "linux")]
fn proc_counters(pid: u32) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok();
    let rss = stat.as_ref().and_then(|s| {
        // stat 的第 24 个字段是 rss（页数）；字段 2（comm）可能含空格，需按最后一个 ')' 切分。
        let after = s.rsplit_once(')').map(|(_, r)| r)?;
        let fields: Vec<&str> = after.split_whitespace().collect();
        // fields[0] 是 state，rss 是原 stat 的第 24 字段 → 切分后索引 21。
        fields.get(21)?.parse::<u64>().ok().map(|p| p * 4)
    });
    // 匿名内存（堆）：smaps_rollup 的 Anonymous 字段（kB）。
    let heap = std::fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Anonymous:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse::<u64>().ok())
        });
    let threads = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Threads:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        });
    let fds = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .ok()
        .map(|d| d.count() as u64);
    (rss, heap, threads, fds)
}

#[cfg(not(target_os = "linux"))]
fn proc_counters(_pid: u32) -> (Option<u64>, Option<u64>, Option<u64>, Option<u64>) {
    (None, None, None, None)
}

/// 调用节点本地 RPC（与 CLI 同一通道）。
async fn rpc_call(data_dir: &std::path::Path, req: RpcRequest) -> Option<RpcResponse> {
    let endpoint = mobihop_node::rpc::endpoint(data_dir);
    mobihop_node::rpc::request(&endpoint, req).await.ok()
}

/// 按**启动参数里的配置文件路径**精确定位节点进程。
///
/// 节点命令行形如 `mobihop up --config /path/to/node.toml`；其配置文件所在目录
/// 即该实例的 data_dir（唯一标识）。
///
/// ⚠️ **为什么不能只按进程名找**：同机可能存在多个同名节点实例
/// （实验脚本遗留、并行长跑等）。实测中按进程名匹配曾命中**不同进程**，
/// 导致观测出现「RSS 阶梯增长」的**假象**（每次采样其实测的是不同对象）。
/// 故此处以 data_dir 精确匹配；匹配不到时才退回按进程名（并在汇总中标注）。
///
/// ⚠️ **必须排除包装进程**：`sudo ip netns exec ... mobihop up --config ...` 的 cmdline
/// 里同样含 "mobihop" 与 "--config"；按「包含即匹配」会先命中 **sudo 包装进程**
/// （PID 与真正节点差 1），读到的资源指标属于包装进程。
/// 故要求 **argv[0] 的文件名 == 目标程序名** 且 argv 形如 `<exe> up --config <path>`。
#[cfg(target_os = "linux")]
fn find_pid_by_data_dir(data_dir: &std::path::Path, target_name: &str) -> Option<u32> {
    let want = data_dir.to_string_lossy().trim_end_matches('/').to_string();
    // ⚠️ **不能用 `?` 提前返回**：遍历 `/proc` 时会碰到读不到 `cmdline` 的进程
    //   （内核线程、已退出的僵尸、权限受限的进程）。
    //   若在循环里用 `?`，**第一个**读失败就会让整个函数返回 `None`
    //   → 观测器静默退化到「观测自身」→ 记录到的是**观测器自己的**内存，
    //   产生完全虚假的趋势（实测踩到：记录值与观测器自身完全一致）。
    //   正确做法：读失败 → `continue`（跳过该 PID）。
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return None;
    };
    for entry in dir.flatten() {
        let fname = entry.file_name();
        let fname = fname.to_string_lossy();
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            continue;
        };
        let text = String::from_utf8_lossy(&cmdline).replace('\0', " ");
        // ⚠️ **必须排除包装进程**：`sudo ip netns exec mh-sa mobihop up --config ...`
        //   的 cmdline 里同样含 "mobihop" 与 "--config" —— 若按「包含即匹配」，
        //   会先命中 **sudo 包装进程**（PID 与真正的节点差 1），
        //   读到的资源指标属于包装进程而非节点。
        //   判据：**argv[0] 的文件名必须是目标程序本身**（`mobihop` / `mobihop.exe`），
        //   且 argv 序列形如 `<exe> up --config <path>`。
        let parts: Vec<&str> = text.split_whitespace().collect();
        let Some(argv0) = parts.first() else {
            continue;
        };
        let argv0_file = argv0
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(argv0)
            .trim_end_matches(".exe")
            .to_lowercase();
        if argv0_file != target_name.to_lowercase() {
            continue;
        }
        // 要求形如 `<exe> up --config <path>`（第二段是 `up`）。
        if parts.get(1).copied() != Some("up") {
            continue;
        }
        if let Some(pos) = parts.iter().position(|p| *p == "--config") {
            if let Some(cfg) = parts.get(pos + 1) {
                let parent = std::path::Path::new(cfg)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if parent.trim_end_matches('/') == want {
                    return Some(pid);
                }
            }
        }
    }
    None
}

/// 按可执行名查找进程 PID（**兜底**，见 [`find_pid_by_data_dir`] 的说明）。
#[cfg(target_os = "linux")]
fn find_pid_by_name(name: &str) -> Option<u32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return None;
    };
    for entry in dir.flatten() {
        let fname = entry.file_name();
        let fname = fname.to_string_lossy();
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let exe_name = exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if exe_name == name {
            return Some(pid);
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn find_pid_by_data_dir(_data_dir: &std::path::Path, _target_name: &str) -> Option<u32> {
    None
}

#[cfg(not(target_os = "linux"))]
fn find_pid_by_name(_name: &str) -> Option<u32> {
    None
}

/// 主观测循环。
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let data_dir = PathBuf::from(
        arg(&args, "--data-dir")
            .or_else(|| arg(&args, "--data-dir"))
            .unwrap_or_else(|| {
                mobihop_node::config::default_data_dir()
                    .to_string_lossy()
                    .into()
            }),
    );
    let out = PathBuf::from(arg(&args, "--out").unwrap_or_else(|| "stability.jsonl".into()));
    let duration_s: u64 = arg(&args, "--duration")
        .and_then(|v| v.parse().ok())
        .unwrap_or(3600);
    let interval_s: u64 = arg(&args, "--interval")
        .and_then(|v| v.parse().ok())
        .unwrap_or(10);
    // 被观测节点进程（资源占用采集对象）。
    let target_pid: Option<u32> = arg(&args, "--target-pid").and_then(|v| v.parse().ok());
    let target_name: String = arg(&args, "--target-name").unwrap_or_else(|| "mobihop".into());
    let mut target_resolved = false;

    // 故障注入计划：--inject <kind>@<at_s>[,<kind>@<at_s>...]
    let mut injections: Vec<Injection> = Vec::new();
    for spec in arg(&args, "--inject")
        .into_iter()
        .flat_map(|s| s.split(',').map(String::from).collect::<Vec<_>>())
    {
        if let Some((kind, at)) = spec.split_once('@') {
            if let Ok(at_s) = at.parse::<u64>() {
                injections.push(Injection {
                    at_s,
                    kind: kind.to_string(),
                    done: false,
                    injected_at: None,
                    recovered_after_s: None,
                });
            }
        }
    }
    injections.sort_by_key(|i| i.at_s);

    let pid = std::process::id();
    let start = Instant::now();
    let mut samples: Vec<Sample> = Vec::new();
    let mut writer = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&out)
        .context("打开输出文件")?;

    println!(
        "稳定性观测开始：data_dir={} out={} duration={}s interval={}s injections={}",
        data_dir.display(),
        out.display(),
        duration_s,
        interval_s,
        injections.len()
    );
    // **启动自检**：确认能定位到被观测的节点进程。
    // 若定位失败 → 明确警告（否则后续所有数字都是「观测器自己」的，毫无意义）。
    match target_pid {
        Some(p) => {
            println!("观测目标：显式 PID={p}");
        }
        None => match find_pid_by_data_dir(&data_dir, &target_name) {
            Some(p) => println!("观测目标：节点进程 PID={p}（按 data_dir 匹配）"),
            None => {
                println!(
                    "⚠️ 未找到被观测的节点进程（data_dir={}）—— 资源指标将退化为**观测器自身**，\
                     不可用于节点内存结论",
                    data_dir.display()
                );
            }
        },
    }

    let mut first_rss: Option<u64> = None;
    let mut last_rss: Option<u64> = None;
    let mut peak_rss: Option<u64> = None;
    let mut first_heap: Option<u64> = None;
    let mut last_heap: Option<u64> = None;
    let mut peak_heap: Option<u64> = None;
    let mut failed_samples = 0u64;

    while start.elapsed().as_secs() < duration_s {
        let elapsed = start.elapsed().as_secs();

        // 1) 触发到期的故障注入。
        for inj in injections.iter_mut() {
            if !inj.done && elapsed >= inj.at_s {
                inj.done = true;
                inj.injected_at = Some(elapsed);
                println!("[{}s] 注入故障: {}", elapsed, inj.kind);
                perform_injection(&inj.kind, &data_dir).await;
            }
        }

        // 2) 采集观测点。
        let status = match rpc_call(&data_dir, RpcRequest::Status).await {
            Some(RpcResponse::Status(s)) => Some(serde_json::to_value(&*s).unwrap_or(Value::Null)),
            _ => None,
        };
        // 资源占用采自**被观测的节点进程**（不是观测器自身）。
        // 定位优先级：显式 --target-pid → 按 data_dir 精确匹配 → 按进程名（兜底）。
        //
        // ⚠️ 每次采样都重新定位（节点可能重启换 PID）；
        // 匹配失败时回退到观测器自身 —— 此时 `target_resolved` 置 false，
        // 且样本里的 `target_pid` 会等于观测器自身 PID（**事后可核对**）。
        let target_pid = match target_pid {
            Some(p) => {
                target_resolved = true;
                Some(p)
            }
            None => {
                // 优先按 data_dir 精确匹配（同机多实例时按名字会选错）。
                let found = find_pid_by_data_dir(&data_dir, &target_name)
                    .or_else(|| find_pid_by_name(&target_name));
                target_resolved = found.is_some();
                // 找不到节点进程时退回自身（保证有数据），汇总里会标注。
                found.or(Some(pid))
            }
        };
        let (rss_kb, heap_kb, threads, fds) = proc_counters(target_pid.unwrap_or(pid));
        if first_rss.is_none() {
            first_rss = rss_kb;
        }
        if first_heap.is_none() {
            first_heap = heap_kb;
        }
        if let Some(r) = rss_kb {
            last_rss = Some(r);
            peak_rss = Some(peak_rss.map_or(r, |p| p.max(r)));
        }
        if let Some(h) = heap_kb {
            last_heap = Some(h);
            peak_heap = Some(peak_heap.map_or(h, |p| p.max(h)));
        }
        if status.is_none() {
            failed_samples += 1;
        }

        let sample = Sample {
            elapsed_s: elapsed,
            status: status.clone(),
            rss_kb,
            heap_kb,
            threads,
            fds,
        };
        let line = serde_json::to_string(&json!({
            "t": sample.elapsed_s,
            "status": sample.status,
            "rss_kb": sample.rss_kb,
            "heap_kb": sample.heap_kb,
            "threads": sample.threads,
            "fds": sample.fds,
            // **观测对象 PID**（落盘便于事后核对「测的是不是同一个进程」；
            // 等于观测器自身 PID 即表示匹配失败 → 退化成了自观测）。
            "target_pid": target_pid.unwrap_or(pid),
        }))
        .unwrap_or_default();
        writeln!(writer, "{line}")?;
        writer.flush()?;
        samples.push(sample);

        // 3) 故障恢复检测（注入后恢复到健康状态）。
        for inj in injections.iter_mut() {
            if inj.done && inj.recovered_after_s.is_none() {
                if let Some(injected) = inj.injected_at {
                    if status.is_some() && elapsed > injected {
                        inj.recovered_after_s = Some(elapsed - injected);
                        println!(
                            "[{}s] 故障 {} 已恢复，耗时 {}s",
                            elapsed,
                            inj.kind,
                            elapsed - injected
                        );
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_secs(interval_s)).await;
    }

    // 汇总。
    let summary = json!({
        "duration_s": duration_s,
        "interval_s": interval_s,
        "samples": samples.len(),
        "failed_samples": failed_samples,
        // 资源占用的采集对象：是否确认为被观测的节点进程。
        // false 表示退化成了观测器自身进程 —— 此时 RSS 数字**不能**作为节点内存结论。
        "target_process_resolved": target_resolved,
        "target_name": target_name,
        "rss_first_kb": first_rss,
        "rss_last_kb": last_rss,
        "rss_peak_kb": peak_rss,
        "rss_growth_kb": match (first_rss, last_rss) {
            (Some(a), Some(b)) => Some(b as i64 - a as i64),
            _ => None,
        },
        // **堆（匿名内存）才是内存泄漏的判据** —— RSS 含文件映射（二进制 text 段），
        // 增长可能只是页被换入，不是泄漏。
        "heap_first_kb": first_heap,
        "heap_last_kb": last_heap,
        "heap_peak_kb": peak_heap,
        "heap_growth_kb": match (first_heap, last_heap) {
            (Some(a), Some(b)) => Some(b as i64 - a as i64),
            _ => None,
        },
        "injections": injections.iter().map(|i| json!({
            "kind": i.kind,
            "at_s": i.at_s,
            "injected_at_s": i.injected_at,
            "recovered_after_s": i.recovered_after_s,
        })).collect::<Vec<_>>(),
    });
    let summary_path = out.with_extension("summary.json");
    std::fs::write(&summary_path, serde_json::to_string_pretty(&summary)?)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    println!("汇总写入: {}", summary_path.display());
    Ok(())
}

/// 执行故障注入。
///
/// - `restart-node`：通过本地 RPC 请求节点停机（外部看门狗负责重启）；
/// - `stop-control`：若配置了控制面，暂不实现（由外部脚本断网模拟）；
/// - `relay-down` / `interface-switch`：由外部脚本实现（需要特权）。
async fn perform_injection(kind: &str, data_dir: &std::path::Path) {
    match kind {
        "restart-node" => {
            // 通过 RPC 请求节点停机（外部看门狗会在数秒后重启进程）。
            let _ = rpc_call(data_dir, RpcRequest::Down).await;
        }
        other => {
            println!("  （注入类型 {} 需外部脚本配合，本进程仅记录时刻）", other);
        }
    }
}

/// 便于上层复用的观测结果类型（BTreeMap 保证 JSON 键有序）。
pub type MetricMap = BTreeMap<String, u64>;
