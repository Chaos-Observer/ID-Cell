//! ID-CELL 仿真平台命令行入口。
//!
//! 用法：
//!   idcell-lab run   <scenario.json> [--trace out.jsonl] [--json]
//!   idcell-lab serve <scenario.json> [--port 8787] [--speed 1]
//!
//! run   —— 一次性跑完场景，评估断言，进程退出码反映成败（适合 CI）。
//! serve —— 启动本地 Web 仿真控制台：画布拓扑为主界面，底部融合数据帧与介质监控。

mod server;

use idcell_engine::World;
use idcell_scenario::{apply_fault, Scenario};
use std::process::ExitCode;

/// 面板与定时线程共享的仿真状态。
pub struct Sim {
    pub world: World,
    pub scenario: Scenario,
    /// 当前场景的原始 JSON（画布编辑器用于恢复拓扑）。
    pub scenario_json: String,
    pub paused: bool,
    pub speed: f64,
    /// 下一条待自动注入的定时故障（按 at_ms 升序）。
    next_fault: usize,
}

impl Sim {
    pub fn new(scenario: Scenario, scenario_json: String, speed: f64) -> Sim {
        let world = scenario.build_world();
        Sim {
            world,
            scenario,
            scenario_json,
            paused: false,
            speed,
            next_fault: 0,
        }
    }

    /// 画布编辑器应用新拓扑：整体替换场景并回到 0 时刻。
    pub fn apply_scenario(&mut self, scenario: Scenario, scenario_json: String) {
        self.scenario = scenario;
        self.scenario_json = scenario_json;
        self.reset();
    }

    /// 推进 `step_ms`，期间按时间线自动注入故障。
    pub fn advance(&mut self, step_ms: u64) {
        if self.world.finished {
            return;
        }
        let target = (self.world.now_ms + step_ms).min(self.scenario.duration_ms);
        while self.next_fault < self.scenario.faults.len() {
            let f = self.scenario.faults[self.next_fault].clone();
            if f.at_ms > target {
                break;
            }
            self.world.advance_to(f.at_ms);
            apply_fault(&mut self.world, &f).ok();
            self.next_fault += 1;
        }
        self.world.advance_to(target);
        if self.world.now_ms >= self.scenario.duration_ms {
            self.world.finished = true;
        }
    }

    pub fn reset(&mut self) {
        self.world = self.scenario.build_world();
        self.next_fault = 0;
        self.paused = false;
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        usage();
        return ExitCode::from(2);
    }
    let result = match args[0].as_str() {
        "run" => cmd_run(&args[1..]),
        "serve" => cmd_serve(&args[1..]),
        "coverage" => cmd_coverage(&args[1..]),
        "-h" | "--help" | "help" => {
            usage();
            Ok(true)
        }
        other => {
            eprintln!("未知子命令 {other}\n");
            usage();
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("错误：{e}");
            ExitCode::from(2)
        }
    }
}

fn usage() {
    println!(
        "ID-CELL 仿真平台

用法:
  idcell-lab run   <scenario.json> [--trace out.jsonl] [--json]
      一次性运行场景并评估断言；断言失败时退出码为 1。

  idcell-lab serve <scenario.json> [--port 8787] [--speed 1]
      启动本地 Web 仿真控制台；画布为主界面，底部融合帧详情与介质传播。

  idcell-lab coverage <scenarios_dir> [--spec <需求文档.html>]
      汇总各场景 covers 字段，列出需求覆盖情况与未覆盖的需求编号。
"
    );
}

/// 从文本中提取 FR-/NFR-/SEC- 加三位数字的需求编号（去重、排序）。
fn extract_req_ids(text: &str) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    let b = text.as_bytes();
    for prefix in ["NFR-", "SEC-", "FR-"] {
        let p = prefix.as_bytes();
        let mut i = 0;
        while i + p.len() + 3 <= b.len() {
            let before_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            if before_ok && &b[i..i + p.len()] == p {
                let d = &b[i + p.len()..i + p.len() + 3];
                let after = b.get(i + p.len() + 3).copied().unwrap_or(b' ');
                if d.iter().all(u8::is_ascii_digit) && !after.is_ascii_digit() {
                    out.insert(format!("{prefix}{}", std::str::from_utf8(d).unwrap()));
                }
            }
            i += 1;
        }
    }
    out
}

/// 递归收集目录下的场景 JSON（含 `scenarios/sim` 这类子目录）。
fn collect_scenarios(
    dir: &std::path::Path,
    out: &mut Vec<std::path::PathBuf>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| format!("读取目录 {} 失败：{e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.is_dir() {
            collect_scenarios(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "json") {
            out.push(path);
        }
    }
    Ok(())
}

fn cmd_coverage(args: &[String]) -> Result<bool, String> {
    let mut dir: Option<String> = None;
    let mut spec: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--spec" => {
                i += 1;
                spec = Some(args.get(i).ok_or("--spec 缺少路径")?.clone());
            }
            flag if flag.starts_with("--") => return Err(format!("未知参数 {flag}")),
            p => dir = Some(p.to_string()),
        }
        i += 1;
    }
    let dir = dir.ok_or("缺少场景目录")?;
    let root = std::path::Path::new(&dir);
    let mut files = Vec::new();
    collect_scenarios(root, &mut files)?;
    files.sort();

    let mut covered = std::collections::BTreeMap::<String, Vec<String>>::new();
    let mut self_test = Vec::new();
    println!("场景 ↔ 需求对照（{} 个场景）\n", files.len());
    for path in &files {
        let sc = Scenario::load(path)?;
        // 子目录（如 scenarios/sim）里的场景带上目录前缀，便于区分来源。
        let name = path.file_stem().unwrap().to_string_lossy().to_string();
        let folder = path
            .parent()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let file = if path.parent() == Some(root) {
            name
        } else {
            format!("{folder}/{name}")
        };
        if sc.covers.is_empty() {
            self_test.push(file.clone());
        } else {
            println!("  {:<20} {}", file, sc.covers.join(", "));
        }
        for id in &sc.covers {
            covered.entry(id.clone()).or_default().push(file.clone());
        }
    }
    println!("\n仿真器自测（未关联需求）：{}", self_test.join(", "));

    if let Some(spec) = spec {
        let text = std::fs::read_to_string(&spec).map_err(|e| format!("读取需求文档失败：{e}"))?;
        let all = extract_req_ids(&text);
        let unknown: Vec<_> = covered.keys().filter(|k| !all.contains(*k)).cloned().collect();
        let missing: Vec<_> = all.iter().filter(|k| !covered.contains_key(*k)).cloned().collect();
        for group in ["FR-", "NFR-", "SEC-"] {
            let total = all.iter().filter(|k| k.starts_with(group)).count();
            let hit = covered.keys().filter(|k| k.starts_with(group) && all.contains(*k)).count();
            println!("{:<4} 覆盖 {hit}/{total}", group.trim_end_matches('-'));
        }
        println!("\n未覆盖（{} 条）：\n  {}", missing.len(), missing.join(" "));
        if !unknown.is_empty() {
            println!("\n错误：covers 引用了需求文档中不存在的编号：{}", unknown.join(", "));
            return Ok(false);
        }
    } else {
        println!("已覆盖需求 {} 条（加 --spec 可对比需求文档）", covered.len());
    }
    Ok(true)
}

fn cmd_run(args: &[String]) -> Result<bool, String> {
    let mut scenario_path: Option<String> = None;
    let mut trace_path: Option<String> = None;
    let mut json_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                i += 1;
                trace_path = Some(args.get(i).ok_or("--trace 缺少路径")?.clone());
            }
            "--json" => json_mode = true,
            flag if flag.starts_with("--") => return Err(format!("未知参数 {flag}")),
            path => scenario_path = Some(path.to_string()),
        }
        i += 1;
    }
    let path = scenario_path.ok_or("缺少场景文件路径")?;
    let scenario = Scenario::load(std::path::Path::new(&path))?;
    // 启动前先给出校验摘要：Error 直接阻止运行，Warn 仅提示。
    let report = scenario.validate();
    if !report.issues.is_empty() && !json_mode {
        print!("{}", report.text());
        if !report.has_errors() {
            let ram = report.max_ram_kb();
            let flash = report.max_flash_kb();
            println!("预算：单设备最大 RAM {ram:.1}KB、Flash {flash:.1}KB\n");
        }
    }
    let outcome = idcell_scenario::run(
        &scenario,
        trace_path.as_ref().map(|p| std::path::Path::new(p.as_str())),
    )?;

    if json_mode {
        println!("{}", outcome.to_json());
    } else {
        println!(
            "场景：{}（{} 台设备、{} 条链路，仿真 {:.1}s）",
            outcome.scenario,
            scenario.devices.len(),
            scenario.links.len(),
            outcome.now_ms as f64 / 1000.0
        );
        let passed = outcome.assertions.iter().filter(|a| a.passed).count();
        println!("断言：{}/{} 通过\n", passed, outcome.assertions.len());
        for a in &outcome.assertions {
            println!(
                "  [{}] {:<24} {}",
                if a.passed { "PASS" } else { "FAIL" },
                a.description,
                a.detail
            );
        }
        let m = &outcome.snapshot.metrics;
        println!(
            "\n指标：帧 {} 发 / {} 收，丢包 {}，重复 {}，CRC 错误 {}，平均时延 {:.2}ms",
            m.frames_tx,
            m.frames_rx,
            m.drops,
            m.duplicated,
            m.crc_errors,
            m.avg_latency_ms()
        );
        if let Some(t) = &trace_path {
            println!("trace 已写入 {t}");
        }
        println!("\n结果：{}", if outcome.passed { "通过" } else { "未通过" });
    }
    Ok(outcome.passed)
}

fn cmd_serve(args: &[String]) -> Result<bool, String> {
    let mut scenario_path: Option<String> = None;
    let mut port: u16 = 8787;
    let mut speed = 1.0f64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--port" => {
                i += 1;
                port = args
                    .get(i)
                    .ok_or("--port 缺少端口")?
                    .parse()
                    .map_err(|_| "端口必须是整数".to_string())?;
            }
            "--speed" => {
                i += 1;
                speed = args
                    .get(i)
                    .ok_or("--speed 缺少倍速")?
                    .parse()
                    .map_err(|_| "倍速必须是数字".to_string())?;
            }
            flag if flag.starts_with("--") => return Err(format!("未知参数 {flag}")),
            path => scenario_path = Some(path.to_string()),
        }
        i += 1;
    }
    let path = scenario_path.ok_or("缺少场景文件路径")?;
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("读取场景 {path} 失败：{e}"))?;
    let scenario = Scenario::parse(&text)?;
    // 画布/服务端同样先校验：物理上不成立的拓扑不允许启动。
    scenario.validate().check()?;
    server::serve(scenario, text, port, speed)?;
    Ok(true)
}
