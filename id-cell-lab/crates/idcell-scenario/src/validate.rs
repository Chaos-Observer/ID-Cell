//! 场景启动前校验与资源预算。
//!
//! 分两级：`Error` 表示物理上不可能或必然跑不通（拒绝启动），
//! `Warn` 表示超出设备档位预算（可以跑，但报告里标出）。
//! 预算全部按公式逐项相加，便于复核，也便于协议调整后自动跟着变。

use crate::model::{DeviceDef, Scenario};
use idcell_engine::link::is_bus_media;
use std::collections::{BTreeMap, BTreeSet};

/// 设备档位：决定帧长、描述符、缓存等预算上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// 单片机：Cortex-M0+/M3 级，256B 帧、2KB 描述符、无动态分配。
    Mcu,
    /// 网关：Linux 级，可代理发现与 trace。
    Gateway,
    /// 主机 / 仿真：不受预算限制。
    Host,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mcu" | "m0" | "m3" => Some(Profile::Mcu),
            "gateway" | "gw" => Some(Profile::Gateway),
            "host" | "pc" | "sim" => Some(Profile::Host),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Profile::Mcu => "mcu",
            Profile::Gateway => "gateway",
            Profile::Host => "host",
        }
    }

    pub fn limits(self) -> Limits {
        match self {
            Profile::Mcu => Limits {
                max_frame: 256,
                desc_bytes: 2048,
                hist_cap: 32,
                max_caps: 32,
            },
            Profile::Gateway => Limits {
                max_frame: 1024,
                desc_bytes: 8192,
                hist_cap: 240,
                max_caps: 256,
            },
            Profile::Host => Limits {
                max_frame: 1460,
                desc_bytes: 8192,
                hist_cap: 4096,
                max_caps: 256,
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_frame: usize,
    pub desc_bytes: usize,
    pub hist_cap: u32,
    pub max_caps: usize,
}

/// 本项目支持的最低串行波特率。更低的速率下帧传输时间会超过链路 ACK 超时，
/// 握手无法收敛，仿真结果不代表可部署配置，因此直接拒绝。
pub const MIN_BAUD: u32 = 115_200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Issue {
    pub severity: Severity,
    /// 设备名 / 链路名 / "场景"。
    pub scope: String,
    pub message: String,
}

/// 单台设备的资源估算（字节）。
#[derive(Debug, Clone)]
pub struct DeviceBudget {
    pub name: String,
    pub profile: Profile,
    pub ram_bytes: u32,
    pub flash_bytes: u32,
    /// 公共描述视图估算大小。
    pub desc_bytes: u32,
    pub caps: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ValidationReport {
    pub issues: Vec<Issue>,
    pub budgets: Vec<DeviceBudget>,
}

impl ValidationReport {
    pub fn errors(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Error)
            .count()
    }

    pub fn warns(&self) -> usize {
        self.issues
            .iter()
            .filter(|i| i.severity == Severity::Warn)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.issues.iter().any(|i| i.severity == Severity::Error)
    }

    pub fn max_ram_kb(&self) -> f64 {
        self.budgets
            .iter()
            .map(|b| b.ram_bytes as f64 / 1024.0)
            .fold(0.0, f64::max)
    }

    pub fn max_flash_kb(&self) -> f64 {
        self.budgets
            .iter()
            .map(|b| b.flash_bytes as f64 / 1024.0)
            .fold(0.0, f64::max)
    }

    /// 面向命令行 / HTTP 错误的可读文本；无问题时为空串。
    pub fn text(&self) -> String {
        let mut s = String::new();
        for i in &self.issues {
            let tag = match i.severity {
                Severity::Error => "错误",
                Severity::Warn => "警告",
            };
            s.push_str(&format!("[{tag}] {}：{}\n", i.scope, i.message));
        }
        s
    }

    /// 转成 Result：有 Error 时返回可读错误文本，供启动流程直接拒绝。
    pub fn check(&self) -> Result<(), String> {
        if self.has_errors() {
            Err(format!("场景校验未通过：\n{}", self.text()))
        } else {
            Ok(())
        }
    }

    pub fn to_json(&self) -> String {
        let mut s = String::from("{\"errors\":");
        s.push_str(&self.errors().to_string());
        s.push_str(",\"warns\":");
        s.push_str(&self.warns().to_string());
        s.push_str(",\"issues\":[");
        for (i, it) in self.issues.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"level\":\"{}\",\"scope\":\"{}\",\"message\":\"{}\"}}",
                if it.severity == Severity::Error {
                    "error"
                } else {
                    "warn"
                },
                idcell_engine::json_escape(&it.scope),
                idcell_engine::json_escape(&it.message)
            ));
        }
        s.push(']');
        s.push_str(",\"budgets\":[");
        for (i, b) in self.budgets.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"device\":\"{}\",\"profile\":\"{}\",\"ram_kb\":{:.1},\"flash_kb\":{:.1},\"desc_kb\":{:.1}}}",
                idcell_engine::json_escape(&b.name),
                b.profile.name(),
                b.ram_bytes as f64 / 1024.0,
                b.flash_bytes as f64 / 1024.0,
                b.desc_bytes as f64 / 1024.0
            ));
        }
        s.push_str("]}");
        s
    }
}

fn err(report: &mut ValidationReport, scope: &str, msg: String) {
    report.issues.push(Issue {
        severity: Severity::Error,
        scope: scope.to_string(),
        message: msg,
    });
}

fn warn(report: &mut ValidationReport, scope: &str, msg: String) {
    report.issues.push(Issue {
        severity: Severity::Warn,
        scope: scope.to_string(),
        message: msg,
    });
}

fn kb(n: usize) -> String {
    format!("{:.1}KB", n as f64 / 1024.0)
}

/// 公共描述视图的估算大小：每条能力 20B 固定开销 + 文本字段。
fn desc_estimate(d: &DeviceDef) -> usize {
    let mut total = 0usize;
    for c in &d.caps {
        let accept: usize = c.accept_units.iter().map(|u| u.len() + 1).sum();
        total += 20 + c.label.len() + c.unit.len() + accept + c.accept_types.len() * 2;
    }
    total
}

/// 资源估算：Flash = 固件底座 + 描述符与规则表；RAM = 会话/缓存/通信队列。
fn estimate(d: &DeviceDef, profile: Profile) -> DeviceBudget {
    let desc = desc_estimate(d);
    let flash = 12_288
        + desc
        + d.reqs.len() * 24
        + d.logic.len() * 48
        + d.alarms.len() * 16
        + d.actuators.len() * 24;
    let ram = 384
        + d.caps.len() * 40
        + d.reqs.len() * 56
        + d.sims.len() * 32
        + d.hist_cap as usize * 16
        + d.actuators.len() * 32
        + d.logic.len() * 24
        + 8 * profile.limits().max_frame;
    DeviceBudget {
        name: d.name.clone(),
        profile,
        ram_bytes: ram as u32,
        flash_bytes: flash as u32,
        desc_bytes: desc as u32,
        caps: d.caps.len(),
    }
}

/// 链路帧长上限：支持分段的介质按协议最大帧，否则按 MTU（0 表示不限）。
fn frame_limit(segment: bool, mtu: u16) -> usize {
    if segment {
        idcell_core::consts::MAX_FRAME
    } else if mtu > 0 {
        mtu as usize
    } else {
        usize::MAX
    }
}

/// 执行全部校验，返回问题清单与各设备预算。
pub fn validate(sc: &Scenario) -> ValidationReport {
    let mut report = ValidationReport::default();

    // 1) 设备名唯一，链路端点必须存在。
    let mut names: BTreeMap<&str, usize> = BTreeMap::new();
    for d in &sc.devices {
        if names.insert(d.name.as_str(), 1).is_some() {
            err(&mut report, "场景", format!("设备名 {} 重复", d.name));
        }
    }
    for device in &sc.devices {
        for rule in &device.logic {
            if rule.kind.eq_ignore_ascii_case("dew_point") {
                use idcell_core::{kind, qty};
                let scope = format!("{}/{}", device.name, rule.name);
                let [temp, rh] = rule.sources.as_slice() else {
                    err(&mut report, &scope, "露点需要温度和相对湿度两个输入".into());
                    continue;
                };
                let input = |index, qty, unit: &str, purpose: &str| {
                    let mut reqs = device.reqs.iter().filter(|r| r.index == Some(index));
                    let req = reqs.next()?;
                    if reqs.next().is_some() || req.kind != kind::STATE || req.qty != qty
                        || req.unit != unit || req.purpose.as_deref() != Some(purpose) { return None; }
                    req.measured_object.as_deref()
                };
                let object = input(temp.0, qty::TEMPERATURE, "Cel", "air_temperature");
                if temp.0 == rh.0 || object.is_none() || object != input(rh.0, qty::RATIO, "%", "relative_humidity") {
                    err(&mut report, &scope, "露点输入须依次为同一测量对象的 air_temperature 温度 Cel 和 relative_humidity 比值 %".into());
                }
                let valid = device.caps.iter().any(|c| (c.index, c.sub) == rule.output
                    && c.kind == kind::STATE && c.qty == qty::TEMPERATURE && c.unit == "Cel"
                    && c.dir == 1 && c.trigger == 0 && c.provenance == 2
                    && c.purpose.as_deref() == Some("dew_point")
                    && c.measured_object.as_deref() == object && !rule.sources.contains(&rule.output));
                if !valid || !rule.target.is_empty() || rule.min_interval_ms != 0 || rule.on_delay_ms != 0
                    || device.sims.iter().any(|s| (s.index, s.sub) == rule.output)
                    || device.actuators.iter().any(|a| (a.index, a.sub) == rule.output)
                    || device.logic.iter().filter(|r| r.output == rule.output && r.target.is_empty()).count() != 1 {
                    err(&mut report, &scope, "露点输出须为独立的本地只读周期温度点 Cel，purpose=dew_point，prov=2，立即更新".into());
                }
            }
            if let Some(object) = &rule.source_object {
                let count = sc.object_sources(device, rule).len();
                let minimum = if rule.recover_ms > 0 || rule.max_return_delta.is_some() { 2 } else { 1 };
                if count < minimum || !rule.source_peers.is_empty() {
                    err(&mut report, &device.name, format!(
                        "规则 {} 的 source_object {object} 需要唯一的同点对象需求和至少 {minimum} 个匹配来源，不能同时指定 source_peers", rule.name
                    ));
                }
            }
            if rule.source_peers.is_empty() {
                continue;
            }
            let scope = format!("{}/{}", device.name, rule.name);
            let [point] = rule.sources.as_slice() else {
                err(&mut report, &scope, "来源优先级仅用于单输入规则".into());
                continue;
            };
            let mut expected = None;
            for name in &rule.source_peers {
                let Some(source) = sc.devices.iter().find(|d| &d.name == name) else {
                    err(&mut report, &scope, format!("来源设备 {name} 不存在"));
                    continue;
                };
                let Some(cap) = source.caps.iter().find(|c| (c.index, c.sub) == *point) else {
                    err(&mut report, &scope, format!("{name} 缺少点 {}/{}", point.0, point.1));
                    continue;
                };
                if name == &device.name || cap.dir & 1 == 0 {
                    err(&mut report, &scope, format!("{name} 必须是可读的远端来源"));
                }
                let signature = (cap.qty, &cap.unit, &cap.measured_object, &cap.purpose);
                if expected.is_some_and(|s| s != signature) {
                    err(&mut report, &scope, "候选来源的量种、单位、测量对象和用途必须相同".into());
                }
                expected = Some(signature);
            }
        }
    }
    // 安装关系通过 DID 和点地址定位，禁止同一地址指向两个物理来源。
    if sc.devices.iter().any(|d| d.reqs.iter().any(|r| r.measured_object.is_some())
        || d.logic.iter().any(|r| !r.source_peers.is_empty()))
    {
        let mut dids = std::collections::BTreeSet::new();
        for (i, d) in sc.devices.iter().enumerate() {
            if !dids.insert(d.resolved_did(i)) {
                err(&mut report, &d.name, "测量对象匹配需要唯一的设备 DID".into());
            }
        }
    }
    // 默认链路同样受波特率下限约束（未显式连线的设备对会走它）。
    if sc.default_link.baud > 0 && sc.default_link.baud < MIN_BAUD {
        err(
            &mut report,
            "默认链路",
            format!(
                "波特率 {} 低于项目下限 {}",
                sc.default_link.baud, MIN_BAUD
            ),
        );
    }
    for l in &sc.links {
        for side in [&l.a, &l.b] {
            if !names.contains_key(side.as_str()) {
                err(
                    &mut report,
                    "链路",
                    format!("{}→{} 引用了不存在的设备 {}", l.a, l.b, side),
                );
            }
        }
        if l.a == l.b {
            err(&mut report, "链路", format!("{} 自连，无意义", l.a));
        }
        // 串行/CAN 链路声明了物理速率时不得低于项目下限。
        if l.spec.baud > 0 && l.spec.baud < MIN_BAUD {
            let scope = format!("链路 {}→{}", l.a, l.b);
            err(
                &mut report,
                &scope,
                format!(
                    "波特率 {} 低于项目下限 {}：帧传输时间会超过链路 ACK 超时，握手无法收敛",
                    l.spec.baud, MIN_BAUD
                ),
            );
        }
    }

    // 2) 拓扑必须有承载者。
    topology_checks(sc, &mut report);

    // 3) 共享总线：轮询必须有主站；CAN 多主必须分段。
    bus_checks(sc, &mut report);

    // 4) 每台设备按档位做预算检查。
    for d in &sc.devices {
        let profile = d.profile.unwrap_or(sc.profile);
        let b = estimate(d, profile);
        let limits = profile.limits();
        let scope = format!("{}/{}", d.name, profile.name());

        // FR-074 以完整点地址判重，与是否采用对象选源无关。
        let mut points = std::collections::BTreeSet::new();
        for c in &d.caps {
            if !points.insert((c.index, c.sub)) {
                err(&mut report, &scope, format!("能力点 {}/{} 重复", c.index, c.sub));
            }
            if c.target_timeout_ms.is_some() {
                let point = format!("点 {}/{}", c.index, c.sub);
                if c.dir & 2 == 0 || !matches!(c.fail_action, 1 | 2) {
                    err(&mut report, &scope, format!("{point} 配置目标超时时必须可写且指定回落动作"));
                }
                if !c.range.0.is_finite() || !c.range.1.is_finite() || c.range.0 > c.range.1
                    || (c.fail_action == 2 && !(c.range.0..=c.range.1).contains(&0.0))
                {
                    err(&mut report, &scope, format!("{point} 回落值超出量程或量程无效"));
                }
            }
            if (0xFE00..=0xFEFF).contains(&c.index) {
                err(
                    &mut report,
                    &scope,
                    format!(
                        "能力点索引 0x{:04X} 落在协议保留区 0xFE00–0xFEFF",
                        c.index
                    ),
                );
            }
        }
        if b.caps > limits.max_caps {
            warn(
                &mut report,
                &scope,
                format!("能力点 {} 个，超出档位上限 {}", b.caps, limits.max_caps),
            );
        }
        if b.desc_bytes as usize > limits.desc_bytes {
            warn(
                &mut report,
                &scope,
                format!(
                    "描述符约 {}，超出档位预算 {}",
                    kb(b.desc_bytes as usize),
                    kb(limits.desc_bytes)
                ),
            );
        }
        if d.hist_cap > limits.hist_cap {
            warn(
                &mut report,
                &scope,
                format!(
                    "历史缓存 {} 点，超出档位上限 {}",
                    d.hist_cap, limits.hist_cap
                ),
            );
        }
        // 只有 mcu 档才因链路帧长受限；网关与主机按协议最大帧即可。
        if profile == Profile::Mcu {
            for l in &sc.links {
                let other = if l.a == d.name {
                    &l.b
                } else if l.b == d.name {
                    &l.a
                } else {
                    continue;
                };
                let limit = frame_limit(l.spec.segment, l.spec.mtu);
                if limit > limits.max_frame {
                    warn(
                        &mut report,
                        &scope,
                        format!(
                            "链路 {} 允许 {} 字节帧，超出单片机档位 {} 字节",
                            other, limit, limits.max_frame
                        ),
                    );
                }
            }
        }
        if d.bus_priority > 63 {
            warn(
                &mut report,
                &format!("{}/总线", d.name),
                format!(
                    "发送优先级 {} 超出 CAN 11 位仲裁常用范围（0~63）",
                    d.bus_priority
                ),
            );
        }
        report.budgets.push(b);
    }

    report
}

fn topology_checks(sc: &Scenario, report: &mut ValidationReport) {
    let mut degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut star_links = 0usize;
    let mut switched_links = 0usize;
    let mut mesh_devices: BTreeSet<&str> = BTreeSet::new();
    let mut mesh_links = 0usize;

    for l in &sc.links {
        let topo = l.spec.topology.as_str();
        match topo {
            "star_host_proxy" => {
                star_links += 1;
                *degree.entry(l.a.as_str()).or_insert(0) += 1;
                *degree.entry(l.b.as_str()).or_insert(0) += 1;
            }
            "switched" => {
                switched_links += 1;
                *degree.entry(l.a.as_str()).or_insert(0) += 1;
                *degree.entry(l.b.as_str()).or_insert(0) += 1;
            }
            "mesh" => {
                mesh_links += 1;
                mesh_devices.insert(l.a.as_str());
                mesh_devices.insert(l.b.as_str());
            }
            _ => {}
        }
    }

    let has_hub = degree.values().any(|d| *d >= 2);
    if star_links >= 2 && !has_hub {
        err(
            report,
            "场景",
            "星型拓扑没有任何设备连接两台以上，缺少中心节点".into(),
        );
    }
    if switched_links >= 2 && !has_hub {
        err(
            report,
            "场景",
            "交换式拓扑没有任何设备连接两台以上，缺少交换机".into(),
        );
    }
    if mesh_links >= 1 && mesh_devices.len() >= 3 {
        let has_relay = sc
            .devices
            .iter()
            .any(|d| d.relay && mesh_devices.contains(d.name.as_str()));
        if !has_relay {
            err(
                report,
                "场景",
                "网格拓扑存在三台以上设备，但没有 relay 设备承担中继".into(),
            );
        }
    }
}

fn bus_checks(sc: &Scenario, report: &mut ValidationReport) {
    // 设备名 → 下标，用于按总线域归组。
    let index: BTreeMap<&str, usize> = sc
        .devices
        .iter()
        .enumerate()
        .map(|(i, d)| (d.name.as_str(), i))
        .collect();
    let mut uf = UnionFind::new(sc.devices.len());
    let mut poll_domains: BTreeSet<usize> = BTreeSet::new();

    for l in &sc.links {
        if !is_bus_media(&l.spec.media) {
            continue;
        }
        if let (Some(&a), Some(&b)) = (index.get(l.a.as_str()), index.get(l.b.as_str())) {
            uf.union(a, b);
            if l.spec.poll_ms > 0 {
                // 先记录端点，等所有链路合并完再求根。
                poll_domains.insert(a);
            }
        }
        if l.spec.media == "can" && l.spec.topology == "multi_master" && !l.spec.segment {
            err(
                report,
                "链路",
                format!(
                    "{}→{} 是多主 CAN，但未启用 segment（协议帧超过 8 字节会被丢弃）",
                    l.a, l.b
                ),
            );
        }
    }

    // 每个启用轮询的总线域都必须有主站。
    let mut checked: BTreeSet<usize> = BTreeSet::new();
    for start in poll_domains {
        let root = uf.find(start);
        if !checked.insert(root) {
            continue;
        }
        let has_master = sc.devices.iter().enumerate().any(|(i, d)| {
            d.bus_master && uf.find(i) == root
        });
        if !has_master {
            let members: Vec<String> = sc
                .devices
                .iter()
                .enumerate()
                .filter(|(i, _)| uf.find(*i) == root)
                .map(|(_, d)| d.name.clone())
                .collect();
            err(
                report,
                "场景",
                format!(
                    "总线 {} 启用了主从轮询（poll_ms>0），但没有 bus_master 设备",
                    members.join("/")
                ),
            );
        }
    }
}

/// 最小并查集（按设备下标）。
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        UnionFind {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, x: usize) -> usize {
        if self.parent[x] != x {
            let root = self.find(self.parent[x]);
            self.parent[x] = root;
        }
        self.parent[x]
    }

    fn union(&mut self, a: usize, b: usize) {
        let (ra, rb) = (self.find(a), self.find(b));
        if ra != rb {
            self.parent[rb] = ra;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Scenario {
        Scenario::parse(text).expect("场景应可解析")
    }

    #[test]
    fn mesh_without_relay_is_rejected() {
        let sc = parse(
            r#"{"name":"m","devices":[
                {"name":"a"},{"name":"b"},{"name":"c"}],
              "links":[
                {"a":"a","b":"b","media":"ethernet","topology":"mesh"},
                {"a":"b","b":"c","media":"ethernet","topology":"mesh"}]}"#,
        );
        let r = validate(&sc);
        assert!(r.has_errors(), "网格无中继应报错：{}", r.text());
    }

    #[test]
    fn star_without_hub_is_rejected() {
        // 两条互不相连的星型链路：没有任何设备能承担中心转发。
        let sc = parse(
            r#"{"name":"s","devices":[{"name":"a"},{"name":"b"},{"name":"c"},{"name":"d"}],
              "links":[
                {"a":"a","b":"b","media":"wifi","topology":"star_host_proxy"},
                {"a":"c","b":"d","media":"wifi","topology":"star_host_proxy"}]}"#,
        );
        let r = validate(&sc);
        assert!(r.has_errors(), "星型无中心应报错：{}", r.text());
    }

    #[test]
    fn poll_without_master_is_rejected() {
        let sc = parse(
            r#"{"name":"p","devices":[{"name":"a"},{"name":"b"}],
              "links":[{"a":"a","b":"b","media":"rs485","topology":"multi_drop","poll_ms":100}]}"#,
        );
        let r = validate(&sc);
        assert!(r.has_errors(), "轮询无主站应报错：{}", r.text());
    }

    #[test]
    fn can_multi_master_requires_segment() {
        let sc = parse(
            r#"{"name":"c","devices":[{"name":"a"},{"name":"b"}],
              "links":[{"a":"a","b":"b","media":"can","topology":"multi_master","segment":false}]}"#,
        );
        let r = validate(&sc);
        assert!(r.has_errors(), "CAN 未分段应报错：{}", r.text());
    }

    #[test]
    fn mcu_profile_warns_on_oversize() {
        let mut caps = String::new();
        for i in 0..40 {
            if i > 0 {
                caps.push(',');
            }
            caps.push_str(&format!(
                r#"{{"index":{},"label":"point-{}"}}"#,
                i + 1,
                i
            ));
        }
        let text = format!(
            r#"{{"name":"m","profile":"mcu","devices":[
                {{"name":"a","caps":[{}]}},{{"name":"b"}}],
              "links":[{{"a":"a","b":"b","media":"ethernet","topology":"p2p"}}]}}"#,
            caps
        );
        let sc = parse(&text);
        let r = validate(&sc);
        assert!(!r.has_errors(), "预算超限只应警告：{}", r.text());
        assert!(r.warns() >= 1, "应给出预算警告");
        assert!(r.max_ram_kb() > 0.0);
    }

    #[test]
    fn low_baud_is_rejected() {
        let sc = parse(
            r#"{"name":"b","devices":[{"name":"a"},{"name":"b"}],
              "links":[{"a":"a","b":"b","media":"rs485","topology":"multi_drop","baud":9600}]}"#,
        );
        let r = validate(&sc);
        assert!(r.has_errors(), "低于 115200 应拒绝：{}", r.text());
    }

    #[test]
    fn budget_is_monotonic_with_history() {
        let a = parse(r#"{"name":"x","devices":[{"name":"d","hist_cap":10}]}"#);
        let b = parse(r#"{"name":"x","devices":[{"name":"d","hist_cap":100}]}"#);
        let ra = validate(&a);
        let rb = validate(&b);
        assert!(rb.budgets[0].ram_bytes > ra.budgets[0].ram_bytes);
    }
}
