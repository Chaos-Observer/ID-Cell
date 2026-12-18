//! 场景模型与 JSON 映射。

use crate::json::{parse, Json};
use crate::validate::{validate, Profile, ValidationReport};
use idcell_core::{consts::qty, Did};
use idcell_engine::{
    AlarmDef, DeviceSpec, LinkConfig, LogicKind, LogicRule, PointSim, RunMode, World, WorldConfig,
};
use std::collections::BTreeMap;

/// JSON 和引擎共用链路字段与默认值，保留原有公开名称。
pub type LinkSpec = LinkConfig;

fn link_integer(v: &Json, key: &str, fallback: u32, max: u32) -> Result<u32, String> {
    let Some(raw) = v.get(key) else { return Ok(fallback) };
    raw.as_f64()
        .filter(|n| n.fract() == 0.0 && (0.0..=f64::from(max)).contains(n))
        .map(|n| n as u32)
        .ok_or_else(|| format!("链路参数 {key} 必须是 0 到 {max} 的整数"))
}

fn link_flag(v: &Json, key: &str, fallback: bool) -> Result<bool, String> {
    match v.get(key) {
        None => Ok(fallback),
        Some(Json::Bool(b)) => Ok(*b),
        Some(Json::Number(0.0)) => Ok(false),
        Some(Json::Number(1.0)) => Ok(true),
        _ => Err(format!("链路参数 {key} 必须是布尔值或 0、1")),
    }
}

/// 先取介质预设，再应用显式参数。物理速率与协议协商周期相互独立。
fn parse_link(v: &Json) -> Result<LinkConfig, String> {
    if !matches!(v, Json::Object(_)) {
        return Err("链路配置必须是对象".into());
    }
    let media = match v.get("media") {
        None => "loopback",
        Some(raw) => raw.as_str().ok_or("media 必须是介质名称")?,
    };
    if idcell_engine::media_spec(media).is_none() {
        return Err(format!("未知介质 {media}，自定义链路请使用 custom 并填写链路参数"));
    }
    let mut cfg = LinkConfig::media_preset(media);
    if let Some(raw) = v.get("topology") {
        let topology = raw.as_str().ok_or("topology 必须是拓扑名称")?;
        if !matches!(topology, "p2p" | "multi_drop" | "multi_master" | "star_host_proxy" | "switched" | "mesh") {
            return Err(format!("未知拓扑 {topology}"));
        }
        cfg.topology = topology.into();
    }
    let number = |key, default| link_integer(v, key, default, u32::MAX);
    cfg.baud = number("baud", cfg.baud)?;
    let serial_rate = match media {
        "uart" | "rs485" if cfg.baud > 0 => Some(((cfg.baud as f64 * 0.8 / 1000.0).round() as u32).max(1)),
        "can" if cfg.baud > 0 => Some((cfg.baud / 1000).max(1)),
        _ => None,
    };
    cfg.uplink_kbps = number("uplink_kbps", serial_rate.unwrap_or(cfg.uplink_kbps))?;
    cfg.downlink_kbps = number("downlink_kbps", serial_rate.unwrap_or(cfg.downlink_kbps))?;
    cfg.delay_ms = number("delay_ms", cfg.delay_ms)?;
    cfg.jitter_ms = number("jitter_ms", cfg.jitter_ms)?;
    cfg.t_link_min_ms = number("t_link_min_ms", cfg.t_link_min_ms)?;
    cfg.poll_ms = number("poll_ms", cfg.poll_ms)?;
    cfg.turnaround_ms = number("turnaround_ms", cfg.turnaround_ms)?;
    cfg.inter_frame_ms = number("inter_frame_ms", cfg.inter_frame_ms)?;
    cfg.mtu = link_integer(v, "mtu", cfg.mtu.into(), u16::MAX.into())? as u16;
    cfg.loss_ppm = link_integer(v, "loss_ppm", cfg.loss_ppm, 1_000_000)?;
    cfg.dup_ppm = link_integer(v, "dup_ppm", cfg.dup_ppm, 1_000_000)?;
    cfg.reorder_ppm = link_integer(v, "reorder_ppm", cfg.reorder_ppm, 1_000_000)?;
    cfg.host_proxy = link_flag(v, "host_proxy", cfg.host_proxy)?;
    cfg.segment = link_flag(v, "segment", cfg.segment)?;
    cfg.echo = link_flag(v, "echo", cfg.echo)?;
    Ok(cfg)
}

#[derive(Debug, Clone)]
pub struct LinkDef {
    pub a: String,
    pub b: String,
    pub spec: LinkSpec,
}

#[derive(Debug, Clone)]
pub struct CapDef {
    pub index: u16,
    pub sub: u8,
    pub label: String,
    /// 安装配置中的测量对象标识，区分同量种同点号的不同来源。
    pub measured_object: Option<String>,
    /// 能力/需求的稳定业务用途标识（协议字段）。
    pub purpose: Option<String>,
    pub qty: u8,
    pub unit: String,
    pub accept_units: Vec<String>,
    pub dtype: u8,
    pub scale_exp: u8,
    pub accept_types: Vec<(u8, u8)>,
    pub range: (f64, f64),
    pub perm: u8,
    pub dir: u8,
    pub kind: u8,
    pub t_prod_ms: u32,
    pub stale_ms: u32,
    pub load_cap: u32,
    pub trigger: u8,
    pub provenance: u8,
    pub conv_class: u8,
    /// 保持语义：0=立即 1=稳定保持(稳定满 T_pub 才发布) 2=按需(仅 READ/QUERY)。
    pub hold_semantics: u8,
    pub precision: f64,
    pub frame_ref: String,
    pub invertible: bool,
    pub fail_action: u8,
    pub target_timeout_ms: Option<u32>,
    /// 依赖的能力点索引：被依赖点失效时本点必须降级（FR-010）。
    pub deps: Vec<u16>,
}

#[derive(Debug, Clone, Default)]
pub struct ReqDef {
    pub label: String,
    /// 安装配置中的测量对象标识，区分同量种同点号的不同来源。
    pub measured_object: Option<String>,
    /// 能力/需求的稳定业务用途标识（协议字段）。
    pub purpose: Option<String>,
    pub qty: u8,
    pub unit: String,
    pub accept_units: Vec<String>,
    pub accept_types: Vec<(u8, u8)>,
    pub perm: u8,
    pub index: Option<u16>,
    pub want_ms: u32,
    pub stale_ms: u32,
    pub range: (f64, f64),
    pub kind: u8,
}

#[derive(Debug, Clone)]
pub struct SimDef {
    pub index: u16,
    pub sub: u8,
    pub base: f64,
    pub amplitude: f64,
    pub period_ms: u64,
    pub noise: f64,
    pub phase: f64,
}

/// 应用层行为：阈值联动或聚合计算，可写本地能力点或直接控制远端执行器。
#[derive(Debug, Clone)]
pub struct LogicDef {
    pub name: String,
    /// "threshold" | "aggregate"
    pub kind: String,
    pub sources: Vec<(u16, u8)>,
    pub source_peers: Vec<String>,
    pub source_object: Option<String>,
    pub input_range: Option<(f64, f64)>,
    pub recover_ms: u64,
    /// 备用仍然可用时，允许回切的最大输入偏差。
    pub max_return_delta: Option<f64>,
    /// 连续量输出每秒允许变化的最大绝对值。
    pub max_output_rate: Option<f64>,
    pub op: String,
    pub threshold: f64,
    pub threshold2: f64,
    pub on_value: f64,
    pub off_value: f64,
    /// "avg" | "sum" | "min" | "max" | "count"
    pub agg: String,
    pub target: String,
    pub output: (u16, u8),
    pub min_interval_ms: u64,
    /// 阈值死区。
    pub deadband: f64,
    /// 条件确认延时（ms）。
    pub on_delay_ms: u64,
}

impl LogicDef {
    fn to_rule(&self) -> LogicRule {
        LogicRule {
            name: self.name.clone(),
            kind: if self.kind.eq_ignore_ascii_case("dew_point") {
                LogicKind::DewPoint
            } else if self.kind.eq_ignore_ascii_case("aggregate") {
                LogicKind::Aggregate
            } else if self.kind.eq_ignore_ascii_case("rate") {
                LogicKind::Rate
            } else if self.kind.eq_ignore_ascii_case("integral") {
                LogicKind::Integral
            } else {
                LogicKind::Threshold
            },
            sources: self.sources.clone(),
            source_peers: Vec::new(),
            input_range: self.input_range,
            recover_ms: self.recover_ms,
            max_return_delta: self.max_return_delta,
            max_output_rate: self.max_output_rate,
            op: match self.op.trim() {
                ">" => 1,
                ">=" => 2,
                "<" => 3,
                "<=" => 4,
                "==" | "=" => 5,
                "between" => 6,
                _ => 2,
            },
            threshold: self.threshold,
            threshold2: self.threshold2,
            on_value: self.on_value,
            off_value: self.off_value,
            agg: match self.agg.as_str() {
                "sum" => 2,
                "min" => 3,
                "max" => 4,
                "count" => 5,
                _ => 1,
            },
            target: self.target.clone(),
            output: self.output,
            min_interval_ms: self.min_interval_ms,
            deadband: self.deadband,
            on_delay_ms: self.on_delay_ms,
        }
    }
}

fn parse_point(text: &str) -> Option<(u16, u8)> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    let (a, b) = t
        .split_once('.')
        .or_else(|| t.split_once('/'))
        .unwrap_or((t, "0"));
    Some((a.parse().ok()?, b.parse().ok()?))
}

fn parse_output(v: &Json) -> (u16, u8) {
    if let Some(s) = v.str_field("output").and_then(|s| parse_point(&s)) {
        return s;
    }
    if let Some(arr) = v.array_field("output") {
        if arr.len() >= 2 {
            return (
                arr[0].as_u64().unwrap_or(1) as u16,
                arr[1].as_u64().unwrap_or(0) as u8,
            );
        }
    }
    (1, 0)
}

fn parse_logic(v: &Json) -> Result<LogicDef, String> {
    let mut sources = Vec::new();
    if let Some(s) = v.str_field("input").and_then(|s| parse_point(&s)) {
        sources.push(s);
    }
    if let Some(items) = v.array_field("sources") {
        for it in items {
            if let Some(s) = it.as_str().and_then(parse_point) {
                sources.push(s);
            } else if let Some(arr) = it.as_array() {
                if arr.len() >= 2 {
                    sources.push((
                        arr[0].as_u64().unwrap_or(1) as u16,
                        arr[1].as_u64().unwrap_or(0) as u8,
                    ));
                }
            }
        }
    }
    let mut source_peers = Vec::new();
    if let Some(raw) = v.get("source_peers") {
        let items = raw.as_array().ok_or("source_peers 应为按优先级排列的设备名数组")?;
        for item in items {
            let name = item.as_str().unwrap_or("").trim();
            if name.is_empty() || source_peers.iter().any(|n| n == name) {
                return Err("source_peers 中设备名不能为空或重复".into());
            }
            source_peers.push(name.to_owned());
        }
        if source_peers.is_empty() || sources.len() != 1 {
            return Err("指定 source_peers 时需要一个输入点和至少一个来源".into());
        }
    }
    let source_object = v.get("source_object").map(|raw| {
        raw.as_str().map(str::trim).filter(|s| !s.is_empty())
            .map(str::to_owned).ok_or("source_object 需要非空对象名")
    }).transpose()?;
    if source_object.is_some() && (sources.len() != 1 || !source_peers.is_empty()) {
        return Err("source_object 需要单输入，不能同时指定 source_peers".into());
    }
    let ranked = source_object.is_some() || !source_peers.is_empty();
    let input_range = v.get("input_range").map(|raw| {
        let bounds = raw.as_array().filter(|a| a.len() == 2).ok_or("input_range 需要上下限")?;
        let lo = bounds[0].as_f64().ok_or("input_range 下限必须是数值")?;
        let hi = bounds[1].as_f64().ok_or("input_range 上限必须是数值")?;
        if !ranked || !lo.is_finite() || !hi.is_finite() || lo >= hi {
            return Err("input_range 需要选源规则和递增有限区间");
        }
        Ok((lo, hi))
    }).transpose()?;
    let recover_ms = match v.get("recover_ms") {
        None => 0,
        Some(raw) => raw.as_f64()
            .filter(|n| n.fract() == 0.0 && (0.0..=u32::MAX as f64).contains(n))
            .ok_or("recover_ms 必须为非负整数毫秒")? as u64,
    };
    if source_object.is_none() && recover_ms > 0 && source_peers.len() < 2 {
        return Err("recover_ms 需要至少两个候选来源".into());
    }
    let limit = |key: &str, allow_zero: bool| -> Result<Option<f64>, String> {
        let Some(raw) = v.get(key) else {
            return Ok(None);
        };
        let Some(n) = raw.as_f64().filter(|n| n.is_finite() && *n >= 0.0) else {
            return Err(format!("{key} 必须是非负有限数"));
        };
        if !allow_zero && n == 0.0 {
            return Err(format!("{key} 必须大于 0"));
        }
        Ok(Some(n))
    };
    let max_return_delta = limit("max_return_delta", true)?;
    let max_output_rate = limit("max_output_rate", false)?;
    if source_object.is_none() && max_return_delta.is_some() && source_peers.len() < 2 {
        return Err("max_return_delta 需要至少两个候选来源".into());
    }
    if max_output_rate.is_some() {
        let kind = v.str_field("kind").unwrap_or_default();
        let agg = v.str_field("agg").unwrap_or_else(|| "avg".into());
        if !ranked || !kind.eq_ignore_ascii_case("aggregate") || agg != "avg" {
            return Err("max_output_rate 仅适用于指定来源的单点平均值规则".into());
        }
    }
    Ok(LogicDef {
        source_object,
        input_range,
        max_return_delta,
        max_output_rate,
        source_peers,
        recover_ms,
        name: v.str_field("name").unwrap_or_else(|| "rule".into()),
        kind: v
            .str_field("kind")
            .unwrap_or_else(|| "threshold".into()),
        sources,
        op: v.str_field("op").unwrap_or_else(|| ">=".into()),
        threshold: v
            .f64_field("threshold")
            .or_else(|| v.f64_field("value"))
            .unwrap_or(0.0),
        threshold2: v.f64_field("threshold2").unwrap_or(0.0),
        on_value: v
            .f64_field("on")
            .or_else(|| v.f64_field("write_value"))
            .unwrap_or(1.0),
        off_value: v.f64_field("off").unwrap_or(0.0),
        agg: v.str_field("agg").unwrap_or_else(|| "avg".into()),
        target: v.str_field("target").unwrap_or_default(),
        output: parse_output(v),
        min_interval_ms: v.u64_field("min_interval_ms").unwrap_or(0),
        deadband: v.f64_field("deadband").unwrap_or(0.0),
        on_delay_ms: v.u64_field("on_delay_ms").unwrap_or(0),
    })
}

/// 执行器物理模型：写入后按行程时间或速率到位。
#[derive(Debug, Clone)]
pub struct ActDef {
    pub index: u16,
    pub sub: u8,
    pub travel_ms: u32,
    pub rate: f64,
    pub min_on_ms: u64,
    pub min_off_ms: u64,
    pub initial: Option<f64>,
}

/// 点位报警：高高/高/低/低低阈值与死区、确认延时。
#[derive(Debug, Clone)]
pub struct AlarmSpec {
    pub index: u16,
    pub sub: u8,
    pub hh: f64,
    pub h: f64,
    pub l: f64,
    pub ll: f64,
    pub deadband: f64,
    pub delay_ms: u64,
    /// 高报警持续该时长后升级为高高报警（0 表示不升级）。
    pub escalate_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DeviceDef {
    pub name: String,
    pub did: String,
    pub key: Option<String>,
    pub group: u16,
    pub start_ms: u64,
    /// 启动自检时长（ms）。
    pub boot_ms: u32,
    pub link_min_ms: u32,
    /// 链路画像声明的单帧字节上限；0 表示未声明（FR-090）。
    pub link_mtu: u16,
    pub mode: RunMode,
    pub preempt: bool,
    /// 允许作为网关中继其它设备的帧。
    pub relay: bool,
    /// 协议档：0=STD，1=RT。
    pub prof: u8,
    /// 是否为共享总线的主站（RS-485/Modbus 轮询发起方）。
    pub bus_master: bool,
    /// 共享总线发送优先级（0 最高，默认 16）。
    pub bus_priority: u8,
    /// 声明 time-probe profile：提供只读时钟服务点 0xFE00。
    pub time_probe: bool,
    /// 时钟计数节拍（ns），默认 1 ms。
    pub clock_tick_ns: u32,
    pub caps: Vec<CapDef>,
    pub reqs: Vec<ReqDef>,
    pub sims: Vec<SimDef>,
    pub logic: Vec<LogicDef>,
    pub actuators: Vec<ActDef>,
    pub alarms: Vec<AlarmSpec>,
    /// 点位历史缓存深度（0 关闭）。
    pub hist_cap: u32,
    /// 设备档位（mcu/gateway/host）；None 表示跟随场景默认档。
    pub profile: Option<Profile>,
}

impl DeviceDef {
    pub(crate) fn resolved_did(&self, index: usize) -> Did {
        Did::from_hex(&self.did).unwrap_or_else(|| Did::from_u64(index as u64 + 1))
    }

    pub fn to_spec(&self, index: usize, default_key: &[u8]) -> DeviceSpec {
        let did = self.resolved_did(index);
        let mut spec = DeviceSpec::new(&self.name, did);
        spec.group = self.group;
        spec.start_ms = self.start_ms;
        spec.boot_ms = self.boot_ms;
        spec.hist_cap = self.hist_cap;
        spec.link_min_ms = self.link_min_ms;
        spec.link_mtu = self.link_mtu;
        spec.preempt = self.preempt;
        spec.relay = self.relay;
        spec.prof = self.prof;
        spec.bus_master = self.bus_master;
        spec.bus_priority = self.bus_priority;
        spec.time_probe = self.time_probe;
        spec.clock_tick_ns = self.clock_tick_ns;
        spec.key = self
            .key
            .as_ref()
            .map(|k| k.as_bytes().to_vec())
            .unwrap_or_else(|| default_key.to_vec());
        for c in &self.caps {
            if let Some(timeout) = c.target_timeout_ms {
                spec.target_timeouts.insert((c.index, c.sub), timeout);
            }
            spec.caps.push(c.to_capability());
        }
        for (slot, r) in self.reqs.iter().enumerate() {
            if let Some(object) = &r.measured_object {
                spec.required_objects.insert(slot, object.clone());
            }
            spec.reqs.push(r.to_requirement());
        }
        let mut sims: BTreeMap<(u16, u8), PointSim> = BTreeMap::new();
        for (i, s) in self.sims.iter().enumerate() {
            sims.insert(
                (s.index, s.sub),
                PointSim {
                    base: s.base,
                    amplitude: s.amplitude,
                    period_ms: s.period_ms,
                    noise: s.noise,
                    phase: if s.phase != 0.0 {
                        s.phase
                    } else {
                        i as f64 * 0.7
                    },
                    seed: (index as u64 + 1) * 977 + s.index as u64 * 31 + s.sub as u64,
                },
            );
        }
        spec.sims = sims;
        for l in &self.logic {
            spec.rules.push(l.to_rule());
        }
        for a in &self.actuators {
            spec.actuators.insert(
                (a.index, a.sub),
                idcell_engine::Actuator {
                    travel_ms: a.travel_ms,
                    rate: a.rate,
                    min_on_ms: a.min_on_ms,
                    min_off_ms: a.min_off_ms,
                    initial: a.initial,
                },
            );
        }
        for a in &self.alarms {
            spec.alarms.push(AlarmDef {
                index: a.index,
                sub: a.sub,
                hh: a.hh,
                h: a.h,
                l: a.l,
                ll: a.ll,
                deadband: a.deadband,
                delay_ms: a.delay_ms,
                escalate_ms: a.escalate_ms,
            });
        }
        spec
    }
}

impl CapDef {
    fn to_capability(&self) -> idcell_core::Capability {
        let mut c = idcell_core::Capability::default();
        c.index = self.index;
        c.sub = self.sub;
        c.label = self.label.clone();
        c.purpose = self.purpose.clone();
        c.kind = self.kind;
        c.dir = self.dir;
        c.deps = self.deps.clone();
        c.perm = self.perm;
        c.qty = self.qty;
        c.unit = self.unit.clone();
        c.accept_units = self.accept_units.clone();
        c.conv_class = self.conv_class;
        c.dtype = self.dtype;
        c.scale_exp = self.scale_exp;
        c.accept_types = self
            .accept_types
            .iter()
            .map(|(d, s)| idcell_core::TypePair::new(*d, *s))
            .collect();
        c.range = self.range;
        c.precision = self.precision;
        c.frame_ref = self.frame_ref.clone();
        c.invertible = self.invertible;
        c.t_prod_ms = self.t_prod_ms;
        c.stale_ms = self.stale_ms;
        c.load_cap = self.load_cap;
        c.trigger = self.trigger;
        c.provenance = self.provenance;
        c.fail_action = self.fail_action;
        c.hold_semantics = self.hold_semantics;
        c
    }
}

impl ReqDef {
    fn to_requirement(&self) -> idcell_core::Requirement {
        let mut r = idcell_core::Requirement::default();
        r.label = self.label.clone();
        r.purpose = self.purpose.clone();
        r.qty = self.qty;
        r.unit = self.unit.clone();
        r.accept_units = self.accept_units.clone();
        r.accept_types = self
            .accept_types
            .iter()
            .map(|(d, s)| idcell_core::TypePair::new(*d, *s))
            .collect();
        r.perm = self.perm;
        r.index = self.index;
        r.want_ms = self.want_ms;
        r.stale_ms = self.stale_ms;
        r.range = self.range;
        r.kind = self.kind;
        r
    }
}

#[derive(Debug, Clone)]
pub struct FaultDef {
    pub at_ms: u64,
    pub kind: String,
    pub a: String,
    pub b: String,
    pub device: String,
    pub peer: String,
    pub index: u16,
    pub sub: u8,
    pub value: f64,
    pub intent: String,
    /// write 故障：来源单位（空表示按提供方规范单位写入）。
    pub unit: String,
    /// query 故障：选择器文本与模式
    pub selector: String,
    pub mode: u8,
    /// query 故障：显式跳数上限，0 表示用场景默认
    pub hop_limit: u32,
    /// raw_frame 故障：原始帧类型与标志位
    pub frame_type: u8,
    pub flags: u8,
    /// group_declare 故障：组号、期望成员（逗号分隔）、响应超时与成员纪元
    pub group_id: u16,
    pub expected: String,
    pub response_timeout_ms: u32,
    pub group_epoch: u32,
    pub response_mode: u8,
    /// cmd 故障：仿真执行耗时与是否失败（失败必须在 DONE 中给出原因）
    pub exec_ms: u32,
    pub fail: bool,
    /// offline 故障：主动离网原因码名称（NFR-042）。
    pub code: String,
}

#[derive(Debug, Clone)]
pub struct AssertDef {
    pub kind: String,
    pub device: String,
    pub peer: String,
    pub stage: String,
    pub index: u16,
    pub sub: u8,
    pub op: String,
    pub value: f64,
    pub tolerance: f64,
    pub frame_type: String,
    /// contract 断言的字段名：t_pub / stale / dtype / frame_points / mtu（FR-090）。
    pub field: String,
    /// 字符串断言（如 contract_unit）的期望值。
    pub expected: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct Scenario {
    pub name: String,
    pub duration_ms: u64,
    pub seed: u64,
    pub tick_ms: u64,
    /// true 时只有显式连线可通信（画布编辑器的接线语义）。
    pub require_link: bool,
    /// 广播洪泛 / 中继选路的最大跳数。
    pub max_hops: u8,
    pub key: Vec<u8>,
    pub default_link: LinkSpec,
    pub devices: Vec<DeviceDef>,
    pub links: Vec<LinkDef>,
    pub faults: Vec<FaultDef>,
    pub asserts: Vec<AssertDef>,
    pub source: String,
    /// 场景默认档位（设备未单独声明时生效）。
    pub profile: Profile,
    /// 本场景验证的需求编号（FR-/NFR-/SEC-）；为空表示仅为仿真器自测。
    pub covers: Vec<String>,
}

/// 需求编号格式：FR-/NFR-/SEC- 后接三位数字。
fn is_req_id(s: &str) -> bool {
    let num = s
        .strip_prefix("FR-")
        .or_else(|| s.strip_prefix("NFR-"))
        .or_else(|| s.strip_prefix("SEC-"));
    matches!(num, Some(n) if n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()))
}

impl Scenario {
    pub fn parse(text: &str) -> Result<Scenario, String> {
        let root = parse(text)?;
        Scenario::from_json(&root)
    }

    pub fn load(path: &std::path::Path) -> Result<Scenario, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("读取场景 {} 失败：{e}", path.display()))?;
        let mut sc = Scenario::parse(&text)?;
        sc.source = path.display().to_string();
        Ok(sc)
    }

    pub fn from_json(root: &Json) -> Result<Scenario, String> {
        let name = root.str_field("name").unwrap_or_else(|| "unnamed".into());
        let duration_ms = root.u64_field("duration_ms").unwrap_or(12_000);
        let seed = root.u64_field("seed").unwrap_or(42);
        // 0 = 纯事件驱动；场景不需要固定步长时不必声明 tick_ms
        let tick_ms = root.u64_field("tick_ms").unwrap_or(0);
        let require_link = root.bool_field("require_link").unwrap_or(false);
        let max_hops = root.u64_field("max_hops").unwrap_or(6).clamp(1, 32) as u8;
        let key = root
            .str_field("key")
            .map(|k| k.into_bytes())
            .unwrap_or_else(|| b"idcell-lab-key".to_vec());
        let mut covers = Vec::new();
        if let Some(items) = root.array_field("covers") {
            for c in items {
                let id = c.as_str().ok_or("covers 只能包含字符串")?.to_string();
                if !is_req_id(&id) {
                    return Err(format!("covers 中的需求编号格式不对：{id}（应为 FR-/NFR-/SEC- 加三位数字）"));
                }
                covers.push(id);
            }
        }
        let default_link = root
            .get("link")
            .map(parse_link)
            .transpose()?
            .unwrap_or_default();

        let devices_json = root.array_field("devices").ok_or("场景缺少 devices 数组")?;
        if devices_json.is_empty() {
            return Err("devices 不能为空".into());
        }
        let mut devices = Vec::new();
        for (i, dj) in devices_json.iter().enumerate() {
            devices.push(parse_device(dj, i)?);
        }

        let mut links = Vec::new();
        if let Some(items) = root.array_field("links") {
            for lj in items {
                let a = lj.str_field("a").ok_or("link 缺少 a")?;
                let b = lj.str_field("b").ok_or("link 缺少 b")?;
                links.push(LinkDef {
                    a,
                    b,
                    spec: parse_link(lj).map_err(|e| format!("links[{}] {e}", links.len()))?,
                });
            }
        }

        let mut faults = Vec::new();
        if let Some(items) = root.array_field("faults") {
            for f in items {
                faults.push(parse_fault(f)?);
            }
        }
        faults.sort_by_key(|f| f.at_ms);

        let mut asserts = Vec::new();
        if let Some(items) = root.array_field("asserts") {
            for a in items {
                asserts.push(parse_assert(a)?);
            }
        }

        Ok(Scenario {
            name,
            duration_ms,
            seed,
            tick_ms,
            require_link,
            max_hops,
            key,
            default_link,
            devices,
            links,
            faults,
            asserts,
            source: String::new(),
            profile: root
                .str_field("profile")
                .as_deref()
                .and_then(Profile::parse)
                .unwrap_or(Profile::Host),
            covers,
        })
    }

    /// 启动前校验：物理约束（必须拒绝）与档位预算（仅告警）。
    pub fn validate(&self) -> ValidationReport {
        validate(self)
    }

    /// 按安装清单顺序筛选，实时可用性由契约与样本决定。
    pub(crate) fn object_sources(&self, device: &DeviceDef, rule: &LogicDef) -> Vec<usize> {
        let (Some(object), [point]) = (&rule.source_object, rule.sources.as_slice()) else {
            return Vec::new();
        };
        let mut requests = device.reqs.iter().filter(|r| {
            r.index == Some(point.0) && r.measured_object.as_ref() == Some(object)
        });
        let Some(req) = requests.next() else { return Vec::new() };
        if requests.next().is_some() { return Vec::new(); }
        self.devices.iter().enumerate().filter_map(|(i, source)| {
            (source.name != device.name && source.caps.iter().any(|c| {
                (c.index, c.sub) == *point && c.dir & 1 != 0
                    && c.measured_object == req.measured_object
                    && req.purpose.as_ref().is_none_or(|purpose| c.purpose.as_ref() == Some(purpose))
                    && c.qty == req.qty && c.unit == req.unit
            })).then_some(i)
        }).collect()
    }

    pub fn build_world(&self) -> World {
        self.build_validated_world(&self.validate())
    }

    pub(crate) fn build_validated_world(&self, report: &ValidationReport) -> World {
        let mut world = World::new(WorldConfig {
            seed: self.seed,
            duration_ms: self.duration_ms,
            tick_ms: self.tick_ms,
            trace_cap: 6000,
            require_link: self.require_link,
            max_hops: self.max_hops,
        });
        world.default_link = self.default_link.to_link_config();
        for (i, d) in self.devices.iter().enumerate() {
            let mut spec = d.to_spec(i, &self.key);
            for (rule, config) in spec.rules.iter_mut().zip(&d.logic) {
                if config.source_object.is_some() {
                    for j in self.object_sources(d, config) {
                        rule.source_peers.push(self.devices[j].resolved_did(j));
                    }
                    continue;
                }
                for name in &config.source_peers {
                    if let Some((j, source)) = self.devices.iter().enumerate()
                        .find(|(_, source)| &source.name == name)
                    {
                        rule.source_peers.push(source.resolved_did(j));
                    }
                }
            }
            // 安装关系仅供本地选源使用，按 DID 与完整点地址查找。
            if !spec.required_objects.is_empty() {
                for (j, source) in self.devices.iter().enumerate() {
                    let did = source.resolved_did(j);
                    for cap in &source.caps {
                        if let Some(object) = &cap.measured_object {
                            if spec.required_objects.values().any(|name| name == object) {
                                spec.source_objects.insert((did, cap.index, cap.sub), object.clone());
                            }
                        }
                    }
                }
            }
            world.add_device(spec, d.mode);
        }
        for l in &self.links {
            if let (Some(a), Some(b)) = (world.resolve(&l.a), world.resolve(&l.b)) {
                world.add_link(a, b, l.spec.to_link_config());
            }
        }
        // 校验结果随世界一起携带，供断言、面板与 CLI 展示。
        world.validation_errors = report.errors() as u64;
        world.validation_warns = report.warns() as u64;
        world.budget_ram_kb = report.max_ram_kb();
        world.budget_flash_kb = report.max_flash_kb();
        world
    }
}

fn parse_device(v: &Json, index: usize) -> Result<DeviceDef, String> {
    let name = v
        .str_field("name")
        .ok_or_else(|| format!("第 {} 个设备缺少 name", index))?;
    let caps_json = v.array_field("caps").unwrap_or(&[]);
    let reqs_json = v.array_field("reqs").unwrap_or(&[]);
    let mode = match v.str_field("mode").as_deref() {
        Some("provider") => RunMode::Provider,
        Some("consumer") => RunMode::Consumer,
        Some("both") => RunMode::Both,
        _ => {
            if !caps_json.is_empty() && !reqs_json.is_empty() {
                RunMode::Both
            } else if !reqs_json.is_empty() {
                RunMode::Consumer
            } else {
                RunMode::Provider
            }
        }
    };
    let mut caps = Vec::new();
    for (i, c) in caps_json.iter().enumerate() {
        caps.push(parse_cap(c, i)?);
    }
    let mut reqs = Vec::new();
    for r in reqs_json {
        reqs.push(parse_req(r)?);
    }
    let mut sims = Vec::new();
    if let Some(items) = v.array_field("values") {
        for s in items {
            sims.push(parse_sim(s)?);
        }
    }
    let mut logic = Vec::new();
    if let Some(items) = v.array_field("logic") {
        for l in items {
            logic.push(parse_logic(l)?);
        }
    }
    let mut actuators = Vec::new();
    if let Some(items) = v.array_field("actuators") {
        for a in items {
            let point = a
                .str_field("point")
                .and_then(|p| parse_point(&p))
                .unwrap_or((1, 0));
            actuators.push(ActDef {
                index: a.u64_field("index").unwrap_or(point.0 as u64) as u16,
                sub: a.u64_field("sub").unwrap_or(point.1 as u64) as u8,
                travel_ms: a.u64_field("travel_ms").unwrap_or(0) as u32,
                rate: a.f64_field("rate").unwrap_or(0.0),
                min_on_ms: a.u64_field("min_on_ms").unwrap_or(0),
                min_off_ms: a.u64_field("min_off_ms").unwrap_or(0),
                initial: a.f64_field("initial"),
            });
        }
    }
    let mut alarms = Vec::new();
    if let Some(items) = v.array_field("alarms") {
        for a in items {
            let point = a
                .str_field("point")
                .and_then(|p| parse_point(&p))
                .unwrap_or((1, 0));
            alarms.push(AlarmSpec {
                index: a.u64_field("index").unwrap_or(point.0 as u64) as u16,
                sub: a.u64_field("sub").unwrap_or(point.1 as u64) as u8,
                hh: a.f64_field("hh").unwrap_or(f64::INFINITY),
                h: a.f64_field("h").unwrap_or(f64::INFINITY),
                l: a.f64_field("l").unwrap_or(f64::NEG_INFINITY),
                ll: a.f64_field("ll").unwrap_or(f64::NEG_INFINITY),
                deadband: a.f64_field("deadband").unwrap_or(0.0),
                delay_ms: a.u64_field("delay_ms").unwrap_or(0),
                escalate_ms: a.u64_field("escalate_ms").unwrap_or(0),
            });
        }
    }
    Ok(DeviceDef {
        name,
        did: v.str_field("did").unwrap_or_else(|| format!("{:016X}", index as u64 + 1)),
        key: v.str_field("key"),
        group: v.u64_field("group").unwrap_or(0) as u16,
        start_ms: v.u64_field("start_ms").unwrap_or(0),
        boot_ms: v.u64_field("boot_ms").unwrap_or(0) as u32,
        link_min_ms: link_integer(v, "link_min_ms", 1, u32::MAX)?,
        link_mtu: link_integer(v, "link_mtu", 0, u16::MAX.into())? as u16,
        mode,
        preempt: v.bool_field("preempt").unwrap_or(false),
        relay: v.bool_field("relay").unwrap_or(false),
        prof: match v.str_field("protocol").as_deref() {
            Some("rt") | Some("RT") => 1,
            _ => v.u64_field("prof").unwrap_or(0).min(1) as u8,
        },
        bus_master: v.bool_field("bus_master").unwrap_or(false),
        bus_priority: v.u64_field("bus_priority").unwrap_or(16) as u8,
        time_probe: v.bool_field("time_probe").unwrap_or(false),
        clock_tick_ns: v.u64_field("clock_tick_ns").unwrap_or(1_000_000) as u32,
        caps,
        reqs,
        sims,
        logic,
        actuators,
        alarms,
        hist_cap: v.u64_field("hist_cap").unwrap_or(240) as u32,
        profile: v.str_field("profile").and_then(|s| Profile::parse(&s)),
    })
}

// 点号可能决定数据源。越界或非整数不能截断为其他点号。
fn point_index(v: &Json) -> Result<Option<u16>, String> {
    let Some(raw) = v.get("index") else {
        return Ok(None);
    };
    raw.as_f64()
        .filter(|n| n.fract() == 0.0 && (0.0..=65535.0).contains(n))
        .map(|n| Some(n as u16))
        .ok_or_else(|| "点号 index 必须是 0 到 65535 的整数".to_string())
}

fn measured_object(v: &Json) -> Result<Option<String>, String> {
    let Some(raw) = v.get("measured_object") else {
        return Ok(None);
    };
    let name = raw.as_str().unwrap_or("").trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        return Err("measured_object 必须是非空的测量对象名称".into());
    }
    Ok(Some(name.to_owned()))
}

fn purpose(v: &Json) -> Result<Option<String>, String> {
    let Some(raw) = v.get("purpose") else { return Ok(None) };
    let value = raw.as_str().unwrap_or("");
    if !idcell_core::desc::valid_purpose(value) {
        return Err("purpose 必须是 1 到 48 位小写 ASCII 标识".into());
    }
    Ok(Some(value.to_owned()))
}

fn point_category(v: &Json, key: &str) -> Result<u8, String> {
    match v.get(key) {
        None => Ok(0),
        Some(raw) => raw.as_f64()
            .filter(|n| matches!(*n, 0.0 | 1.0 | 2.0))
            .map(|n| n as u8)
            .ok_or_else(|| format!("{key} 仅支持 0、1、2")),
    }
}

fn parse_cap(v: &Json, i: usize) -> Result<CapDef, String> {
    let q = parse_qty(v.get("qty").unwrap_or(&Json::Number(qty::RATIO as f64)));
    let unit = v
        .str_field("unit")
        .unwrap_or_else(|| idcell_core::units::base_unit(q).to_string());
    let mut range = (-1e9, 1e9);
    if let Some(r) = v.array_field("range") {
        if r.len() >= 2 {
            range = (
                r[0].as_f64().unwrap_or(range.0),
                r[1].as_f64().unwrap_or(range.1),
            );
        }
    }
    let mut accept_types = Vec::new();
    if let Some(items) = v.array_field("accept_types") {
        for t in items {
            if let Some(pair) = t.as_array() {
                if pair.len() >= 2 {
                    accept_types.push((
                        pair[0].as_u64().unwrap_or(8) as u8,
                        pair[1].as_u64().unwrap_or(0) as u8,
                    ));
                }
            }
        }
    }
    let dt = v.get("dtype").map(parse_dtype).unwrap_or(8);
    let dir = match v.get("dir") {
        None => 1,
        Some(raw) => raw.as_f64()
            .filter(|n| matches!(*n, 1.0 | 2.0 | 3.0))
            .ok_or("dir 仅支持 1、2、3")? as u8,
    };
    if dir & 2 != 0 {
        if v.bool_field("invertible") != Some(true) {
            return Err(format!("可写能力点 {} 需要 invertible=true", v.u64_field("index").unwrap_or(i as u64)));
        }
        if v.get("fail_action").is_none() {
            return Err(format!("可写能力点 {} 缺少 fail_action", v.u64_field("index").unwrap_or(i as u64)));
        }
    }
    Ok(CapDef {
        measured_object: measured_object(v)?,
        purpose: purpose(v)?,
        index: match point_index(v)? {
            Some(index) => index,
            None => u16::try_from(i + 1).map_err(|_| "自动分配的点号超出范围")?,
        },
        sub: match v.get("sub") {
            None => 0,
            Some(raw) => raw.as_f64()
                .filter(|n| n.fract() == 0.0 && (0.0..=255.0).contains(n))
                .ok_or("能力子号 sub 必须是 0 到 255 的整数")? as u8,
        },
        label: v
            .str_field("label")
            .unwrap_or_else(|| format!("point{}", 1 + i)),
        qty: q,
        unit,
        accept_units: v
            .array_field("accept")
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default(),
        dtype: dt,
        scale_exp: v.u64_field("scale").unwrap_or(0) as u8,
        accept_types,
        range,
        perm: v.u64_field("perm").unwrap_or(0) as u8,
        dir,
        kind: point_category(v, "kind")?,
        t_prod_ms: v.u64_field("t_prod_ms").unwrap_or(10) as u32,
        stale_ms: v.u64_field("stale_ms").unwrap_or(1000) as u32,
        // NFR-014：未声明时默认 8，硬上限 64。
        load_cap: v.u64_field("load_cap").unwrap_or(8).min(64) as u32,
        trigger: point_category(v, "trigger")?,
        provenance: v.u64_field("prov").unwrap_or(0) as u8,
        conv_class: v.u64_field("conv").unwrap_or(1) as u8,
        hold_semantics: v.u64_field("hold").unwrap_or(0) as u8,
        precision: v.f64_field("precision").unwrap_or(0.0),
        frame_ref: v.str_field("frame").unwrap_or_default(),
        invertible: v.bool_field("invertible").unwrap_or(false),
        fail_action: match v.get("fail_action") {
            None => 0,
            Some(raw) => raw.as_f64()
                .filter(|n| n.fract() == 0.0 && (0.0..=2.0).contains(n))
                .ok_or("fail_action 仅支持 0、1、2")? as u8,
        },
        target_timeout_ms: v.get("target_timeout_ms").map(|raw| {
            raw.as_f64()
                .filter(|n| n.fract() == 0.0 && (1.0..=u32::MAX as f64).contains(n))
                .map(|n| n as u32)
                .ok_or("target_timeout_ms 必须是正整数毫秒")
        }).transpose()?,
        deps: v
            .array_field("deps")
            .map(|a| a.iter().filter_map(|x| x.as_u64().map(|n| n as u16)).collect())
            .unwrap_or_default(),
    })
}

fn parse_req(v: &Json) -> Result<ReqDef, String> {
    let q = parse_qty(v.get("qty").unwrap_or(&Json::Number(qty::RATIO as f64)));
    let unit = v
        .str_field("unit")
        .unwrap_or_else(|| idcell_core::units::base_unit(q).to_string());
    let mut range = (-1e9, 1e9);
    if let Some(r) = v.array_field("range") {
        if r.len() >= 2 {
            range = (
                r[0].as_f64().unwrap_or(range.0),
                r[1].as_f64().unwrap_or(range.1),
            );
        }
    }
    let mut accept_types = Vec::new();
    if let Some(items) = v.array_field("accept_types") {
        for t in items {
            if let Some(pair) = t.as_array() {
                if pair.len() >= 2 {
                    accept_types.push((
                        pair[0].as_u64().unwrap_or(8) as u8,
                        pair[1].as_u64().unwrap_or(0) as u8,
                    ));
                }
            }
        }
    }
    Ok(ReqDef {
        measured_object: measured_object(v)?,
        purpose: purpose(v)?,
        label: v.str_field("label").unwrap_or_default(),
        qty: q,
        unit,
        accept_units: v
            .array_field("accept")
            .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).collect())
            .unwrap_or_default(),
        accept_types,
        perm: v.u64_field("perm").unwrap_or(0) as u8,
        index: point_index(v)?.filter(|&idx| idx != idcell_core::consts::INDEX_ANY),
        want_ms: v.u64_field("want_ms").unwrap_or(50) as u32,
        stale_ms: v.u64_field("stale_ms").unwrap_or(500) as u32,
        range,
        kind: point_category(v, "kind")?,
    })
}

fn parse_sim(v: &Json) -> Result<SimDef, String> {
    Ok(SimDef {
        index: v.u64_field("index").unwrap_or(1) as u16,
        sub: v.u64_field("sub").unwrap_or(0) as u8,
        base: v.f64_field("base").unwrap_or(0.0),
        amplitude: v.f64_field("amplitude").unwrap_or(0.0),
        period_ms: v.u64_field("period_ms").unwrap_or(1000).max(1),
        noise: v.f64_field("noise").unwrap_or(0.0),
        phase: v.f64_field("phase").unwrap_or(0.0),
    })
}

fn parse_fault(v: &Json) -> Result<FaultDef, String> {
    Ok(FaultDef {
        at_ms: v.u64_field("at_ms").unwrap_or(0),
        kind: v.str_field("kind").ok_or("fault 缺少 kind")?,
        a: v.str_field("a").unwrap_or_default(),
        b: v.str_field("b").unwrap_or_default(),
        device: v.str_field("device").unwrap_or_default(),
        peer: v.str_field("peer").unwrap_or_default(),
        index: v.u64_field("index").unwrap_or(0) as u16,
        sub: v.u64_field("sub").unwrap_or(0) as u8,
        value: v.f64_field("value").unwrap_or(0.0),
        intent: v
            .str_field("intent")
            .unwrap_or_else(|| "scenario-write".to_string()),
        unit: v.str_field("unit").unwrap_or_default(),
        selector: v
            .str_field("selector")
            .unwrap_or_else(|| "*".to_string()),
        mode: match v.str_field("mode").as_deref() {
            Some("first") => idcell_core::consts::query_mode::FIRST,
            Some("all") => idcell_core::consts::query_mode::ALL,
            // 数字 mode 同时服务查询模式与采集故障模式（1..4），缺省按查询 ALL。
            _ => v
                .u64_field("mode")
                .or_else(|| v.u64_field("query_mode"))
                .unwrap_or(idcell_core::consts::query_mode::ALL as u64)
                as u8,
        },
        hop_limit: v.u64_field("hop_limit").unwrap_or(0) as u32,
        frame_type: v
            .u64_field("frame_type")
            .or_else(|| v.u64_field("ftype"))
            .unwrap_or(0) as u8,
        flags: v.u64_field("flags").unwrap_or(0) as u8,
        group_id: v.u64_field("group_id").unwrap_or(0) as u16,
        expected: v.str_field("expected").unwrap_or_default(),
        code: v.str_field("code").unwrap_or_default(),
        response_timeout_ms: v.u64_field("response_timeout_ms").unwrap_or(1000) as u32,
        group_epoch: v.u64_field("group_epoch").unwrap_or(1) as u32,
        response_mode: match v.str_field("response_mode").as_deref() {
            Some("none") => idcell_core::consts::response_mode::NONE,
            Some("required") => idcell_core::consts::response_mode::REQUIRED,
            _ => v
                .u64_field("response_mode")
                .unwrap_or(idcell_core::consts::response_mode::REQUIRED as u64)
                as u8,
        },
        exec_ms: v.u64_field("exec_ms").unwrap_or(200) as u32,
        fail: v
            .u64_field("fail")
            .map(|x| x != 0)
            .or_else(|| v.str_field("fail").map(|s| s == "true"))
            .unwrap_or(false),
    })
}

fn parse_assert(v: &Json) -> Result<AssertDef, String> {
    Ok(AssertDef {
        kind: v.str_field("kind").ok_or("assert 缺少 kind")?,
        device: v.str_field("device").unwrap_or_default(),
        peer: v.str_field("peer").unwrap_or_default(),
        stage: v.str_field("stage").unwrap_or_default(),
        index: v.u64_field("index").unwrap_or(0) as u16,
        sub: v.u64_field("sub").unwrap_or(0) as u8,
        op: v.str_field("op").unwrap_or_else(|| ">=".into()),
        value: v.f64_field("value").unwrap_or(0.0),
        tolerance: v.f64_field("tolerance").unwrap_or(0.5),
        frame_type: v.str_field("frame").unwrap_or_default(),
        field: v.str_field("field").unwrap_or_default(),
        expected: v.str_field("expected").unwrap_or_default(),
        description: v.str_field("description").unwrap_or_default(),
    })
}

fn parse_qty(v: &Json) -> u8 {
    if let Some(n) = v.as_u64() {
        return n as u8;
    }
    if let Some(s) = v.as_str() {
        for q in 0..qty::COUNT {
            if qty::name(q).eq_ignore_ascii_case(s) {
                return q;
            }
        }
    }
    qty::RATIO
}

fn parse_dtype(v: &Json) -> u8 {
    if let Some(n) = v.as_u64() {
        return n as u8;
    }
    if let Some(s) = v.as_str() {
        let s = s.to_ascii_lowercase();
        for d in 0..=12u8 {
            if idcell_core::consts::dtype::name(d) == s {
                return d;
            }
        }
    }
    8
}
