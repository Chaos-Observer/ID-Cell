//! 快照视图与 JSON 序列化。

use super::medium::MediumView;
use super::metrics::Metrics;
use super::World;
use crate::device::{Device, DeviceCounters};
use crate::trace::{json_escape, json_num, TraceEntry};


#[derive(Debug, Clone)]
pub struct SessionView {
    pub peer: String,
    pub role: &'static str,
    pub stage: &'static str,
    pub t_pub_ms: u32,
    pub stale: bool,
    /// 是否经描述缓存复用恢复（FR-028）。
    pub resumed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ValueView {
    pub source: Option<String>,
    pub index: u16,
    pub sub: u8,
    pub label: String,
    /// 数据类型（dtype 常量）
    pub dtype: u8,
    /// 1=r 2=w 3=rw
    pub dir: u8,
    pub lo: f64,
    pub hi: f64,
    pub value: f64,
    pub quality: u8,
    /// 数据来源标记（0=本地直采，1=网关转发，2=计算生成）。
    pub prov: u8,
    pub stale: bool,
    pub age_ms: u64,
}

#[derive(Debug, Clone)]
pub struct QueryReplyView {
    pub from: String,
    pub index: u16,
    pub sub: u8,
    pub label: String,
    pub value: f64,
    pub quality: u8,
}

#[derive(Debug, Clone)]
pub struct QueryView {
    pub id: u32,
    pub selector: String,
    pub mode: &'static str,
    pub replies: Vec<QueryReplyView>,
    pub expected: u32,
    pub ended: u32,
    pub done: bool,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone)]
pub struct AlarmView {
    pub index: u16,
    pub sub: u8,
    pub level: u8,
    pub since_ms: u64,
}

/// 点位历史视图（最近若干采样）。
#[derive(Debug, Clone)]
pub struct HistView {
    pub index: u16,
    pub sub: u8,
    pub points: Vec<(u64, f64, u8)>,
}

#[derive(Debug, Clone)]
pub struct SourceView {
    pub rule: String,
    pub peer: String,
    pub selected: bool,
    pub available: bool,
    pub out_of_range: bool,
    pub input: Option<f64>,
    pub output: Option<f64>,
    pub remaining_ms: Option<u64>,
    pub blocked_limit: Option<f64>,
}

#[derive(Debug, Clone)]
pub struct DeviceView {
    pub name: String,
    pub did: String,
    /// 派生出的设备画像：sensor / actuator / controller / gateway / monitor / node
    pub profile: &'static str,
    /// 协议档：0=STD，1=RT。
    pub prof: u8,
    pub rules: usize,
    pub presence: u8,
    pub awake: bool,
    pub rx_on: bool,
    pub powered: bool,
    pub caps: usize,
    pub reqs: usize,
    pub publishing: bool,
    pub relay: bool,
    /// 运行状态机：boot / ready / run / degraded / fault
    pub state: &'static str,
    pub state_since: u64,
    /// 报警点位与当前等级。
    pub alarms: Vec<AlarmView>,
    /// 点位历史（每点最近 32 条）。
    pub history: Vec<HistView>,
    pub sessions: Vec<SessionView>,
    pub sources: Vec<SourceView>,
    pub values: Vec<ValueView>,
    pub queries: Vec<QueryView>,
    pub counters: DeviceCounters,
    pub owner_token: u32,
    pub owner_peer: Option<String>,
}

/// 由通用设备模型派生画像：同一套点位/链路/协议之上，按能力组合区分角色。
fn device_profile(d: &Device) -> &'static str {
    if d.relay {
        "gateway"
    } else if !d.rules.is_empty() {
        "controller"
    } else if d.caps.iter().any(|c| c.writable()) {
        "actuator"
    } else if !d.caps.is_empty() && !d.sims.is_empty() {
        "sensor"
    } else if !d.caps.is_empty() {
        "device"
    } else if !d.reqs.is_empty() {
        "monitor"
    } else {
        "node"
    }
}

#[derive(Debug, Clone)]
pub struct LinkView {    pub a: String,
    pub b: String,
    pub media: String,
    pub topology: String,
    pub delay_ms: u32,
    pub loss_ppm: u32,
    pub uplink_kbps: u32,
    pub downlink_kbps: u32,
    pub mtu: u16,
    pub segment: bool,
    pub baud: u32,
    pub partitioned: bool,
    pub frames: u64,
    pub dropped: u64,
    /// 共享总线累计占用时间（ms）；非总线链路恒为 0。
    pub busy_ms: u64,
}

#[derive(Debug, Clone)]
pub struct FrameView {
    pub t_ms: u64,
    pub from: String,
    pub to: String,
    pub ftype: String,
    pub seq: u16,
    /// 帧关联 ID，与 trace / 介质传播记录保持一致。
    pub trace: u32,
    pub len: usize,
    /// 整帧十六进制（含 SYNC/CRC/TRAILER），用于面板帧详情
    pub hex: String,
}

impl FrameView {
    fn to_json(&self) -> String {
        format!(
            "{{\"t\":{},\"from\":\"{}\",\"to\":\"{}\",\"type\":\"{}\",\"seq\":{},\"trace\":{},\"len\":{},\"hex\":\"{}\"}}",
            self.t_ms,
            json_escape(&self.from),
            json_escape(&self.to),
            json_escape(&self.ftype),
            self.seq,
            self.trace,
            self.len,
            self.hex
        )
    }
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub now_ms: u64,
    pub duration_ms: u64,
    pub running: bool,
    pub devices: Vec<DeviceView>,
    pub links: Vec<LinkView>,
    pub metrics: Metrics,
    pub trace_total: u64,
    pub trace: Vec<TraceEntry>,
    pub frames: Vec<FrameView>,
    /// 介质传播记录（最近 80 条）。
    pub medium: Vec<MediumView>,
    /// 介质传播累计条数。
    pub medium_total: u64,
    /// 启动前校验问题数（Error 会阻止启动，通常为 0）。
    pub validation_errors: u64,
    pub validation_warns: u64,
    /// 单设备资源估算上限（KB）。
    pub budget_ram_kb: f64,
    pub budget_flash_kb: f64,
}

impl World {

    pub fn snapshot(&self, max_trace: usize) -> Snapshot {
        let mut devices = Vec::new();
        for d in &self.devices {
            let sessions = d
                .sessions
                .iter()
                .map(|(peer, s)| SessionView {
                    peer: self
                        .did_map
                        .get(peer)
                        .map(|i| self.devices[*i].name.clone())
                        .unwrap_or_else(|| peer.to_hex()),
                    role: s.role.name(),
                    stage: s.stage.name(),
                    t_pub_ms: s.contract.as_ref().map(|c| c.t_pub_ms).unwrap_or(0),
                    stale: s.stale,
                    resumed: s.resumed,
                    error: s.error.map(|e| e.name().to_string()),
                })
                .collect();
            let mut sources = Vec::new();
            for (rule, state) in d.rules.iter().zip(&d.logic_state) {
                let Some(&(index, sub)) = rule.sources.first() else { continue };
                for &peer in &rule.source_peers {
                    let input = d.received_from(Some(peer), index, sub)
                        .filter(|_| d.powered && d.valid_input(self.now_ms, peer, index, sub).is_some())
                        .map(|v| v.value);
                    let out_of_range = input.is_some_and(|v| !rule.accepts_input(v));
                    let available = input.is_some() && !out_of_range;
                    let selected = available && state.selected_peer == Some(peer);
                    let remaining_ms = state.recovering
                        .filter(|(candidate, _)| available && *candidate == peer)
                        .map(|(_, since)| rule.recover_ms.saturating_sub(self.now_ms.saturating_sub(since)));
                    sources.push(SourceView {
                        rule: rule.name.clone(),
                        peer: self.did_map.get(&peer)
                            .map(|i| self.devices[*i].name.clone())
                            .unwrap_or_else(|| peer.to_hex()),
                        selected,
                        available,
                        input,
                        out_of_range,
                        output: state.last_out.filter(|_| selected),
                        remaining_ms,
                        blocked_limit: rule.max_return_delta
                            .filter(|_| available && state.return_blocked == Some(peer)),
                    });
                }
            }
            let mut values = Vec::new();
            for ((idx, sub), p) in &d.points {
                let label = d.cap(*idx, *sub).map(|c| c.label.clone()).unwrap_or_default();
                let (dtype, dir, (lo, hi)) = d
                    .cap(*idx, *sub)
                    .map(|c| (c.dtype, c.dir, c.range))
                    .unwrap_or((idcell_core::consts::dtype::F64, 1, (-1e9, 1e9)));
                values.push(ValueView {
                    source: None,
                    index: *idx,
                    sub: *sub,
                    label,
                    dtype,
                    dir,
                    lo,
                    hi,
                    value: p.value,
                    quality: p.quality,
                    prov: 0,
                    stale: false,
                    age_ms: self.now_ms.saturating_sub(p.ts_ms),
                });
            }
            for ((peer, idx, sub), v) in &d.recv {
                let sender = self.devices.iter().find(|dev| dev.did == *peer);
                let source = sender.map(|dev| dev.name.clone());
                let cap = sender.and_then(|dev| dev.cap(*idx, *sub));
                let label = cap.map(|c| c.label.clone()).unwrap_or_default();
                let (dtype, (lo, hi)) = cap
                    .map(|c| (c.dtype, c.range))
                    .unwrap_or((idcell_core::consts::dtype::F64, (-1e9, 1e9)));
                values.push(ValueView {
                    source,
                    index: *idx,
                    sub: *sub,
                    label,
                    dtype,
                    dir: 1,
                    lo,
                    hi,
                    value: v.value,
                    quality: v.quality,
                    prov: v.prov,
                    stale: v.stale,
                    age_ms: self.now_ms.saturating_sub(v.received_ms),
                });
            }
            let mut queries = Vec::new();
            for q in d.queries.values() {
                let replies = q
                    .replies
                    .iter()
                    .map(|r| QueryReplyView {
                        from: self
                            .did_map
                            .get(&r.from)
                            .map(|i| self.devices[*i].name.clone())
                            .unwrap_or_else(|| r.from.to_hex()),
                        index: r.index,
                        sub: r.sub,
                        label: r.label.clone(),
                        value: r.value,
                        quality: r.quality,
                    })
                    .collect();
                queries.push(QueryView {
                    id: q.id,
                    selector: q.selector.clone(),
                    mode: idcell_core::consts::query_mode::name(q.mode),
                    replies,
                    expected: q.expected,
                    ended: q.ended,
                    done: q.done,
                    elapsed_ms: self.now_ms.saturating_sub(q.started_ms),
                });
            }
            devices.push(DeviceView {
                name: d.name.clone(),
                did: d.did.to_hex(),
                profile: device_profile(d),
                prof: d.prof,
                rules: d.rules.len(),
                presence: d.presence,
                awake: d.awake,
                rx_on: d.rx_on,
                powered: d.powered,
                caps: d.caps.len(),
                reqs: d.reqs.len(),
                publishing: d.publishing,
                relay: d.relay,
                state: d.state.name(),
                state_since: d.state_since,
                alarms: {
                    let mut list = Vec::new();
                    for a in &d.alarms {
                        let st = d.alarm_states.get(&(a.index, a.sub));
                        list.push(AlarmView {
                            index: a.index,
                            sub: a.sub,
                            level: st.map(|s| s.level).unwrap_or(0),
                            since_ms: st.map(|s| s.since_ms).unwrap_or(0),
                        });
                    }
                    list
                },
                history: d
                    .hist
                    .iter()
                    .map(|(k, dq)| HistView {
                        index: k.0,
                        sub: k.1,
                        points: dq
                            .iter()
                            .rev()
                            .take(32)
                            .rev()
                            .map(|p| (p.t_ms, p.value, p.quality))
                            .collect(),
                    })
                    .collect(),
                sessions,
                values,
                sources,
                queries,
                counters: d.counters.clone(),
                owner_token: d.owner.as_ref().map(|o| o.token).unwrap_or(0),
                owner_peer: d.owner.as_ref().map(|o| {
                    self.did_map
                        .get(&o.peer)
                        .map(|i| self.devices[*i].name.clone())
                        .unwrap_or_else(|| o.peer.to_hex())
                }),
            });
        }
        let links = self
            .links
            .iter()
            .map(|l| LinkView {
                a: self.devices.get(l.a).map(|d| d.name.clone()).unwrap_or_default(),
                b: self.devices.get(l.b).map(|d| d.name.clone()).unwrap_or_default(),
                media: l.cfg.media.clone(),
                topology: l.cfg.topology.clone(),
                delay_ms: l.cfg.delay_ms,
                loss_ppm: l.cfg.loss_ppm,
                uplink_kbps: l.cfg.uplink_kbps,
                downlink_kbps: l.cfg.downlink_kbps,
                mtu: l.cfg.mtu,
                segment: l.cfg.segment,
                baud: l.cfg.baud,
                partitioned: l.partitioned,
                frames: l.frames,
                dropped: l.dropped,
                busy_ms: l.busy_ms,
            })
            .collect();
        Snapshot {
            now_ms: self.now_ms,
            duration_ms: self.duration_ms,
            running: !self.finished,
            devices,
            links,
            metrics: self.metrics.clone(),
            trace_total: self.trace.total,
            trace: self.trace.recent(max_trace).to_vec(),
            frames: {
                let skip = self.frames.len().saturating_sub(40);
                self.frames.iter().skip(skip).cloned().collect()
            },
            medium: {
                let skip = self.medium.len().saturating_sub(80);
                self.medium.iter().skip(skip).cloned().collect()
            },
            medium_total: self.medium_total,
            validation_errors: self.validation_errors,
            validation_warns: self.validation_warns,
            budget_ram_kb: self.budget_ram_kb,
            budget_flash_kb: self.budget_flash_kb,
        }
    }

}

impl Snapshot {
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(4096);
        s.push_str(&format!(
            "{{\"now_ms\":{},\"duration_ms\":{},\"running\":{},\"trace_total\":{},\"validation\":{{\"errors\":{},\"warns\":{},\"ram_kb\":{},\"flash_kb\":{}}},",
            self.now_ms,
            self.duration_ms,
            self.running,
            self.trace_total,
            self.validation_errors,
            self.validation_warns,
            json_num(round2(self.budget_ram_kb)),
            json_num(round2(self.budget_flash_kb))
        ));
        s.push_str("\"metrics\":{");
        s.push_str(&format!(
            "\"frames_tx\":{},\"frames_rx\":{},\"bytes_tx\":{},\"bytes_rx\":{},\"drops\":{},\"duplicated\":{},\"crc_errors\":{},\"latency_samples\":{},\"avg_latency_ms\":{},\"max_latency_ms\":{},\"p50_latency_ms\":{},\"p95_latency_ms\":{},\"p99_latency_ms\":{},\"jitter_ms\":{},\"throughput_kbps\":{},\"queue_ms\":{},\"link_retx\":{},\"link_acks\":{},\"link_drops\":{},\"bus_contention\":{},\"bus_deferrals\":{},\"bus_poll_drops\":{},\"bus_busy_ms\":{},\"bus_arb_won\":{},\"bus_arb_lost\":{},\"bus_wait_ms\":{},\"bus_turnarounds\":{},\"bus_echoes\":{},\"switched_hops\":{},\"unicast_hops\":{},\"medium_count\":{},\"medium_drops\":{},\"plane_wait_control_ms\":{},\"plane_wait_control_max_ms\":{},\"plane_wait_data_ms\":{},\"bus_queue_drops\":{}",
            self.metrics.frames_tx,
            self.metrics.frames_rx,
            self.metrics.bytes_tx,
            self.metrics.bytes_rx,
            self.metrics.drops,
            self.metrics.duplicated,
            self.metrics.crc_errors,
            self.metrics.latency_samples,
            json_num(round2(self.metrics.avg_latency_ms())),
            self.metrics.latency_max_ms,
            json_num(round2(self.metrics.percentile_ms(0.50))),
            json_num(round2(self.metrics.percentile_ms(0.95))),
            json_num(round2(self.metrics.percentile_ms(0.99))),
            json_num(round2(self.metrics.jitter_ms())),
            json_num(round2(self.metrics.throughput_kbps(self.now_ms.max(1)))),
            self.metrics.link_queue_ms,
            self.metrics.link_retx,
            self.metrics.link_acks,
            self.metrics.link_drops,
            self.metrics.bus_contention,
            self.metrics.bus_deferrals,
            self.metrics.bus_poll_drops,
            self.metrics.bus_busy_ms,
            self.metrics.bus_arb_won,
            self.metrics.bus_arb_lost,
            self.metrics.bus_wait_ms,
            self.metrics.bus_turnarounds,
            self.metrics.bus_echoes,
            self.metrics.switched_hops,
            self.metrics.unicast_hops,
            self.medium_total,
            self.metrics.medium_drops,
            self.metrics.plane_wait_control_ms,
            self.metrics.plane_wait_control_max_ms,
            self.metrics.plane_wait_data_ms,
            self.metrics.bus_queue_drops
        ));
        s.push_str("},\"devices\":[");
        for (i, d) in self.devices.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"name\":\"{}\",\"did\":\"{}\",\"profile\":\"{}\",\"prof\":{},\"rules\":{},\"presence\":{},\"awake\":{},\"rx_on\":{},\"powered\":{},\"caps\":{},\"reqs\":{},\"publishing\":{},\"relay\":{},\"state\":\"{}\",\"state_since\":{},\"owner_token\":{},\"owner_peer\":{},",
                json_escape(&d.name),
                d.did,
                d.profile,
                d.prof,
                d.rules,
                d.presence,
                d.awake,
                d.rx_on,
                d.powered,
                d.caps,
                d.reqs,
                d.publishing,
                d.relay,
                d.state,
                d.state_since,
                d.owner_token,
                match &d.owner_peer {
                    Some(p) => format!("\"{}\"", json_escape(p)),
                    None => "null".into(),
                }
            ));
            s.push_str("\"sessions\":[");
            for (j, sess) in d.sessions.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&format!(
                    "{{\"peer\":\"{}\",\"role\":\"{}\",\"stage\":\"{}\",\"t_pub_ms\":{},\"stale\":{},\"resumed\":{},\"error\":{}}}",
                    json_escape(&sess.peer),
                    sess.role,
                    sess.stage,
                    sess.t_pub_ms,
                    sess.stale,
                    sess.resumed,
                    match &sess.error {
                        Some(e) => format!("\"{}\"", json_escape(e)),
                        None => "null".into(),
                    }
                ));
            }
            if !d.sources.is_empty() {
                s.push_str("],\"sources\":[");
                for (j, src) in d.sources.iter().enumerate() {
                    if j > 0 { s.push(','); }
                    let number = |v: Option<f64>| v.map(json_num).unwrap_or_else(|| "null".into());
                    s.push_str(&format!(
                        "{{\"rule\":\"{}\",\"peer\":\"{}\",\"selected\":{},\"available\":{},\"out_of_range\":{},\"input\":{},\"output\":{},\"remaining_ms\":{},\"blocked_limit\":{}}}",
                        json_escape(&src.rule), json_escape(&src.peer), src.selected, src.available,
                        src.out_of_range, number(src.input), number(src.output),
                        src.remaining_ms.map(|ms| ms.to_string()).unwrap_or_else(|| "null".into()),
                        number(src.blocked_limit)
                    ));
                }
            }
            s.push_str("],\"values\":[");
            for (j, v) in d.values.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&format!(
                    "{{\"index\":{},\"sub\":{},\"label\":\"{}\",\"dtype\":\"{}\",\"dir\":{},\"lo\":{},\"hi\":{},\"value\":{},\"quality\":{},\"prov\":{},\"stale\":{},\"age_ms\":{}}}",
                    v.index,
                    v.sub,
                    json_escape(&v.label),
                    idcell_core::consts::dtype::name(v.dtype),
                    v.dir,
                    json_num(v.lo),
                    json_num(v.hi),
                    json_num(round3(v.value)),
                    v.quality,
                    v.prov,
                    v.stale,
                    v.age_ms
                ));
                if let Some(source) = &v.source {
                    s.pop();
                    s.push_str(&format!(",\"source\":\"{}\"}}", json_escape(source)));
                }
            }
            s.push_str("],\"counters\":{");
            s.push_str(&format!(
                "\"tx\":{},\"rx\":{},\"binds_ok\":{},\"binds_fail\":{},\"retries\":{},\"stale_events\":{},\"session_timeouts\":{},\"writes_ok\":{},\"writes_rejected\":{},\"events_rx\":{},\"reads_rx\":{},\"asleep_drops\":{},\"queries_sent\":{},\"replies_rx\":{},\"queries_answered\":{},\"query_timeouts\":{},\"proto_rejects\":{},\"resumes_ok\":{},\"group_rounds\":{},\"group_ok\":{},\"group_missing\":{},\"group_rejects\":{},\"config_ok\":{},\"config_rejects\":{},\"reneg_sent\":{},\"reneg_ok\":{},\"cmds_sent\":{},\"commands_rx\":{},\"cmd_acks\":{},\"done_sent\":{},\"done_rx\":{},\"done_errors\":{},\"cmd_rejects\":{},\"link_ack_tx\":{},\"dup_drops\":{},\"provision_sent\":{},\"provision_ok\":{},\"provision_rejects\":{},\"desc_frag_tx\":{},\"desc_frag_rx\":{},\"desc_reassemble_ok\":{},\"desc_crc_errors\":{},\"desc_oversize\":{},\"logic_fired\":{},\"actuator_moves\":{},\"state_changes\":{},\"alarms_raised\":{},\"alarms_cleared\":{},\"alarms_escalated\":{},\"writes_converted\":{},\"writes_unit_rejected\":{},\"fail_safe_actions\":{},\"hold_suppressed\":{}",
                d.counters.tx,
                d.counters.rx,
                d.counters.binds_ok,
                d.counters.binds_fail,
                d.counters.retries,
                d.counters.stale_events,
                d.counters.session_timeouts,
                d.counters.writes_ok,
                d.counters.writes_rejected,
                d.counters.events_rx,
                d.counters.reads_rx,
                d.counters.asleep_drops,
                d.counters.queries_sent,
                d.counters.replies_rx,
                d.counters.queries_answered,
                d.counters.query_timeouts,
                d.counters.proto_rejects,
                d.counters.resumes_ok,
                d.counters.group_rounds,
                d.counters.group_ok,
                d.counters.group_missing,
                d.counters.group_rejects,
                d.counters.config_ok,
                d.counters.config_rejects,
                d.counters.reneg_sent,
                d.counters.reneg_ok,
                d.counters.cmds_sent,
                d.counters.commands_rx,
                d.counters.cmd_acks,
                d.counters.done_sent,
                d.counters.done_rx,
                d.counters.done_errors,
                d.counters.cmd_rejects,
                d.counters.link_ack_tx,
                d.counters.dup_drops,
                d.counters.provision_sent,
                d.counters.provision_ok,
                d.counters.provision_rejects,
                d.counters.desc_frag_tx,
                d.counters.desc_frag_rx,
                d.counters.desc_reassemble_ok,
                d.counters.desc_crc_errors,
                d.counters.desc_oversize,
                d.counters.logic_fired,
                d.counters.actuator_moves,
                d.counters.state_changes,
                d.counters.alarms_raised,
                d.counters.alarms_cleared,
                d.counters.alarms_escalated,
                d.counters.writes_converted,
                d.counters.writes_unit_rejected,
                d.counters.fail_safe_actions,
                d.counters.hold_suppressed
            ));
            s.push_str("},\"queries\":[");
            for (j, q) in d.queries.iter().enumerate() {
                if j > 0 {
                    s.push(',');
                }
                s.push_str(&format!(
                    "{{\"id\":{},\"selector\":\"{}\",\"mode\":\"{}\",\"expected\":{},\"ended\":{},\"done\":{},\"elapsed_ms\":{},\"replies\":[",
                    q.id,
                    json_escape(&q.selector),
                    q.mode,
                    q.expected,
                    q.ended,
                    q.done,
                    q.elapsed_ms
                ));
                for (k, r) in q.replies.iter().enumerate() {
                    if k > 0 {
                        s.push(',');
                    }
                    s.push_str(&format!(
                        "{{\"from\":\"{}\",\"index\":{},\"sub\":{},\"label\":\"{}\",\"value\":{},\"quality\":{}}}",
                        json_escape(&r.from),
                        r.index,
                        r.sub,
                        json_escape(&r.label),
                        json_num(round3(r.value)),
                        r.quality
                    ));
                }
                s.push(']');
                s.push('}');
            }
            s.push_str("],\"history\":[");
            for (k, h) in d.history.iter().enumerate() {
                if k > 0 {
                    s.push(',');
                }
                s.push_str(&format!(
                    "{{\"index\":{},\"sub\":{},\"points\":[",
                    h.index, h.sub
                ));
                for (j, p) in h.points.iter().enumerate() {
                    if j > 0 {
                        s.push(',');
                    }
                    s.push_str(&format!("[{},{},{}]", p.0, json_num(round3(p.1)), p.2));
                }
                s.push_str("]}");
            }
            s.push_str("],\"alarms\":[");
            for (k, a) in d.alarms.iter().enumerate() {
                if k > 0 {
                    s.push(',');
                }
                s.push_str(&format!(
                    "{{\"index\":{},\"sub\":{},\"level\":{},\"since_ms\":{}}}",
                    a.index, a.sub, a.level, a.since_ms
                ));
            }
            s.push_str("]}");
        }
        s.push_str("],\"links\":[");
        for (i, l) in self.links.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!(
                "{{\"a\":\"{}\",\"b\":\"{}\",\"media\":\"{}\",\"topology\":\"{}\",\"delay_ms\":{},\"loss_ppm\":{},\"uplink_kbps\":{},\"downlink_kbps\":{},\"mtu\":{},\"segment\":{},\"baud\":{},\"partitioned\":{},\"frames\":{},\"dropped\":{},\"busy_ms\":{}}}",
                json_escape(&l.a),
                json_escape(&l.b),
                json_escape(&l.media),
                json_escape(&l.topology),
                l.delay_ms,
                l.loss_ppm,
                l.uplink_kbps,
                l.downlink_kbps,
                l.mtu,
                l.segment,
                l.baud,
                l.partitioned,
                l.frames,
                l.dropped,
                l.busy_ms
            ));
        }
        s.push_str("],\"trace\":[");
        for (i, t) in self.trace.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&t.to_json());
        }
        s.push_str("],\"frames\":[");
        for (i, f) in self.frames.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&f.to_json());
        }
        s.push_str("],\"medium\":[");
        for (i, m) in self.medium.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&m.to_json());
        }
        s.push_str("]}");
        s
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}
