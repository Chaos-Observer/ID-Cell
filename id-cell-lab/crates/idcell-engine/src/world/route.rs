//! 路由与拓扑：单跳规划、中继、洪泛与投递。

use super::bus::{BusWait, BUS_QUEUE_CAP};
use super::sched::Event;
use super::snapshot::FrameView;
use super::World;
use crate::link::{is_bus_media, LinkConfig, LinkLimits};
use crate::trace::TraceEntry;
use idcell_core::{decode_tlvs, ftype, tlv_type, Did, Frame, TlvWriter};
use std::collections::{BTreeMap, BTreeSet, VecDeque};


/// 单跳链路规划结果。
enum HopPlan {
    /// 已排定发送时刻，携带总时延。
    Delay(u64, LinkLimits),
    /// CAN 仲裁落败：帧进入总线等待队列，由 BusRelease 事件重新调度。
    Queued,
}

/// 帧关联 ID：由源 DID、帧序号与帧类型派生。
/// 中继转发的帧保留原 src/seq，因此每一跳都能算出同一个值，无需扩展线上格式。
pub(super) fn trace_of(frame: &Frame) -> u32 {
    let h = (frame.src.to_u64() as u32).wrapping_mul(0x9E37_79B1);
    h ^ (frame.seq as u32).wrapping_mul(0x85EB_CA6B) ^ frame.frame_type as u32
}

/// 数据面帧：周期读、事件与查询应答属于批量数据，其余（发现/绑定/配置/ACK…）都算控制面。
fn is_data_frame(ft: u8) -> bool {
    matches!(ft, ftype::READ | ftype::EVENT | ftype::REPLY)
}

impl World {

    pub(super) fn link_index(&self, a: usize, b: usize) -> Option<usize> {
        self.links.iter().position(|l| l.connects(a, b))
    }

    pub(super) fn link_config(&self, a: usize, b: usize) -> (LinkConfig, bool) {
        if let Some(i) = self.link_index(a, b) {
            return (self.links[i].cfg.clone(), self.links[i].partitioned);
        }
        // 共享总线上非直连的设备：沿用该总线域的链路参数（总线是同一段介质）。
        if self.same_bus(a, b) {
            if let Some(l) = self.links.iter().find(|l| {
                !l.partitioned
                    && is_bus_media(&l.cfg.media)
                    && (l.a == a || l.b == a || l.a == b || l.b == b)
            }) {
                return (l.cfg.clone(), false);
            }
        }
        (self.default_link.clone(), false)
    }

    /// 两台设备是否挂接在同一段共享总线上。
    fn same_bus(&self, a: usize, b: usize) -> bool {
        let map = self.bus_domains();
        match (map.get(&a), map.get(&b)) {
            (Some(x), Some(y)) => x == y,
            _ => false,
        }
    }

    pub(super) fn route(&mut self, from: usize, to: Did, frame: Frame) {
        let targets: Vec<usize> = if to.is_broadcast() {
            self.broadcast_targets(from, None, frame.group, frame.frame_type == ftype::GROUP)
        } else {
            match self.did_map.get(&to) {
                Some(i) if *i != from => vec![*i],
                _ => Vec::new(),
            }
        };
        if targets.is_empty() {
            return;
        }
        let from_name = self.devices[from].name.clone();
        let key = self.devices[from].key.clone();
        let ft = frame.frame_type;
        let seq = frame.seq;
        let bytes = match frame.encode_with_key(Some(&key)) {
            Ok(b) => b,
            Err(e) => {
                self.trace.push(TraceEntry::new(
                    self.now_ms,
                    "encode_error",
                    &from_name,
                    "",
                    ftype::name(ft),
                    format!("帧编码失败：{e}"),
                ));
                return;
            }
        };
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in &bytes {
            hex.push_str(&format!("{b:02X}"));
        }
        let to_label = if to.is_broadcast() {
            "*".to_string()
        } else {
            targets
                .iter()
                .map(|t| self.devices[*t].name.clone())
                .collect::<Vec<_>>()
                .join(",")
        };
        if self.frames.len() >= 300 {
            self.frames.pop_front();
        }
        self.frames.push_back(FrameView {
            t_ms: self.now_ms,
            from: from_name.clone(),
            to: to_label,
            ftype: ftype::name(ft).to_string(),
            seq,
            trace: trace_of(&frame),
            len: bytes.len(),
            hex,
        });

        for target in targets {
            if to.is_broadcast() {
                self.emit_direct(from, target, &frame, &bytes);
            } else {
                self.emit_unicast(from, target, &frame, &bytes);
            }
        }
    }

    /// 共享总线域：通过总线介质（RS-485/CAN）相连的设备视为同一段总线。
    /// 返回“已挂接总线”的设备 → 总线域编号；未接线或非总线介质的设备不在表中。
    pub(super) fn bus_domains(&self) -> BTreeMap<usize, usize> {
        let n = self.devices.len();
        let mut parent: Vec<usize> = (0..n).collect();
        fn find(p: &mut Vec<usize>, mut x: usize) -> usize {
            while p[x] != x {
                x = p[x];
            }
            x
        }
        let mut attached = BTreeSet::new();
        for l in &self.links {
            if l.partitioned || !is_bus_media(&l.cfg.media) {
                continue;
            }
            attached.insert(l.a);
            attached.insert(l.b);
            let (ra, rb) = (find(&mut parent, l.a), find(&mut parent, l.b));
            if ra != rb {
                parent[ra] = rb;
            }
        }
        let mut out = BTreeMap::new();
        for dev in attached {
            let root = find(&mut parent, dev);
            out.insert(dev, root);
        }
        out
    }

    /// 广播目标：除自己、可选排除上一跳之外，同组且满足连线约束的设备。
    ///
    /// `strict_group=true` 仅用于 GROUP 帧：组播必须精确投递给 group_id 成员，
    /// 组外设备（含未分组设备）不得收到（FR-070）。
    fn broadcast_targets(
        &self,
        from: usize,
        exclude: Option<usize>,
        group: u16,
        strict_group: bool,
    ) -> Vec<usize> {
        let bus = self.bus_domains();
        self.devices
            .iter()
            .enumerate()
            .filter(|(i, d)| {
                let in_group = if strict_group {
                    d.group == group
                } else {
                    group == 0 || d.group == group || d.group == 0
                };
                // 共享总线上的设备即使没有显式两两连线，也能听到总线上的广播帧。
                let reachable = self.link_index(from, *i).is_some()
                    || (bus.get(&from).is_some() && bus.get(&from) == bus.get(i));
                *i != from
                    && Some(*i) != exclude
                    && in_group
                    && (!self.require_link || reachable)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// 直连投递：现有单跳语义（隔离/MTU/丢包/带宽/重复帧）。
    fn emit_direct(&mut self, from: usize, target: usize, frame: &Frame, bytes: &[u8]) {
        let from_name = self.devices[from].name.clone();
        let to_name = self.devices[target].name.clone();
        let ft = frame.frame_type;
        if self.require_link && self.link_index(from, target).is_none() && !self.same_bus(from, target) {
            self.metrics.drops += 1;
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "drop",
                &from_name,
                &to_name,
                ftype::name(ft),
                "两者之间没有显式连线，帧被丢弃".to_string(),
            ));
            return;
        }
        let plan = self.hop_plan(from, target, frame, bytes, LinkLimits::default());
        let (delay, limits) = match plan {
            Some(HopPlan::Delay(d, limits)) => (d, limits),
            // 仲裁等待：帧已进入总线队列，由 BusRelease 事件继续投递。
            Some(HopPlan::Queued) => return,
            None => return,
        };
        self.trace.push(TraceEntry {
            t_ms: self.now_ms,
            kind: "tx".into(),
            from: from_name.clone(),
            to: to_name,
            ftype: ftype::name(ft).into(),
            seq: frame.seq,
            trace: trace_of(frame),
            detail: format!("{} B，链路时延 {} ms", bytes.len(), delay),
        });
        self.push_event(
            self.now_ms + delay,
            Event::Deliver {
                to: target,
                limits,
                bytes: bytes.to_vec(),
                from: Some(from),
            },
        );
        self.maybe_duplicate(from, target, frame, bytes, delay, &from_name);
    }

    /// 定向单播：直连优先，否则沿“允许中继”的网关多跳转发。
    fn emit_unicast(&mut self, from: usize, target: usize, frame: &Frame, bytes: &[u8]) {
        if !self.require_link || self.link_index(from, target).is_some() || self.same_bus(from, target) {
            self.metrics.unicast_hops += 1;
            self.emit_direct(from, target, frame, bytes);
            return;
        }
        let max_hops = self.max_hops as usize;
        match self.find_relay_path(from, target, max_hops) {
            Some(path) => self.emit_relay_path(&path, frame, bytes),
            None => {
                self.metrics.drops += 1;
                self.trace.push(TraceEntry::new(
                    self.now_ms,
                    "no_route",
                    &self.devices[from].name.clone(),
                    &self.devices[target].name.clone(),
                    ftype::name(frame.frame_type),
                    format!("无直连且找不到可用中继路径（上限 {max_hops} 跳）"),
                ));
            }
        }
    }

    /// 多跳：逐跳计入链路指标与累计时延，最后一次性投递到终点。
    fn emit_relay_path(&mut self, path: &[usize], frame: &Frame, bytes: &[u8]) {
        let mut total = 0u64;
        let mut limits = LinkLimits::default();
        for w in path.windows(2) {
            let (a, b) = (w[0], w[1]);
            let from_name = self.devices[a].name.clone();
            let to_name = self.devices[b].name.clone();
            let delay = match self.hop_plan(a, b, frame, bytes, limits) {
                Some(HopPlan::Delay(d, path_limits)) => {
                    limits = path_limits;
                    d
                }
                // 多跳途中遇到总线仲裁等待：交由总线队列接续投递。
                Some(HopPlan::Queued) | None => return,
            };
            self.trace.push(TraceEntry {
                t_ms: self.now_ms + total,
                kind: "tx".into(),
                from: from_name,
                to: to_name,
                ftype: ftype::name(frame.frame_type).into(),
                seq: frame.seq,
                trace: trace_of(frame),
                detail: format!("{} B，中继跳时延 {} ms", bytes.len(), delay),
            });
            total += delay;
        }
        for node in &path[1..path.len() - 1] {
            // SEC-050：代理链路每跳都留审计，记录原始来源与中间节点。
            let (did, src, dst) = (
                self.devices[*node].did,
                frame.src,
                frame.dst,
            );
            self.devices[*node].audit_forward(self.now_ms, src, dst, did);
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "relay",
                &self.devices[*node].name.clone(),
                "",
                ftype::name(frame.frame_type),
                "作为网关转发（多跳）".to_string(),
            ));
        }
        let dest = *path.last().unwrap();
        self.metrics.unicast_hops += (path.len() - 1) as u64;
        self.push_event(
            self.now_ms + total,
            Event::Deliver {
                to: dest,
                limits,
                bytes: bytes.to_vec(),
                from: path.get(path.len() - 2).copied(),
            },
        );
    }

    /// 单跳链路处理：隔离 / MTU / 丢包 / 时延抖动 / 重排 / 带宽排队 / 总线仲裁 + 指标。
    fn hop_plan(
        &mut self, a: usize, b: usize, frame: &Frame, bytes: &[u8], prior: LinkLimits,
    ) -> Option<HopPlan> {
        let len = bytes.len();
        let ft = frame.frame_type;
        let from_name = self.devices.get(a)?.name.clone();
        let to_name = self.devices.get(b)?.name.clone();
        let (cfg, partitioned) = self.link_config(a, b);
        let limits = prior.combine(cfg.limits());
        if partitioned {
            self.count_drop(a, b);
            self.record_drop_medium(a, b, frame, bytes, &cfg.media, "partitioned");
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "drop",
                &from_name,
                &to_name,
                ftype::name(ft),
                "链路隔离，帧被丢弃".to_string(),
            ));
            return None;
        }
        // 支持分段/重组的介质（CAN/串口/USB 等）按整帧语义传递，
        // 只有超过协议最大帧才丢弃；其它介质按链路 MTU 判定。
        let frame_limit = if cfg.segment {
            idcell_core::consts::MAX_FRAME
        } else if cfg.mtu > 0 {
            cfg.mtu as usize
        } else {
            usize::MAX
        };
        if len > frame_limit {
            self.count_drop(a, b);
            self.record_drop_medium(a, b, frame, bytes, &cfg.media, "mtu_drop");
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "drop",
                &from_name,
                &to_name,
                ftype::name(ft),
                format!(
                    "{} {} 不足，帧长 {}",
                    if cfg.segment { "协议最大帧" } else { "链路 MTU" },
                    frame_limit,
                    len
                ),
            ));
            return None;
        }
        if self.rng.chance_ppm(cfg.loss_ppm) {
            self.count_drop(a, b);
            self.record_drop_medium(a, b, frame, bytes, &cfg.media, "lost");
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "drop",
                &from_name,
                &to_name,
                ftype::name(ft),
                format!("链路丢包（loss={} ppm）", cfg.loss_ppm),
            ));
            return None;
        }
        let mut delay = cfg.delay_ms as u64;
        if cfg.jitter_ms > 0 {
            delay += self.rng.range_u32(0, cfg.jitter_ms) as u64;
        }
        if cfg.host_proxy {
            delay += 1;
        }
        if cfg.reorder_ppm > 0 && self.rng.chance_ppm(cfg.reorder_ppm) {
            let extra = self.rng.range_u32(5, 20) as u64;
            delay += extra;
            self.metrics.link_extra_ms += extra;
        }
        let from_is_a = match self.link_index(a, b) {
            Some(i) => self.links[i].a == a,
            None => true,
        };
        let kbps = cfg.bandwidth_for(from_is_a) as u64;
        let now = self.now_ms;
        let mut tx_ms = 0u64;
        if kbps > 0 {
            tx_ms = ((len as u64 * 8).div_ceil(kbps)).max(1);
        }
        if is_bus_media(&cfg.media) {
            // 共享总线：整段总线串行复用，并叠加主从轮询、仲裁与半双工语义。
            let bus_map = self.bus_domains();
            let bus = bus_map.get(&b).copied().unwrap_or(b);
            // 轮询窗口是总线级属性：同一段总线上任一链路启用即对整个总线生效。
            let poll_ms = self
                .links
                .iter()
                .filter(|l| {
                    !l.partitioned
                        && is_bus_media(&l.cfg.media)
                        && bus_map.get(&l.a) == Some(&bus)
                        && bus_map.get(&l.b) == Some(&bus)
                })
                .map(|l| l.cfg.poll_ms)
                .max()
                .unwrap_or(0);
            if poll_ms > 0 {
                let has_master = self
                    .devices
                    .iter()
                    .enumerate()
                    .any(|(i, d)| d.bus_master && bus_map.get(&i) == Some(&bus));
                if self.devices[a].bus_master {
                    // 主站点名：给被点名的从站开一个应答窗口。
                    self.bus_poll
                        .insert((bus, b), self.now_ms + poll_ms as u64);
                } else if has_master
                    && self
                        .bus_poll
                        .get(&(bus, a))
                        .copied()
                        .unwrap_or(0)
                        < self.now_ms
                {
                    self.metrics.bus_poll_drops += 1;
                    self.record_drop_medium(a, b, frame, bytes, &cfg.media, "poll_reject");
                    self.trace.push(TraceEntry::new(
                        self.now_ms,
                        "bus_poll",
                        &from_name,
                        &to_name,
                        ftype::name(ft),
                        "轮询窗口外抢发，总线拒绝（从站未被点名）".to_string(),
                    ));
                    return None;
                }
            }
            let is_can = cfg.media == "can"
                || (cfg.topology == "multi_master" && cfg.media != "rs485");
            if is_can {
                // CAN：按仲裁键（帧类型 + 设备优先级 + DID）决定谁先占用总线。
                let arb = self.frame_arb(a, ft, frame.seq);
                let busy = self.bus_busy_until.get(&bus).copied().unwrap_or(0);
                let waiting = self
                    .bus_arb
                    .get(&bus)
                    .map(|q| !q.is_empty())
                    .unwrap_or(false);
                if busy <= now && !waiting {
                    let end = now + tx_ms;
                    self.bus_busy_until.insert(bus, end);
                    self.bus_serial.insert(bus, end);
                    self.bus_last_tx.insert(bus, a);
                    self.metrics.bus_busy_ms += tx_ms;
                    if let Some(li) = self.link_index(a, b) {
                        self.links[li].busy_ms += tx_ms;
                    }
                    self.count_tx(a, b, len, ft);
                    self.record_medium(
                        now,
                        &cfg.media,
                        true,
                        &from_name,
                        &to_name,
                        ft,
                        frame.seq,
                        trace_of(frame),
                        len,
                        arb,
                        0,
                        tx_ms,
                        "ok",
                        Some(bus),
                        b,
                    );
                    self.push_event(end, Event::BusRelease(bus));
                    return Some(HopPlan::Delay(delay + tx_ms, limits));
                }
                // 仲裁落败：统计与更高/更低优先级帧的关系后进入等待队列。
                let mut lost = 0u64;
                let mut has_higher = false;
                if let Some(q) = self.bus_arb.get(&bus) {
                    for w in q {
                        if w.arb > arb {
                            lost += 1;
                        }
                        if w.arb < arb {
                            has_higher = true;
                        }
                    }
                }
                if has_higher {
                    lost += 1;
                }
                self.metrics.bus_deferrals += 1;
                self.metrics.bus_arb_lost += lost;
                let order = self.seq;
                self.seq += 1;
                self.bus_arb.entry(bus).or_default().push(BusWait {
                    arb,
                    order,
                    from: a,
                    to: b,
                    limits,
                    bytes: bytes.to_vec(),
                    ftype: ft,
                    fseq: frame.seq,
                    trace: trace_of(frame),
                    can: true,
                    tx_ms,
                    base_delay: delay,
                    queued_at: now,
                });
                self.trace.push(TraceEntry {
                    t_ms: now,
                    kind: "bus_arb".into(),
                    from: from_name,
                    to: to_name,
                    ftype: ftype::name(ft).into(),
                    seq: frame.seq,
                    trace: trace_of(frame),
                    detail: format!("仲裁 ID 0x{arb:X} 等待总线（本轮 {} 帧让行）", lost),
                });
                return Some(HopPlan::Queued);
            }
            // RS-485 半双工：整段总线串行复用；控制面优先于数据面。
            // 总线忙或已有排队时进入统一队列，由 BusRelease 依次调度，
            // 这样控制帧不会被一串周期数据帧堵在后面。
            let busy = self.bus_busy_until.get(&bus).copied().unwrap_or(0) > now
                || self
                    .bus_arb
                    .get(&bus)
                    .map(|q| !q.is_empty())
                    .unwrap_or(false);
            let plane: u32 = if is_data_frame(ft) { 1 } else { 0 };
            if busy {
                let full = self
                    .bus_arb
                    .get(&bus)
                    .map(|q| q.len() >= BUS_QUEUE_CAP)
                    .unwrap_or(false);
                self.metrics.bus_deferrals += 1;
                if full {
                    self.metrics.bus_queue_drops += 1;
                    self.record_drop_medium(a, b, frame, bytes, &cfg.media, "queue_full");
                    self.trace.push(TraceEntry::new(
                        self.now_ms,
                        "bus_queue_full",
                        &from_name,
                        &to_name,
                        ftype::name(ft),
                        format!("总线队列已满（{BUS_QUEUE_CAP} 帧），帧被丢弃"),
                    ));
                    return None;
                }
                let order = self.seq;
                self.seq += 1;
                self.bus_arb.entry(bus).or_default().push(BusWait {
                    arb: plane,
                    order,
                    from: a,
                    to: b,
                    limits,
                    bytes: bytes.to_vec(),
                    ftype: ft,
                    fseq: frame.seq,
                    trace: trace_of(frame),
                    can: false,
                    tx_ms,
                    base_delay: delay,
                    queued_at: now,
                });
                self.trace.push(TraceEntry {
                    t_ms: now,
                    kind: "bus_queue".into(),
                    from: from_name,
                    to: to_name,
                    ftype: ftype::name(ft).into(),
                    seq: frame.seq,
                    trace: trace_of(frame),
                    detail: format!(
                        "进入总线队列（{}面）",
                        if plane == 0 { "控制" } else { "数据" }
                    ),
                });
                return Some(HopPlan::Queued);
            }
            let mut start = now;
            if let Some(prev) = self.bus_last_tx.get(&bus).copied() {
                if prev != a && cfg.turnaround_ms > 0 {
                    start += cfg.turnaround_ms as u64;
                    self.metrics.bus_turnarounds += 1;
                }
            }
            let queued = start.saturating_sub(now);
            let end = start + tx_ms;
            self.metrics.link_queue_ms += queued;
            self.bus_serial.insert(bus, end);
            self.bus_busy_until.insert(bus, end);
            self.bus_last_tx.insert(bus, a);
            self.metrics.bus_busy_ms += tx_ms;
            if let Some(li) = self.link_index(a, b) {
                self.links[li].busy_ms += tx_ms;
            }
            if cfg.echo {
                self.metrics.bus_echoes += 1;
            }
            self.count_tx(a, b, len, ft);
            self.record_medium(
                start,
                &cfg.media,
                true,
                &from_name,
                &to_name,
                ft,
                frame.seq,
                trace_of(frame),
                len,
                0,
                queued,
                tx_ms,
                "ok",
                Some(bus),
                b,
            );
            // 传输结束后排一次释放事件：排队帧在此刻继续调度。
            self.push_event(end, Event::BusRelease(bus));
            return Some(HopPlan::Delay(delay + queued + tx_ms, limits));
        }
        // 交换式/星型中心：每跳叠加存储转发时延。
        if matches!(cfg.topology.as_str(), "switched" | "star_host_proxy") {
            delay += 1;
            self.metrics.switched_hops += 1;
        }
        if kbps > 0 {
            let free = self.serial.get(&(a, b)).copied().unwrap_or(0);
            let start = now.max(free);
            let queued = start.saturating_sub(now);
            self.metrics.link_queue_ms += queued;
            self.serial.insert((a, b), start + tx_ms);
            delay += queued + tx_ms;
            self.record_medium(
                start,
                &cfg.media,
                false,
                &from_name,
                &to_name,
                ft,
                frame.seq,
                trace_of(frame),
                len,
                0,
                queued,
                tx_ms,
                "ok",
                None,
                b,
            );
        } else {
            self.record_medium(
                now,
                &cfg.media,
                false,
                &from_name,
                &to_name,
                ft,
                frame.seq,
                trace_of(frame),
                len,
                0,
                0,
                0,
                "ok",
                None,
                b,
            );
        }
        self.count_tx(a, b, len, ft);
        Some(HopPlan::Delay(delay, limits))
    }

    /// 统计一次真正上介质的发送。
    pub(super) fn count_tx(&mut self, a: usize, b: usize, len: usize, ft: u8) {
        self.metrics.frames_tx += 1;
        self.metrics.bytes_tx += len as u64;
        *self.type_counts.entry(ft).or_insert(0) += 1;
        if let Some(li) = self.link_index(a, b) {
            self.links[li].frames += 1;
            self.links[li].bytes += len as u64;
        }
    }

    fn count_drop(&mut self, a: usize, b: usize) {
        self.metrics.drops += 1;
        if let Some(li) = self.link_index(a, b) {
            self.links[li].dropped += 1;
        }
    }

    fn maybe_duplicate(
        &mut self,
        from: usize,
        target: usize,
        frame: &Frame,
        bytes: &[u8],
        delay: u64,
        from_name: &str,
    ) {
        let (cfg, _) = self.link_config(from, target);
        if self.rng.chance_ppm(cfg.dup_ppm) {
            self.metrics.duplicated += 1;
            if let Some(li) = self.link_index(from, target) {
                self.links[li].duplicated += 1;
            }
            let to_name = self.devices[target].name.clone();
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "duplicate",
                from_name,
                &to_name,
                ftype::name(frame.frame_type),
                "链路重复帧".to_string(),
            ));
            self.push_event(
                self.now_ms + delay + 1,
                Event::Deliver {
                    to: target,
                    limits: cfg.limits(),
                    bytes: bytes.to_vec(),
                    from: Some(from),
                },
            );
        }
    }

    /// 在显式链路图上 BFS 找路；中间节点必须允许中继。
    fn find_relay_path(&self, from: usize, to: usize, max_hops: usize) -> Option<Vec<usize>> {
        if from == to {
            return None;
        }
        let mut prev: BTreeMap<usize, usize> = BTreeMap::new();
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut queue: VecDeque<usize> = VecDeque::new();
        visited.insert(from);
        queue.push_back(from);
        while let Some(cur) = queue.pop_front() {
            for n in self.neighbors(cur) {
                if visited.contains(&n) {
                    continue;
                }
                let is_dest = n == to;
                if !is_dest && !self.devices[n].relay && !self.is_topology_hub(n) {
                    continue;
                }
                visited.insert(n);
                prev.insert(n, cur);
                if is_dest {
                    let mut path = vec![n];
                    let mut c = n;
                    while let Some(&p) = prev.get(&c) {
                        path.push(p);
                        c = p;
                    }
                    path.reverse();
                    return if path.len() - 1 <= max_hops {
                        Some(path)
                    } else {
                        None
                    };
                }
                queue.push_back(n);
            }
        }
        None
    }

    /// 拓扑中心：星型 AP / 以太网交换机默认具备转发能力（无需显式 relay）。
    fn is_topology_hub(&self, i: usize) -> bool {
        let mut n = 0;
        for l in &self.links {
            if l.partitioned {
                continue;
            }
            if (l.a == i || l.b == i)
                && matches!(l.cfg.topology.as_str(), "switched" | "star_host_proxy")
            {
                n += 1;
            }
        }
        n >= 2
    }

    fn neighbors(&self, i: usize) -> Vec<usize> {
        let mut out = Vec::new();
        for l in &self.links {
            if l.partitioned {
                continue;
            }
            if l.a == i {
                out.push(l.b);
            } else if l.b == i {
                out.push(l.a);
            }
        }
        out
    }

    pub(super) fn deliver(
        &mut self, to: usize, bytes: Vec<u8>, prev: Option<usize>, limits: LinkLimits,
    ) {
        let key = self.devices[to].key.clone();
        let name = self.devices[to].name.clone();
        match Frame::decode_with_key(&bytes, Some(&key)) {
            Ok((frame, _)) => {
                if !frame.dst.is_broadcast() && frame.dst != self.devices[to].did {
                    return;
                }
                if frame.frame_type == ftype::AUTH {
                    // 留一份原文，供 replay_auth 注入（验证 nonce 防重放）。
                    self.auth_rx.insert(to, bytes.clone());
                }
                // 链路级 ACK：清除匹配的待确认帧，避免无谓重传。
                if frame.frame_type == ftype::ACK && has_link_ack(&frame.payload) {
                    self.clear_link_pending(frame.src, frame.dst, frame.txn);
                }
                self.metrics.frames_rx += 1;
                self.metrics.bytes_rx += bytes.len() as u64;
                if frame.frame_type == ftype::EVENT && frame.ts_us > 0 {
                    let sent_ms = frame.ts_us / 1000;
                    let lat = self.now_ms.saturating_sub(sent_ms);
                    self.metrics.latency_samples += 1;
                    self.metrics.latency_sum_ms += lat;
                    self.metrics.latency_sum_sq += (lat * lat) as f64;
                    self.metrics.latency_max_ms = self.metrics.latency_max_ms.max(lat);
                    let bucket = (lat as usize).min(self.metrics.latency_hist.len() - 1);
                    self.metrics.latency_hist[bucket] += 1;
                }
                let from_name = self
                    .did_map
                    .get(&frame.src)
                    .map(|i| self.devices[*i].name.clone())
                    .unwrap_or_else(|| frame.src.to_hex());
                self.trace.push(TraceEntry {
                    t_ms: self.now_ms,
                    kind: "rx".into(),
                    from: from_name,
                    to: name,
                    ftype: ftype::name(frame.frame_type).into(),
                    seq: frame.seq,
                    trace: trace_of(&frame),
                    detail: format!("{} B", bytes.len()),
                });
                let is_flood = frame.dst.is_broadcast()
                    && (self.devices[to].relay || self.is_topology_hub(to));
                let flood_frame = if is_flood { Some(frame.clone()) } else { None };
                let actions = self.devices[to].on_link_frame(self.now_ms, frame, limits);
                self.apply_actions(to, actions);
                // 收到帧可能新建会话/改变状态，需要重算该设备的定时器
                self.schedule_wake(to);
                // 中继设备继续把广播帧扩散出去（去重 + 递减 HOP_LIMIT）。
                if let Some(f) = flood_frame {
                    self.flood_forward(to, &f, prev);
                }
            }
            Err(e) => {
                self.metrics.crc_errors += 1;
                // SEC-049：AUTH 帧在帧级鉴权即失败时也要留痕（解码阶段无法进入业务处理）。
                if e == idcell_core::DecodeError::BadAuth
                    && bytes.len() >= idcell_core::consts::HDR_LEN
                    && bytes[5] == ftype::AUTH
                {
                    let mut a = [0u8; 8];
                    a.copy_from_slice(&bytes[12..20]);
                    self.devices[to].audit_auth_fail(self.now_ms, Did(a));
                }
                let from_name = "unknown".to_string();
                self.trace.push(TraceEntry::new(
                    self.now_ms,
                    "decode_error",
                    &from_name,
                    &name,
                    "",
                    format!("{}（{} B）", e.label(), bytes.len()),
                ));
            }
        }
    }

    /// 中继节点转发广播帧：递减 HOP_LIMIT、(src,seq,query_id) 去重、排除回程。
    fn flood_forward(&mut self, node: usize, frame: &Frame, prev: Option<usize>) {
        let Some((payload, remaining)) = decrement_hop_limit(&frame.payload, self.max_hops) else {
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "hop_limit",
                &self.devices[node].name.clone(),
                "",
                ftype::name(frame.frame_type),
                "HOP_LIMIT 已耗尽，停止洪泛".to_string(),
            ));
            return;
        };
        let key = (node, frame.src, frame.seq, query_id_of(&frame.payload));
        if let Some(t) = self.flood_seen.get(&key) {
            if self.now_ms.saturating_sub(*t) < 3000 {
                return;
            }
        }
        self.flood_seen.insert(key, self.now_ms);
        if self.flood_seen.len() > 4096 {
            let cutoff = self.now_ms.saturating_sub(10_000);
            self.flood_seen.retain(|_, t| *t >= cutoff);
        }

        let mut nf = frame.clone();
        nf.payload = payload;
        let targets =
            self.broadcast_targets(node, prev, nf.group, nf.frame_type == ftype::GROUP);
        if targets.is_empty() {
            return;
        }
        let key_bytes = self.devices[node].key.clone();
        let Ok(bytes) = nf.encode_with_key(Some(&key_bytes)) else {
            return;
        };
        // SEC-050：洪泛转发的中间节点同样留审计。
        let via = self.devices[node].did;
        self.devices[node].audit_forward(self.now_ms, frame.src, frame.dst, via);
        let names: Vec<String> = targets
            .iter()
            .map(|t| self.devices[*t].name.clone())
            .collect();
        self.trace.push(TraceEntry::new(
            self.now_ms,
            "relay_flood",
            &self.devices[node].name.clone(),
            &names.join(","),
            ftype::name(nf.frame_type),
            format!("洪泛转发到 {} 个邻居（剩余跳数 {}）", targets.len(), remaining),
        ));
        for t in targets {
            self.emit_direct(node, t, &nf, &bytes);
        }
    }

}

/// 把帧载荷里的 HOP_LIMIT 减一；耗尽（<=1）返回 None。
/// 缺失时按 `max_hops` 视为初始值。
fn decrement_hop_limit(payload: &[u8], max_hops: u8) -> Option<(Vec<u8>, u32)> {
    let tlvs = decode_tlvs(payload).ok()?;
    let mut found = false;
    let mut remaining = 0u32;
    let mut w = TlvWriter::new();
    for t in &tlvs {
        if t.typ == tlv_type::HOP_LIMIT {
            found = true;
            let v = t.as_u32().unwrap_or(max_hops as u32);
            if v <= 1 {
                return None;
            }
            remaining = v - 1;
            let _ = w.raw_put(t.idx, t.sub, t.typ, &remaining.to_be_bytes());
        } else {
            let _ = w.raw_put(t.idx, t.sub, t.typ, &t.value);
        }
    }
    if !found {
        if max_hops <= 1 {
            return None;
        }
        remaining = max_hops as u32 - 1;
        let _ = w.raw_put(0, 0, tlv_type::HOP_LIMIT, &remaining.to_be_bytes());
    }
    Some((w.finish(), remaining))
}

fn query_id_of(payload: &[u8]) -> u32 {
    decode_tlvs(payload)
        .ok()
        .and_then(|tlvs| {
            tlvs.iter()
                .find(|t| t.typ == tlv_type::QUERY_ID)
                .and_then(|t| t.as_u32())
        })
        .unwrap_or(0)
}

/// 判断 ACK 帧是否携带链路级确认标记（与业务 ACK 区分）。
fn has_link_ack(payload: &[u8]) -> bool {
    decode_tlvs(payload)
        .map(|tlvs| tlvs.iter().any(|t| t.typ == tlv_type::LINK_ACK))
        .unwrap_or(false)
}
