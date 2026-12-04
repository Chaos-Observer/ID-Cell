//! 世界状态定义与对外操作接口。

use super::bus::BusWait;
use super::medium::MediumView;
use super::metrics::Metrics;
use super::sched::{Event, Pending};
use super::snapshot::FrameView;
use crate::device::{Action, Device, DeviceSpec, Role, RunMode, Stage};
use crate::link::{Link, LinkConfig};
use crate::rng::Rng;
use crate::trace::{TraceEntry, TraceLog};
use idcell_core::{ftype, Did, Frame};
use std::collections::{BTreeMap, VecDeque};


#[derive(Debug, Clone)]
pub struct WorldConfig {
    pub seed: u64,
    pub duration_ms: u64,
    /// 0 = 纯事件驱动（每个设备按自身定时器唤醒）。
    /// >0 = 额外按该周期插入脉冲，用于需要固定采样步长的模型。
    pub tick_ms: u64,
    pub trace_cap: usize,
    /// true 时只有显式连线的设备对之间才能收发；未连线直接丢弃。
    /// 画布编辑器用它实现“像电路一样必须接线才导通”的语义。
    pub require_link: bool,
    /// 广播洪泛 / 中继选路的最大跳数（每经过一个中继算一跳）。
    pub max_hops: u8,
}

impl Default for WorldConfig {
    fn default() -> Self {
        WorldConfig {
            seed: 42,
            duration_ms: 12_000,
            tick_ms: 0,
            trace_cap: 4_000,
            require_link: false,
            max_hops: 6,
        }
    }
}

/// 链路确认时延与重传上限（NFR-026：控制面帧 3 次重传内成功）。
pub const LINK_ACK_TIMEOUT_MS: u64 = 240;
pub const LINK_MAX_RETX: u32 = 3;

/// 已发出、等待链路 ACK 的帧。
pub(super) struct LinkPending {
    from: usize,
    to: Did,
    frame: Frame,
    tries: u32,
}

pub struct World {
    pub now_ms: u64,
    pub duration_ms: u64,
    pub tick_ms: u64,
    pub devices: Vec<Device>,
    pub links: Vec<Link>,
    pub default_link: LinkConfig,
    /// 见 `WorldConfig::require_link`。
    pub require_link: bool,
    /// 见 `WorldConfig::max_hops`。
    pub max_hops: u8,
    pub metrics: Metrics,
    pub trace: TraceLog,
    pub rng: Rng,
    pub finished: bool,
    /// 场景启动前校验发现的问题数（由场景层写入，供断言与界面展示）。
    pub validation_errors: u64,
    pub validation_warns: u64,
    /// 单设备资源估算上限（KB），同样由场景层写入。
    pub budget_ram_kb: f64,
    pub budget_flash_kb: f64,
    pub(super) seq: u64,
    pub(super) pending: Vec<Pending>,
    pub(super) did_map: BTreeMap<Did, usize>,
    pub type_counts: BTreeMap<u8, u64>,
    /// 有序点对的方向队列空闲时刻，模拟带宽受限时的排队
    pub(super) serial: BTreeMap<(usize, usize), u64>,
    /// 最近发出的原始帧（十六进制），供面板做帧级详情
    pub(super) frames: VecDeque<FrameView>,
    /// 广播洪泛去重：`(中继节点, 原始 src, seq, query_id)` → 首次转发时刻。
    /// 按节点去重，保证多跳（网格）逐级转发，同时抑制环路重复。
    pub(super) flood_seen: BTreeMap<(usize, Did, u16, u32), u64>,
    /// 待链路确认的控制面帧。
    pub(super) link_pending: BTreeMap<u64, LinkPending>,
    pub(super) next_link_id: u64,
    /// 共享总线：总线域 → 下一次可发送时刻（整段总线串行复用）。
    pub(super) bus_serial: BTreeMap<usize, u64>,
    /// 共享总线：总线域 → 正在传输的结束时刻。
    pub(super) bus_busy_until: BTreeMap<usize, u64>,
    /// 共享总线：总线域 → 当前占用者。
    pub(super) bus_last_tx: BTreeMap<usize, usize>,
    /// 主从轮询：`(总线域, 从站)` → 点名窗口截止时刻。
    pub(super) bus_poll: BTreeMap<(usize, usize), u64>,
    /// CAN 仲裁等待队列：总线域 → 按仲裁键排序的待发帧。
    pub(super) bus_arb: BTreeMap<usize, Vec<BusWait>>,
    /// 介质传播记录（最近若干条）：谁在什么介质上、什么时刻、发给了谁、谁听到。
    pub(super) medium: VecDeque<MediumView>,
    /// 介质传播累计条数（含被挤出缓存的记录）。
    pub(super) medium_total: u64,
    /// 设备最近一次收到的 AUTH 帧原文，供重放注入。
    pub(super) auth_rx: BTreeMap<usize, Vec<u8>>,
}

impl World {

    pub fn new(cfg: WorldConfig) -> Self {
        World {
            now_ms: 0,
            duration_ms: cfg.duration_ms,
            tick_ms: cfg.tick_ms,
            devices: Vec::new(),
            links: Vec::new(),
            default_link: LinkConfig::default(),
            require_link: cfg.require_link,
            max_hops: cfg.max_hops.max(1),
            metrics: Metrics {
                latency_hist: vec![0u32; 2048],
                ..Metrics::default()
            },
            trace: TraceLog::new(cfg.trace_cap),
            rng: Rng::new(cfg.seed),
            finished: false,
            validation_errors: 0,
            validation_warns: 0,
            budget_ram_kb: 0.0,
            budget_flash_kb: 0.0,
            seq: 1,
            pending: Vec::new(),
            did_map: BTreeMap::new(),
            type_counts: BTreeMap::new(),
            serial: BTreeMap::new(),
            frames: VecDeque::new(),
            flood_seen: BTreeMap::new(),
            link_pending: BTreeMap::new(),
            next_link_id: 1,
            bus_serial: BTreeMap::new(),
            bus_busy_until: BTreeMap::new(),
            bus_last_tx: BTreeMap::new(),
            bus_poll: BTreeMap::new(),
            bus_arb: BTreeMap::new(),
            medium: VecDeque::new(),
            medium_total: 0,
            auth_rx: BTreeMap::new(),
        }
    }

    pub fn add_device(&mut self, spec: DeviceSpec, mode: RunMode) -> usize {
        let id = self.devices.len();
        let did = spec.did;
        self.did_map.insert(did, id);
        let device = Device::new(id, spec, mode);
        self.devices.push(device);
        self.schedule_wake(id);
        if self.tick_ms > 0 {
            self.push_event(0, Event::Pulse(id));
        }
        id
    }

    pub fn add_link(&mut self, a: usize, b: usize, cfg: LinkConfig) {
        self.links.push(Link::new(a, b, cfg));
    }

    pub fn resolve(&self, name: &str) -> Option<usize> {
        self.devices
            .iter()
            .position(|d| d.name == name || d.did.to_hex().eq_ignore_ascii_case(name))
    }

    pub fn device(&self, name: &str) -> Option<&Device> {
        self.resolve(name).map(|i| &self.devices[i])
    }

    pub fn device_mut(&mut self, name: &str) -> Option<&mut Device> {
        self.resolve(name).map(move |i| &mut self.devices[i])
    }

    pub fn run(&mut self) {
        self.advance_to(self.duration_ms);
        self.finished = true;
    }

    /// 推进单个事件（用于面板的“步进”）。
    pub fn step_event(&mut self) -> bool {
        let Some(p) = self.pop_before(u64::MAX) else {
            return false;
        };
        self.now_ms = self.now_ms.max(p.at);
        match p.event {
            Event::Tick(id) => self.tick_device(id),
            Event::Pulse(id) => {
                if let Some(device) = self.devices.get_mut(id) {
                    let actions = device.tick(self.now_ms);
                    self.apply_actions(id, actions);
                }
                let next = self.now_ms + self.tick_ms;
                self.push_event(next, Event::Pulse(id));
            }
            Event::Deliver { to, bytes, from } => self.deliver(to, bytes, from),
            Event::LinkAck(id) => self.on_link_ack_timeout(id),
            Event::BusRelease(bus) => self.bus_release(bus),
        }
        true
    }

    pub(super) fn apply_actions(&mut self, from: usize, actions: Vec<Action>) {
        for action in actions {
            match action {
                Action::Send { to, frame } => {
                    // NFR-026：控制面帧先登记链路确认，超时按退避重传，最多 3 次。
                    // 广播帧不登记（多接收方聚合确认超出链路层职责）。
                    if frame.flags & idcell_core::consts::FLAG_NEEDACK != 0 && !to.is_broadcast() {
                        let id = self.next_link_id;
                        self.next_link_id += 1;
                        self.link_pending.insert(
                            id,
                            LinkPending {
                                from,
                                to,
                                frame: frame.clone(),
                                tries: 0,
                            },
                        );
                        let at = self.now_ms + LINK_ACK_TIMEOUT_MS;
                        self.push_event(at, Event::LinkAck(id));
                    }
                    self.route(from, to, frame)
                }
                Action::LogicWrite {
                    target,
                    index,
                    sub,
                    value,
                    intent,
                } => {
                    let from_name = self.devices[from].name.clone();
                    if let Some(ti) = self.resolve(&target) {
                        self.trace.push(TraceEntry::new(
                            self.now_ms,
                            "logic_write",
                            &from_name,
                            &target,
                            "WRITE",
                            format!("规则下发 {index}/{sub} = {value:.3}（{intent}）"),
                        ));
                        let did = self.devices[ti].did;
                        let actions =
                            self.devices[from].request_write(self.now_ms, did, index, sub, value, &intent);
                        self.apply_actions(from, actions);
                    } else {
                        self.trace.push(TraceEntry::new(
                            self.now_ms,
                            "logic_error",
                            &from_name,
                            &target,
                            "",
                            format!("规则目标设备 {target} 不存在"),
                        ));
                    }
                }
                Action::Trace { kind, peer, detail } => {
                    let from_name = self.devices[from].name.clone();
                    let to_name = self
                        .did_map
                        .get(&peer)
                        .map(|i| self.devices[*i].name.clone())
                        .unwrap_or_else(|| peer.to_hex());
                    self.trace.push(TraceEntry::new(
                        self.now_ms,
                        kind,
                        &from_name,
                        &to_name,
                        "",
                        detail,
                    ));
                }
            }
        }
    }

    /// 链路 ACK 超时：有界重传（指数退避），达上限则放弃并计数（NFR-026）。
    pub(super) fn on_link_ack_timeout(&mut self, id: u64) {
        let Some(mut p) = self.link_pending.remove(&id) else {
            return;
        };
        let from_name = self.devices[p.from].name.clone();
        let to_name = self
            .did_map
            .get(&p.to)
            .map(|i| self.devices[*i].name.clone())
            .unwrap_or_else(|| p.to.to_hex());
        if p.tries >= LINK_MAX_RETX {
            self.metrics.link_drops += 1;
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "link_drop",
                &from_name,
                &to_name,
                ftype::name(p.frame.frame_type),
                format!("链路重传 {} 次仍未确认，放弃", p.tries),
            ));
            return;
        }
        p.tries += 1;
        self.metrics.link_retx += 1;
        let backoff = LINK_ACK_TIMEOUT_MS * (1u64 << p.tries.min(3));
        self.trace.push(TraceEntry::new(
            self.now_ms,
            "link_retx",
            &from_name,
            &to_name,
            ftype::name(p.frame.frame_type),
            format!("未收到链路 ACK，第 {} 次重传", p.tries),
        ));
        let (from, to, frame) = (p.from, p.to, p.frame.clone());
        self.push_event(self.now_ms + backoff, Event::LinkAck(id));
        self.link_pending.insert(id, p);
        self.route(from, to, frame);
    }

    /// 链路 ACK 到达：清除与 (发送方, 对端, TXN) 匹配的待确认帧。
    pub(super) fn clear_link_pending(&mut self, ack_from: Did, ack_to: Did, txn: u16) {
        self.link_pending.retain(|_, p| {
            !(p.to == ack_from && p.frame.src == ack_to && p.frame.txn == txn)
        });
        self.metrics.link_acks += 1;
    }

    // ------------------------------------------------------------ 故障注入与外部操作

    pub fn set_partition(&mut self, a: &str, b: &str, on: bool) -> bool {
        let (Some(ia), Some(ib)) = (self.resolve(a), self.resolve(b)) else {
            return false;
        };
        if let Some(i) = self.link_index(ia, ib) {
            self.links[i].partitioned = on;
        } else {
            let mut link = Link::new(ia, ib, self.default_link.clone());
            link.partitioned = on;
            self.links.push(link);
        }
        self.trace.push(TraceEntry::new(
            self.now_ms,
            if on { "partition" } else { "repair" },
            a,
            b,
            "",
            if on {
                "链路隔离".to_string()
            } else {
                "链路恢复".to_string()
            },
        ));
        true
    }

    pub fn set_device_publishing(&mut self, name: &str, on: bool) -> bool {
        if let Some(i) = self.resolve(name) {
            self.devices[i].publishing = on;
            let label = if on { "恢复发布" } else { "停止发布" };
            self.trace
                .push(TraceEntry::new(self.now_ms, "fault", name, "", "", label.to_string()));
            self.schedule_wake(i);
            true
        } else {
            false
        }
    }

    pub fn set_device_asleep(&mut self, name: &str, on: bool) -> bool {
        if let Some(i) = self.resolve(name) {
            if on {
                // FR-046：休眠前主动声明 OFFLINE，消费侧立即进入失效态。
                let now = self.now_ms;
                let actions = self.devices[i].go_offline(
                    now,
                    idcell_core::consts::offline_reason::POLICY_REJECTED,
                    "进入休眠",
                );
                self.apply_actions(i, actions);
            }
            self.devices[i].set_asleep(on);
            let now = self.now_ms;
            self.devices[i].refresh_state(now);
            let label = if on { "进入休眠" } else { "唤醒" };
            self.trace
                .push(TraceEntry::new(self.now_ms, "fault", name, "", "", label.to_string()));
            self.schedule_wake(i);
            true
        } else {
            false
        }
    }

    pub fn set_device_rx(&mut self, name: &str, on: bool) -> bool {
        if let Some(i) = self.resolve(name) {
            self.devices[i].set_rx_on(on);
            let now = self.now_ms;
            self.devices[i].refresh_state(now);
            let label = if on { "打开接收机" } else { "关闭接收机" };
            self.trace
                .push(TraceEntry::new(self.now_ms, "fault", name, "", "", label.to_string()));
            self.schedule_wake(i);
            true
        } else {
            false
        }
    }

    /// 电源开关：断电后设备停止收发与所有定时行为。
    pub fn set_device_power(&mut self, name: &str, on: bool) -> bool {
        if let Some(i) = self.resolve(name) {
            if !on {
                // FR-046：断电前尽力主动声明 OFFLINE。
                let now = self.now_ms;
                let actions = self.devices[i].go_offline(
                    now,
                    idcell_core::consts::offline_reason::LINK_DOWN,
                    "断电",
                );
                self.apply_actions(i, actions);
            }
            self.devices[i].set_power(on);
            let now = self.now_ms;
            self.devices[i].refresh_state(now);
            let label = if on { "上电" } else { "断电" };
            self.trace
                .push(TraceEntry::new(self.now_ms, "fault", name, "", "", label.to_string()));
            self.schedule_wake(i);
            true
        } else {
            false
        }
    }

    /// 注入采集通道故障：1=卡值 2=失效 3=漂移(单位/秒) 4=跳变(偏移量)。
    pub fn set_sensor_fault(
        &mut self,
        name: &str,
        index: u16,
        sub: u8,
        mode: u8,
        value: f64,
    ) -> bool {
        if let Some(i) = self.resolve(name) {
            self.devices[i].set_sensor_fault(self.now_ms, index, sub, mode, value);
            let label = match mode {
                1 => "采集通道卡值",
                2 => "采集通道失效",
                3 => "采集通道漂移",
                4 => "采集通道跳变",
                _ => "采集通道故障",
            };
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "sensor",
                name,
                "",
                "",
                format!("{label}（{index}.{sub}，参数 {value}）"),
            ));
            true
        } else {
            false
        }
    }

    /// 清除采集通道故障。
    pub fn clear_sensor_fault(&mut self, name: &str, index: u16, sub: u8) -> bool {
        if let Some(i) = self.resolve(name) {
            self.devices[i].clear_sensor_fault(self.now_ms, index, sub);
            self.trace.push(TraceEntry::new(
                self.now_ms,
                "sensor",
                name,
                "",
                "",
                format!("采集通道恢复（{index}.{sub}）"),
            ));
            true
        } else {
            false
        }
    }

    /// 查询设备点位当前报警等级（0=正常 1=低低 2=低 3=高 4=高高）。
    pub fn alarm_level(&self, name: &str, index: u16, sub: u8) -> u8 {
        self.resolve(name)
            .map(|i| self.devices[i].alarm_level(index, sub))
            .unwrap_or(0)
    }

    /// 点位历史采样条数。
    pub fn history_count(&self, name: &str, index: u16, sub: u8) -> u64 {
        self.resolve(name)
            .and_then(|i| self.devices[i].hist.get(&(index, sub)))
            .map(|h| h.len() as u64)
            .unwrap_or(0)
    }

    /// 点位历史均值（窗口内全部采样）。
    pub fn history_avg(&self, name: &str, index: u16, sub: u8) -> f64 {
        let Some(h) = self
            .resolve(name)
            .and_then(|i| self.devices[i].hist.get(&(index, sub)))
        else {
            return 0.0;
        };
        if h.is_empty() {
            return 0.0;
        }
        h.iter().map(|p| p.value).sum::<f64>() / h.len() as f64
    }

    pub fn request_read(&mut self, consumer: &str, provider: &str, index: u16, sub: u8) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(consumer), self.resolve(provider)) else {
            return false;
        };
        let peer = self.devices[pi].did;
        let actions = self.devices[ci].request_read(self.now_ms, peer, index, sub);
        self.apply_actions(ci, actions);
        true
    }

    pub fn request_write(
        &mut self,
        consumer: &str,
        provider: &str,
        index: u16,
        sub: u8,
        value: f64,
        intent: &str,
    ) -> bool {
        self.request_write_in(consumer, provider, index, sub, value, "", intent)
    }

    /// 带来源单位的写入：提供方做应用层单位换算。
    pub fn request_write_in(
        &mut self,
        consumer: &str,
        provider: &str,
        index: u16,
        sub: u8,
        value: f64,
        unit: &str,
        intent: &str,
    ) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(consumer), self.resolve(provider)) else {
            return false;
        };
        let peer = self.devices[pi].did;
        let actions = self
            .devices[ci]
            .request_write_in(self.now_ms, peer, index, sub, value, unit, intent);
        self.apply_actions(ci, actions);
        true
    }

    /// 面板写值（开关 / 加减调节）。
    ///
    /// 优先挑一台与该提供者已处于 ACTIVE 的消费者，按协议发 WRITE（带 owner_token）；
    /// 现场没有在线控制器时退化为上位机本地置值，并在事件流里留下 `panel_write` 记录。
    /// 直接向设备注入一帧原始帧，用于验证未知类型/未支持标志的拒绝路径。
    pub fn inject_raw_frame(&mut self, device: &str, peer: &str, ftype: u8, flags: u8) -> bool {
        let (Some(di), Some(pi)) = (self.resolve(device), self.resolve(peer)) else {
            return false;
        };
        let mut f = Frame::default();
        f.prof = self.devices[pi].prof;
        f.flags = flags;
        f.frame_type = ftype;
        f.seq = 1;
        f.txn = 1;
        f.src = self.devices[pi].did;
        f.dst = self.devices[di].did;
        f.ts_us = self.now_ms * 1000;
        let actions = self.devices[di].on_frame(self.now_ms, f);
        self.apply_actions(di, actions);
        true
    }

    pub fn panel_write(
        &mut self,
        provider: &str,
        index: u16,
        sub: u8,
        value: f64,
        intent: &str,
    ) -> Result<String, String> {
        let pi = self
            .resolve(provider)
            .ok_or_else(|| format!("设备 {provider} 不存在"))?;
        let name = self.devices[pi].name.clone();
        let did = self.devices[pi].did;
        if self.finished {
            return Err("仿真已结束，请重置后再写入".into());
        }
        let cap = self.devices[pi]
            .cap(index, sub)
            .cloned()
            .ok_or_else(|| format!("{name} 没有能力点 {index}/{sub}"))?;
        if !cap.writable() {
            return Err(format!("{name} 的能力点 {index}/{sub} 不可写"));
        }
        if value < cap.range.0 || value > cap.range.1 {
            return Err(format!(
                "值 {value} 超出量程 [{}, {}]",
                cap.range.0, cap.range.1
            ));
        }
        let controller = self.devices.iter().position(|d| {
            d.id != pi
                && d.sessions
                    .get(&did)
                    .map(|s| s.stage == Stage::Active && s.role == Role::Consumer)
                    .unwrap_or(false)
        });
        if let Some(ci) = controller {
            let ctrl = self.devices[ci].name.clone();
            let actions = self.devices[ci].request_write(
                self.now_ms,
                did,
                index,
                sub,
                value,
                intent,
            );
            self.apply_actions(ci, actions);
            return Ok(format!("{ctrl} → {name}：WRITE {index}/{sub} = {value:.3}"));
        }
        let p = self.devices[pi]
            .points
            .entry((index, sub))
            .or_insert(crate::device::PointState {
                value: 0.0,
                ts_ms: self.now_ms,
                quality: idcell_core::consts::quality::GOOD,
            });
        p.value = value;
        p.ts_ms = self.now_ms;
        p.quality = idcell_core::consts::quality::GOOD;
        self.trace.push(TraceEntry::new(
            self.now_ms,
            "panel_write",
            &name,
            "",
            "",
            format!("上位机本地置值 {index}/{sub} = {value:.3}（{intent}）"),
        ));
        Ok(format!("{name}：本地置值 {index}/{sub} = {value:.3}"))
    }

    /// 运行中重新协商发布周期（不改绑定）。
    pub fn request_renegotiate(&mut self, consumer: &str, provider: &str, want_ms: u32) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(consumer), self.resolve(provider)) else {
            return false;
        };
        let peer = self.devices[pi].did;
        let actions = self.devices[ci].request_renegotiate(self.now_ms, peer, want_ms);
        self.apply_actions(ci, actions);
        true
    }

    /// 运行中退订。
    pub fn request_unsubscribe(
        &mut self,
        consumer: &str,
        provider: &str,
        index: u16,
        sub: u8,
    ) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(consumer), self.resolve(provider)) else {
            return false;
        };
        let peer = self.devices[pi].did;
        let actions = self.devices[ci].request_unsubscribe(self.now_ms, peer, index, sub);
        self.apply_actions(ci, actions);
        true
    }

    /// 发起可靠/普通组播声明（FR-070）。
    pub fn request_group_declare(
        &mut self,
        device: &str,
        gid: u16,
        expected: &[&str],
        timeout_ms: u32,
        mode: u8,
        epoch: u32,
    ) -> bool {
        if self.finished {
            return false;
        }
        let Some(di) = self.resolve(device) else {
            return false;
        };
        let mut members = Vec::new();
        for name in expected {
            let Some(mi) = self.resolve(name) else {
                return false;
            };
            members.push(self.devices[mi].did);
        }
        let actions =
            self.devices[di].request_group_declare(self.now_ms, gid, members, timeout_ms, mode, epoch);
        self.apply_actions(di, actions);
        true
    }

    /// 发起 CONFIG 配置项修改（FR-065）。
    pub fn request_config(
        &mut self,
        device: &str,
        peer: &str,
        index: u16,
        sub: u8,
        new_perm: u8,
        intent: &str,
    ) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(device), self.resolve(peer)) else {
            return false;
        };
        let peer_did = self.devices[pi].did;
        let actions =
            self.devices[ci].request_config(self.now_ms, peer_did, index, sub, new_perm, intent);
        self.apply_actions(ci, actions);
        true
    }

    /// 发起入网/配网请求（PROVISION，SEC-025 HMAC 保护）。
    pub fn request_provision(
        &mut self,
        device: &str,
        peer: &str,
        gid: u16,
        intent: &str,
    ) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(device), self.resolve(peer)) else {
            return false;
        };
        let peer_did = self.devices[pi].did;
        let actions = self.devices[ci].request_provision(self.now_ms, peer_did, gid, intent);
        self.apply_actions(ci, actions);
        true
    }

    /// 下发命令（FR-039：CMD → ACK → DONE）。
    #[allow(clippy::too_many_arguments)]
    pub fn request_command(
        &mut self,
        device: &str,
        peer: &str,
        index: u16,
        sub: u8,
        exec_ms: u32,
        fail: bool,
        intent: &str,
    ) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(device), self.resolve(peer)) else {
            return false;
        };
        let peer_did = self.devices[pi].did;
        let actions = self.devices[ci].request_command(
            self.now_ms,
            peer_did,
            index,
            sub,
            exec_ms,
            fail,
            intent,
        );
        self.apply_actions(ci, actions);
        true
    }

    /// 发起查询（Zenoh 风格）：默认广播，`peer` 非空时定向到单个提供者。
    pub fn request_query(
        &mut self,
        device: &str,
        peer: &str,
        selector: &str,
        mode: u8,
        hop_limit: u32,
    ) -> bool {
        if self.finished {
            return false;
        }
        let Some(ci) = self.resolve(device) else {
            return false;
        };
        let target = if peer.is_empty() {
            Did::broadcast()
        } else {
            match self.resolve(peer) {
                Some(pi) => self.devices[pi].did,
                None => return false,
            }
        };
        let actions = self.devices[ci].request_query(self.now_ms, target, selector, mode, hop_limit);
        self.apply_actions(ci, actions);
        // 查询会话有自己的截止时间，必须让发起设备重新进入定时器。
        self.schedule_wake(ci);
        true
    }

    // ------------------------------------------------------------ 查询

    pub fn stage_of(&self, device: &str, peer: &str) -> Option<Stage> {
        let d = self.device(device)?;
        let p = self.device(peer)?;
        d.sessions.get(&p.did).map(|s| s.stage)
    }

    /// 设备协议档：0=STD，1=RT。
    pub fn device_prof(&self, device: &str) -> Option<u8> {
        self.device(device).map(|d| d.prof)
    }

    pub fn session_role(&self, device: &str, peer: &str) -> Option<Role> {
        let d = self.device(device)?;
        let p = self.device(peer)?;
        d.sessions.get(&p.did).map(|s| s.role)
    }

    pub fn received_value(&self, device: &str, index: u16, sub: u8) -> Option<(f64, bool, u8)> {
        let d = self.device(device)?;
        d.recv.get(&(index, sub)).map(|v| (v.value, v.stale, v.quality))
    }

    /// 收到点值的数据来源标记（0=本地直采，1=网关转发，2=计算生成…）。
    pub fn received_prov(&self, device: &str, index: u16, sub: u8) -> Option<u8> {
        let d = self.device(device)?;
        d.recv.get(&(index, sub)).map(|v| v.prov)
    }

    /// 某设备对 peer 的会话是否走了描述缓存复用路径（FR-028）。
    pub fn session_resumed(&self, device: &str, peer: &str) -> bool {
        let Some(d) = self.device(device) else {
            return false;
        };
        let Some(p) = self.device(peer) else {
            return false;
        };
        d.sessions.get(&p.did).map(|s| s.resumed).unwrap_or(false)
    }

    /// 某设备对 peer 的契约（协商结果），供 contract 断言读取（FR-090）。
    pub fn contract_of(&self, device: &str, peer: &str) -> Option<&crate::device::Contract> {
        let d = self.device(device)?;
        let p = self.device(peer)?;
        d.sessions.get(&p.did).and_then(|s| s.contract.as_ref())
    }

    /// 最近一次读数补偿偏移的绝对值（ns）。
    pub fn clock_offset_abs_ns(&self) -> u64 {
        self.devices
            .iter()
            .flat_map(|d| d.sessions.values())
            .map(|s| s.clock_offset_ns.unsigned_abs())
            .max()
            .unwrap_or(0)
    }

    /// 单跳时钟测量：消费方读提供方的 0xFE00（FR-109）。
    pub fn probe_clock(&mut self, consumer: &str, provider: &str) -> bool {
        let (Some(ci), Some(pi)) = (self.resolve(consumer), self.resolve(provider)) else {
            return false;
        };
        let peer = self.devices[pi].did;
        let now = self.now_ms;
        let actions = self.devices[ci].request_clock_probe(now, peer);
        self.apply_actions(ci, actions);
        true
    }

    /// 把之前捕获的 AUTH 帧原样重放给该设备（跳过链路去重），验证 nonce 防重放。
    pub fn replay_auth(&mut self, device: &str) -> bool {
        let Some(di) = self.resolve(device) else {
            return false;
        };
        let Some(bytes) = self.auth_rx.get(&di).cloned() else {
            return false;
        };
        let key = self.devices[di].key.clone();
        let Ok((frame, _)) = Frame::decode_with_key(&bytes, Some(&key)) else {
            return false;
        };
        let now = self.now_ms;
        let actions = self.devices[di].on_frame_replay(now, frame);
        self.apply_actions(di, actions);
        true
    }

    /// 负例注入：让 provider 向 consumer 补发一条未标 history 的历史事件（FR-071）。
    pub fn inject_unmarked_history(&mut self, provider: &str, consumer: &str) -> bool {
        let (Some(pi), Some(ci)) = (self.resolve(provider), self.resolve(consumer)) else {
            return false;
        };
        let peer = self.devices[ci].did;
        let now = self.now_ms;
        let actions = self.devices[pi].emit_unmarked_history(now, peer);
        self.apply_actions(pi, actions);
        self.schedule_wake(pi);
        true
    }

    /// 让设备以指定原因码主动离网，用于七种离线原因的可区分性验证（NFR-042）。
    pub fn force_offline(&mut self, device: &str, code: u8) -> bool {
        let Some(di) = self.resolve(device) else {
            return false;
        };
        let now = self.now_ms;
        let name = idcell_core::consts::offline_reason::name(code);
        let actions = self.devices[di].go_offline(now, code, name);
        self.apply_actions(di, actions);
        self.schedule_wake(di);
        true
    }

    /// 收到的离线事件按原因码归类计数（NFR-042）。
    pub fn offline_reason_count(&self, code: u8) -> u64 {
        let idx = code as usize;
        self.devices
            .iter()
            .map(|d| d.counters.offline_reason_counts.get(idx).copied().unwrap_or(0))
            .sum()
    }

    /// 某设备最近一次收到 OFFLINE 的原因码与最后成功交互时刻（NFR-042）。
    pub fn last_offline(&self, device: &str) -> Option<(u8, u64)> {
        let d = self.device(device)?;
        d.last_offline_reason.map(|c| (c, d.last_offline_ok_ms))
    }

    /// 触发本机凭证轮换（SEC-049）。
    pub fn rotate_credential(&mut self, device: &str) -> bool {
        let Some(di) = self.resolve(device) else {
            return false;
        };
        let now = self.now_ms;
        let actions = self.devices[di].rotate_credential(now);
        self.apply_actions(di, actions);
        self.schedule_wake(di);
        true
    }

    /// 触发本机凭证撤销（SEC-049）。
    pub fn revoke_credential(&mut self, device: &str) -> bool {
        let Some(di) = self.resolve(device) else {
            return false;
        };
        let now = self.now_ms;
        let actions = self.devices[di].revoke_credential(now);
        self.apply_actions(di, actions);
        self.schedule_wake(di);
        true
    }

    /// 模拟审计写入失败（SEC-051）：业务不中断，失败被计数。
    pub fn set_audit_fail(&mut self, device: &str, fail: bool) -> bool {
        let Some(di) = self.resolve(device) else {
            return false;
        };
        self.devices[di].set_audit_fail(fail);
        true
    }

    /// 导出本机审计（JSON Lines，离线可读，SEC-051/052）。
    pub fn audit_export(&self) -> String {
        let mut s = String::new();
        for d in &self.devices {
            for e in &d.audit {
                s.push_str(&e.to_json());
                s.push('\n');
            }
        }
        s
    }

    /// 指定操作类型的审计条目数（SEC-049）。
    pub fn audit_op_count(&self, op: u8) -> u64 {
        self.devices
            .iter()
            .map(|d| d.audit.iter().filter(|e| e.operation == op).count() as u64)
            .sum()
    }

    /// 指定设备上的审计条目数（SEC-050 逐跳留痕）。
    pub fn audit_device_count(&self, device: &str) -> u64 {
        self.device(device).map(|d| d.audit.len() as u64).unwrap_or(0)
    }

    /// 以某设备为发起方（source_id）的审计条目数，覆盖“只记源设备不记中间节点”的缺口（SEC-050）。
    pub fn audit_actor_count(&self, device: &str) -> u64 {
        let Some(d) = self.device(device) else {
            return 0;
        };
        let did = d.did;
        self.devices
            .iter()
            .map(|dev| dev.audit.iter().filter(|e| e.actor == did).count() as u64)
            .sum()
    }

    /// 审计写入失败累计次数（SEC-051）。
    pub fn audit_failures_total(&self) -> u64 {
        self.devices.iter().map(|d| d.audit_failures).sum()
    }

    /// 五要素不完整的审计条目数，正常应为 0（SEC-049）。
    pub fn audit_incomplete_total(&self) -> u64 {
        self.devices
            .iter()
            .flat_map(|d| d.audit.iter())
            .filter(|e| !e.complete())
            .count() as u64
    }

    /// 导出文本中命中密钥材料（key/nonce/hmac）的次数，正常应为 0（SEC-051）。
    pub fn audit_secret_hits(&self) -> u64 {
        let export = self.audit_export();
        let mut hits = 0;
        for d in &self.devices {
            if !d.key.is_empty() {
                let text = String::from_utf8_lossy(&d.key);
                if !text.is_empty() {
                    hits += export.matches(text.as_ref()).count() as u64;
                }
            }
        }
        hits
            + export.matches("\"nonce\"").count() as u64
            + export.matches("\"hmac\"").count() as u64
    }

    /// 某设备最近一次查询聚合到的应答条数（断言/接口用）。
    pub fn query_reply_count(&self, device: &str) -> u64 {
        self.device(device)
            .map(|d| d.queries.values().map(|q| q.replies.len() as u64).sum())
            .unwrap_or(0)
    }

    /// 介质传播累计条数（断言/接口用）。
    pub fn medium_total(&self) -> u64 {
        self.medium_total
    }

    pub fn trace_jsonl(&self) -> String {
        let mut s = String::new();
        for e in self.trace.entries() {
            s.push_str(&e.to_json());
            s.push('\n');
        }
        s
    }

}
