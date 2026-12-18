//! 共享总线：CAN 仲裁与 RS-485 主从轮询。

use super::sched::Event;
use super::World;
use crate::link::is_bus_media;
use crate::trace::TraceEntry;
use idcell_core::ftype;


/// CAN 总线上等待仲裁的一帧。
#[derive(Debug, Clone)]
pub(super) struct BusWait {    /// 仲裁键：数值越小优先级越高。
    pub(super) arb: u32,
    /// 入队顺序，用于同优先级先到先发。
    pub(super) order: u64,
    pub(super) from: usize,
    pub(super) to: usize,
    pub(super) bytes: Vec<u8>,
    pub(super) limits: crate::link::LinkLimits,
    pub(super) ftype: u8,
    pub(super) fseq: u16,
    /// 原始源的关联 ID，重发时保持不变。
    pub(super) trace: u32,
    /// 是否为 CAN 仲裁队列（决定介质记录里的结果与统计口径）。
    pub(super) can: bool,
    pub(super) tx_ms: u64,
    /// 链路基础时延（不含排队与发送）。
    pub(super) base_delay: u64,
    pub(super) queued_at: u64,
}

pub(super) const BUS_QUEUE_CAP: usize = 512;

impl World {

    /// CAN 仲裁键：数值越小越优先（控制帧 > 会话帧 > 数据帧，再比设备优先级与 DID）。
    pub(super) fn frame_arb(&self, from: usize, ft: u8, _fseq: u16) -> u32 {
        let class: u32 = match ft {
            ftype::ACK | ftype::DONE | ftype::ERROR | ftype::PREEMPT | ftype::LEASE => 0,
            ftype::READ | ftype::EVENT => 2,
            _ => 1,
        };
        let pri = self.devices.get(from).map(|d| d.bus_priority).unwrap_or(16) as u32;
        let did = self.devices.get(from).map(|d| d.did.to_u64()).unwrap_or(0) as u32;
        (class << 24) | ((pri & 0xFF) << 16) | (did & 0xFFFF)
    }

    /// 总线一次传输结束：取出下一个等待帧继续发送。
    /// CAN 按仲裁键排序；其它共享总线按「控制面优先、同级先到先发」。
    pub(super) fn bus_release(&mut self, bus: usize) {
        let Some(wait) = self.pop_bus_wait(bus) else {
            return;
        };
        let now = self.now_ms;
        let (cfg, _) = self.link_config(wait.from, wait.to);
        let mut start = now;
        if wait.can {
            self.metrics.bus_arb_won += 1;
        } else {
            // 半双工：帧间静默 + 收发转向 + 发送方自听。
            start += cfg.inter_frame_ms as u64;
            if let Some(prev) = self.bus_last_tx.get(&bus).copied() {
                if prev != wait.from && cfg.turnaround_ms > 0 {
                    start += cfg.turnaround_ms as u64;
                    self.metrics.bus_turnarounds += 1;
                }
            }
            if cfg.echo {
                self.metrics.bus_echoes += 1;
            }
        }
        let waited = start.saturating_sub(wait.queued_at);
        self.metrics.link_queue_ms += start.saturating_sub(now);
        self.metrics.bus_wait_ms += waited;
        if !wait.can {
            if wait.arb == 0 {
                self.metrics.plane_wait_control_ms += waited;
                self.metrics.plane_wait_control_max_ms =
                    self.metrics.plane_wait_control_max_ms.max(waited);
            } else {
                self.metrics.plane_wait_data_ms += waited;
            }
        }
        let end = start + wait.tx_ms;
        self.bus_busy_until.insert(bus, end);
        self.bus_serial.insert(bus, end);
        self.bus_last_tx.insert(bus, wait.from);
        self.metrics.bus_busy_ms += wait.tx_ms;
        if let Some(li) = self.link_index(wait.from, wait.to) {
            self.links[li].busy_ms += wait.tx_ms;
        }
        let from_name = self.devices[wait.from].name.clone();
        let to_name = self.devices[wait.to].name.clone();
        let media = self.bus_media(bus);
        self.count_tx(wait.from, wait.to, wait.bytes.len(), wait.ftype);
        self.record_medium(
            start,
            &media,
            true,
            &from_name,
            &to_name,
            wait.ftype,
            wait.fseq,
            wait.trace,
            wait.bytes.len(),
            wait.arb,
            waited,
            wait.tx_ms,
            if wait.can { "arb_won" } else { "ok" },
            Some(bus),
            wait.to,
        );
        let kind = if wait.can { "bus_arb_grant" } else { "bus_grant" };
        let detail = if wait.can {
            format!("仲裁 ID 0x{:X} 获得总线，排队 {} ms", wait.arb, waited)
        } else {
            format!(
                "总线调度放行（{}面），排队 {} ms",
                if wait.arb == 0 { "控制" } else { "数据" },
                waited
            )
        };
        self.trace.push(TraceEntry {
            t_ms: start,
            kind: kind.into(),
            from: from_name,
            to: to_name,
            ftype: ftype::name(wait.ftype).into(),
            seq: wait.fseq,
            trace: wait.trace,
            detail,
        });
        self.push_event(
            end + wait.base_delay,
            Event::Deliver {
                to: wait.to,
                limits: wait.limits,
                bytes: wait.bytes,
                from: Some(wait.from),
            },
        );
        // 无论队列当前是否为空都排一次释放事件：
        // 传输期间新到达的帧可能刚入队，需要在该次传输结束后继续仲裁。
        self.push_event(end, Event::BusRelease(bus));
    }

    fn pop_bus_wait(&mut self, bus: usize) -> Option<BusWait> {
        let q = self.bus_arb.get_mut(&bus)?;
        let idx = q
            .iter()
            .enumerate()
            .min_by_key(|(_, w)| (w.arb, w.order))
            .map(|(i, _)| i)?;
        Some(q.remove(idx))
    }

    /// 查找总线域对应的介质名。
    fn bus_media(&self, bus: usize) -> String {
        let map = self.bus_domains();
        self.links
            .iter()
            .find(|l| {
                !l.partitioned
                    && is_bus_media(&l.cfg.media)
                    && (map.get(&l.a) == Some(&bus) || map.get(&l.b) == Some(&bus))
            })
            .map(|l| l.cfg.media.clone())
            .unwrap_or_else(|| "can".to_string())
    }

}
