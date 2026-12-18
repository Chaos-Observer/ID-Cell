//! 虚拟时钟与事件队列调度。

use super::World;


#[derive(Debug, Clone)]
pub(super) enum Event {
    /// 设备定时器到期（由设备自身 next_deadline 计算）
    Tick(usize),
    /// 可选周期脉冲（tick_ms > 0 时启用）
    Pulse(usize),
    Deliver {
        to: usize,
        bytes: Vec<u8>,
        limits: crate::link::LinkLimits,
        /// 上一跳设备（中继广播时用于排除回程；直连为 None）。
        from: Option<usize>,
    },
    /// 链路 ACK 超时：按 id 取待确认帧重传或放弃。
    LinkAck(u64),
    /// 共享总线一次传输结束：按仲裁优先级取出下一个等待者。
    BusRelease(usize),
}

#[derive(Debug, Clone)]
pub(super) struct Pending {
    pub(super) at: u64,
    seq: u64,
    pub(super) event: Event,
}

impl World {

    pub(super) fn push_event(&mut self, at: u64, event: Event) {
        let seq = self.seq;
        self.seq += 1;
        self.pending.push(Pending { at, seq, event });
    }

    pub(super) fn pop_before(&mut self, target: u64) -> Option<Pending> {
        let mut best: Option<usize> = None;
        for (i, p) in self.pending.iter().enumerate() {
            if p.at > target {
                continue;
            }
            match best {
                None => best = Some(i),
                Some(b) => {
                    let pb = &self.pending[b];
                    if (p.at, p.seq) < (pb.at, pb.seq) {
                        best = Some(i);
                    }
                }
            }
        }
        best.map(|i| self.pending.swap_remove(i))
    }

    /// 执行一次设备定时器唤醒，并按设备的新需求重新排队。
    pub(super) fn tick_device(&mut self, id: usize) {
        if let Some(device) = self.devices.get_mut(id) {
            let actions = device.tick(self.now_ms);
            self.apply_actions(id, actions);
        }
        self.schedule_wake(id);
    }

    /// 为设备排入下一次唤醒；没有定时任务就不再排队。
    pub(super) fn schedule_wake(&mut self, id: usize) {
        if let Some(deadline) = self.devices.get(id).and_then(|d| d.next_deadline(self.now_ms)) {
            self.push_event(deadline, Event::Tick(id));
        }
    }

    /// 处理不晚于 limit 的一个事件，供场景单步执行和连续推进共用。
    pub fn step_event_until(&mut self, limit: u64) -> bool {
        let Some(p) = self.pop_before(limit.min(self.duration_ms)) else {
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
            Event::Deliver { to, bytes, from, limits } => self.deliver(to, bytes, from, limits),
            Event::LinkAck(id) => self.on_link_ack_timeout(id),
            Event::BusRelease(bus) => self.bus_release(bus),
        }
        true
    }

    pub fn step_event(&mut self) -> bool {
        self.step_event_until(self.duration_ms)
    }

    pub fn advance_to(&mut self, target: u64) {
        let target = target.min(self.duration_ms);
        if target < self.now_ms {
            return;
        }
        while self.step_event_until(target) {}
        self.now_ms = target;
        if self.now_ms >= self.duration_ms {
            self.finished = true;
        }
    }

}
