//! 介质传播记录。

use super::route::trace_of;
use super::World;
use crate::link::is_bus_media;
use crate::trace::json_escape;
use idcell_core::{ftype, Frame};


/// 介质传播视图：帧何时真正出现在介质上、谁发的、谁听得到。
#[derive(Debug, Clone)]
pub struct MediumView {
    pub t_ms: u64,
    pub media: String,
    /// 是否为共享总线（总线上的所有挂接设备都能听到）。
    pub bus: bool,
    pub from: String,
    pub to: String,
    pub ftype: String,
    pub seq: u16,
    /// 帧关联 ID：中继多跳时保持不变，可据此串起整条路径。
    pub trace: u32,
    pub len: usize,
    /// CAN 仲裁键（越低优先级越高）；非 CAN 为 0。
    pub arb: u32,
    /// 上介质前的等待时间（排队/仲裁/转向）。
    pub wait_ms: u64,
    /// 介质占用时长。
    pub tx_ms: u64,
    /// ok / arb_won / drop / poll_reject
    pub result: String,
    /// 听得到该帧的设备列表（总线为整段，点对点为接收方）。
    pub heard: String,
}

impl MediumView {
    pub(super) fn to_json(&self) -> String {
        format!(
            "{{\"t\":{},\"media\":\"{}\",\"bus\":{},\"from\":\"{}\",\"to\":\"{}\",\"type\":\"{}\",\"seq\":{},\"trace\":{},\"len\":{},\"arb\":{},\"wait_ms\":{},\"tx_ms\":{},\"result\":\"{}\",\"heard\":\"{}\"}}",
            self.t_ms,
            json_escape(&self.media),
            self.bus,
            json_escape(&self.from),
            json_escape(&self.to),
            json_escape(&self.ftype),
            self.seq,
            self.trace,
            self.len,
            self.arb,
            self.wait_ms,
            self.tx_ms,
            json_escape(&self.result),
            json_escape(&self.heard)
        )
    }
}

impl World {

    /// 记录一条介质传播：谁在何时、通过什么介质、发给了谁、哪些设备听得到。
    /// 记录一次“没能上介质”的尝试，便于在面板里看到帧在哪里被拦下。
    pub(super) fn record_drop_medium(
        &mut self,
        a: usize,
        b: usize,
        frame: &Frame,
        bytes: &[u8],
        media: &str,
        result: &str,
    ) {
        let from_name = self.devices[a].name.clone();
        let to_name = self.devices[b].name.clone();
        let bus_id = if is_bus_media(media) {
            let map = self.bus_domains();
            map.get(&b).copied()
        } else {
            None
        };
        self.record_medium(
            self.now_ms,
            media,
            bus_id.is_some(),
            &from_name,
            &to_name,
            frame.frame_type,
            frame.seq,
            trace_of(frame),
            bytes.len(),
            0,
            0,
            0,
            result,
            bus_id,
            b,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_medium(
        &mut self,
        t_ms: u64,
        media: &str,
        bus: bool,
        from: &str,
        to: &str,
        ft: u8,
        seq: u16,
        trace: u32,
        len: usize,
        arb: u32,
        wait_ms: u64,
        tx_ms: u64,
        result: &str,
        bus_id: Option<usize>,
        target: usize,
    ) {
        let heard = match bus_id {
            Some(id) => {
                let map = self.bus_domains();
                self.devices
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| map.get(i) == Some(&id))
                    .map(|(_, d)| d.name.clone())
                    .collect::<Vec<_>>()
                    .join(",")
            }
            None => self
                .devices
                .get(target)
                .map(|d| d.name.clone())
                .unwrap_or_default(),
        };
        if self.medium.len() >= 240 {
            self.medium.pop_front();
        }
        self.medium.push_back(MediumView {
            t_ms,
            media: media.to_string(),
            bus,
            from: from.to_string(),
            to: to.to_string(),
            ftype: ftype::name(ft).to_string(),
            seq,
            trace,
            len,
            arb,
            wait_ms,
            tx_ms,
            result: result.to_string(),
            heard,
        });
        self.medium_total += 1;
        if !matches!(result, "ok" | "arb_won") {
            self.metrics.medium_drops += 1;
        }
    }

}
