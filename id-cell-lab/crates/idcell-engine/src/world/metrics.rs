//! 指标定义与累计计数访问。

use super::World;
use idcell_core::ftype;


#[derive(Debug, Clone, Default)]
pub struct Metrics {
    pub frames_tx: u64,
    pub frames_rx: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub drops: u64,
    pub duplicated: u64,
    pub crc_errors: u64,
    pub latency_samples: u64,
    pub latency_sum_ms: u64,
    pub latency_max_ms: u64,
    pub latency_sum_sq: f64,
    pub link_extra_ms: u64,
    /// 排队造成的额外等待（带宽受限时）
    pub link_queue_ms: u64,
    /// 1ms 粒度时延直方图，末桶为溢出
    pub latency_hist: Vec<u32>,
    /// 控制面帧的链路级重传次数（NFR-026）
    pub link_retx: u64,
    /// 已收到的链路级 ACK
    pub link_acks: u64,
    /// 重传达到上限仍未确认、被放弃的帧
    pub link_drops: u64,
    /// 共享总线争用次数（多主同时发送 / 从站抢发）。
    pub bus_contention: u64,
    /// 因总线忙而排队等待的次数。
    pub bus_deferrals: u64,
    /// 主从轮询窗口外抢发、被总线拒绝的帧数。
    pub bus_poll_drops: u64,
    /// 总线累计占用时间（ms），用于算负载率。
    pub bus_busy_ms: u64,
    /// CAN 仲裁获胜（高优先级先拿到总线）的次数。
    pub bus_arb_won: u64,
    /// CAN 仲裁落败（因更高优先级帧先发而等待）的次数。
    pub bus_arb_lost: u64,
    /// 总线排队累计等待时间（ms）。
    pub bus_wait_ms: u64,
    /// RS-485 收发方向切换次数（主从应答往返）。
    pub bus_turnarounds: u64,
    /// 半双工自发自收的帧数（仅介质层记录，不投递给协议）。
    pub bus_echoes: u64,
    /// 经过交换/星型中心转发的跳数（存储转发时延）。
    pub switched_hops: u64,
    /// 单播累计链路跳数（直连 1 跳，中继按跳累加）。
    pub unicast_hops: u64,
    /// 介质层被拦下的帧数（隔离/MTU/丢包/轮询拒绝）。
    pub medium_drops: u64,
    /// 控制面帧在总线队列里的累计等待（ms）。
    pub plane_wait_control_ms: u64,
    /// 单条控制面帧的最长等待（ms），用于判断是否被数据面顶住。
    pub plane_wait_control_max_ms: u64,
    /// 数据面帧在总线队列里的累计等待（ms）。
    pub plane_wait_data_ms: u64,
    /// 总线队列溢出被丢弃的帧数。
    pub bus_queue_drops: u64,
}

impl Metrics {
    pub fn avg_latency_ms(&self) -> f64 {
        if self.latency_samples == 0 {
            0.0
        } else {
            self.latency_sum_ms as f64 / self.latency_samples as f64
        }
    }

    pub fn drop_rate(&self) -> f64 {
        let total = self.frames_tx + self.drops;
        if total == 0 {
            0.0
        } else {
            self.drops as f64 / total as f64
        }
    }

    /// 时延分位数（p ∈ 0..=1），基于直方图，误差不超过 1ms。
    pub fn percentile_ms(&self, p: f64) -> f64 {
        let total: u64 = self.latency_hist.iter().map(|v| *v as u64).sum();
        if total == 0 {
            return 0.0;
        }
        let rank = ((total as f64) * p.clamp(0.0, 1.0)).ceil() as u64;
        let mut acc = 0u64;
        for (i, v) in self.latency_hist.iter().enumerate() {
            acc += *v as u64;
            if acc >= rank.max(1) {
                return i as f64;
            }
        }
        self.latency_max_ms as f64
    }

    /// 时延抖动（总体标准差，ms）
    pub fn jitter_ms(&self) -> f64 {
        if self.latency_samples == 0 {
            return 0.0;
        }
        let n = self.latency_samples as f64;
        let mean = self.latency_sum_ms as f64 / n;
        let var = (self.latency_sum_sq / n - mean * mean).max(0.0);
        var.sqrt()
    }

    /// 平均吞吐（kbps），按已运行时长折算。
    pub fn throughput_kbps(&self, elapsed_ms: u64) -> f64 {
        if elapsed_ms == 0 {
            return 0.0;
        }
        (self.bytes_rx as f64 * 8.0) / elapsed_ms as f64
    }
}

impl World {

    pub fn total_alarms_raised(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.alarms_raised).sum()
    }

    pub fn total_alarms_cleared(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.alarms_cleared).sum()
    }

    pub fn total_binds_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.binds_ok).sum()
    }

    pub fn total_binds_fail(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.binds_fail).sum()
    }

    pub fn total_resumes_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.resumes_ok).sum()
    }

    pub fn total_group_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.group_ok).sum()
    }

    pub fn total_group_missing(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.group_missing).sum()
    }

    pub fn total_group_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.group_rejects).sum()
    }

    pub fn total_config_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.config_ok).sum()
    }

    pub fn total_config_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.config_rejects).sum()
    }

    pub fn total_reneg_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.reneg_ok).sum()
    }

    pub fn total_cmds_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.cmds_sent).sum()
    }

    pub fn total_cmd_acks(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.cmd_acks).sum()
    }

    pub fn total_done_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.done_rx).sum()
    }

    pub fn total_done_errors(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.done_errors).sum()
    }

    pub fn total_commands_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.commands_rx).sum()
    }

    pub fn total_done_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.done_sent).sum()
    }

    pub fn total_link_ack_tx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.link_ack_tx).sum()
    }

    pub fn total_dup_drops(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.dup_drops).sum()
    }

    pub fn total_provision_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.provision_sent).sum()
    }

    pub fn total_actuator_moves(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.actuator_moves).sum()
    }

    pub fn total_state_changes(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.state_changes).sum()
    }

    pub fn total_provision_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.provision_ok).sum()
    }

    pub fn total_provision_rejects(&self) -> u64 {
        self.devices
            .iter()
            .map(|d| d.counters.provision_rejects)
            .sum()
    }

    pub fn total_desc_frag_tx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.desc_frag_tx).sum()
    }

    pub fn total_desc_frag_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.desc_frag_rx).sum()
    }

    pub fn total_desc_reassemble_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.desc_reassemble_ok).sum()
    }

    pub fn total_desc_crc_errors(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.desc_crc_errors).sum()
    }

    pub fn total_desc_oversize(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.desc_oversize).sum()
    }

    pub fn total_stale_events(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.stale_events).sum()
    }

    /// 提供方主动发出的 STALE 帧数（FR-042）。
    pub fn total_stale_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.stale_sent).sum()
    }

    /// 主动声明离线时发出的 OFFLINE 帧数（FR-046）。
    pub fn total_offline_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.offline_sent).sum()
    }

    /// 因 nonce 重复被拒绝的 AUTH 次数（SEC-008）。
    pub fn total_auth_replays(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.auth_replays).sum()
    }

    /// 未确认的发现宣告重试次数（FR-096）。
    pub fn total_discover_retries(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.discover_retries).sum()
    }

    /// 因被依赖点失效而进入降级态的能力点数（FR-010）。
    pub fn total_dep_degraded(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.dep_degraded).sum()
    }

    /// 已补发的断链期历史事件数（FR-071）。
    pub fn total_history_replayed(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.history_replayed).sum()
    }

    /// 已接受、仅进入历史路径的历史补发事件数（FR-071）。
    pub fn total_history_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.history_rx).sum()
    }

    /// 未标 history 标志而被拒绝的补发事件数（FR-071）。
    pub fn total_history_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.history_rejects).sum()
    }

    /// 观测到的最大宣告退避间隔（ms），用于验证退避有界（FR-096）。
    pub fn max_discover_backoff_ms(&self) -> u64 {
        self.devices
            .iter()
            .map(|d| d.counters.discover_backoff_max_ms)
            .max()
            .unwrap_or(0)
    }

    pub fn total_clock_probes(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.clock_probes).sum()
    }

    pub fn total_clock_responses(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.clock_responses).sum()
    }

    pub fn total_clock_epoch_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.clock_epoch_rejects).sum()
    }

    pub fn total_timeouts(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.session_timeouts).sum()
    }

    pub fn total_writes_ok(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.writes_ok).sum()
    }

    pub fn total_writes_rejected(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.writes_rejected).sum()
    }

    /// MATCH 拒绝时逐条列出的未满足约束数（FR-013）。
    pub fn total_match_miss_records(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.match_miss_records).sum()
    }

    /// 订阅数达到 load_cap 被拒的次数（FR-036）。
    pub fn total_sub_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.sub_rejects).sum()
    }

    /// WRITE 完成应用层单位换算的次数。
    pub fn total_writes_converted(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.writes_converted).sum()
    }

    /// WRITE 因单位不可换算被拒的次数。
    pub fn total_writes_unit_rejected(&self) -> u64 {
        self.devices
            .iter()
            .map(|d| d.counters.writes_unit_rejected)
            .sum()
    }

    /// 通信失效后执行失效安全输出的次数。
    pub fn total_fail_safe_actions(&self) -> u64 {
        self.devices
            .iter()
            .map(|d| d.counters.fail_safe_actions)
            .sum()
    }

    /// 被保持/触发语义抑制的发布次数。
    pub fn total_hold_suppressed(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.hold_suppressed).sum()
    }

    /// 报警升级为高高报警的次数。
    pub fn total_alarms_escalated(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.alarms_escalated).sum()
    }

    pub fn total_events_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.events_rx).sum()
    }

    pub fn frame_type_count(&self, name: &str) -> u64 {
        let typ = (1u8..=ftype::MAX_TYPE).find(|t| ftype::name(*t) == name);
        match typ {
            Some(t) => self.type_counts.get(&t).copied().unwrap_or(0),
            None => 0,
        }
    }

    pub fn total_queries_sent(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.queries_sent).sum()
    }

    pub fn total_replies_rx(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.replies_rx).sum()
    }

    pub fn total_queries_answered(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.queries_answered).sum()
    }

    pub fn total_query_timeouts(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.query_timeouts).sum()
    }

    pub fn total_logic_fired(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.logic_fired).sum()
    }

    pub fn total_proto_rejects(&self) -> u64 {
        self.devices.iter().map(|d| d.counters.proto_rejects).sum()
    }

}
