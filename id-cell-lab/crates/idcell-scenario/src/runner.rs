//! 场景运行器：注入故障、推进时间线、评估断言。

use crate::checks::{evaluate_all, AssertResult};
use crate::model::{FaultDef, Scenario};
use crate::validate::ValidationReport;
use idcell_engine::{json_escape, json_num, Snapshot, World};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub scenario: String,
    pub now_ms: u64,
    pub passed: bool,
    pub assertions: Vec<AssertResult>,
    pub snapshot: Snapshot,
    /// 启动前校验结果（Error 已在 run 阶段拒绝，此处一般只剩告警）。
    pub validation: ValidationReport,
}

impl RunOutcome {
    /// 运行结果 JSON（不含完整快照，仅摘要 + 断言）。
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(2048);
        s.push_str(&format!(
            "{{\"scenario\":\"{}\",\"now_ms\":{},\"passed\":{},\"validation\":{},",
            json_escape(&self.scenario),
            self.now_ms,
            self.passed,
            self.validation.to_json()
        ));
        s.push_str("\"assertions\":[");
        for (i, a) in self.assertions.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&a.to_json());
        }
        let m = &self.snapshot.metrics;
        s.push_str(&format!(
            "],\"metrics\":{{\"frames_tx\":{},\"frames_rx\":{},\"drops\":{},\"duplicated\":{},\"crc_errors\":{},\"avg_latency_ms\":{},\"max_latency_ms\":{},\"binds_ok\":{},\"binds_fail\":{},\"resumes_ok\":{},\"group_ok\":{},\"group_missing\":{},\"group_rejects\":{},\"config_ok\":{},\"config_rejects\":{},\"reneg_ok\":{},\"cmds_sent\":{},\"cmd_acks\":{},\"done_rx\":{},\"done_errors\":{},\"desc_frag_tx\":{},\"desc_frag_rx\":{},\"desc_reassemble_ok\":{},\"desc_crc_errors\":{},\"desc_oversize\":{},\"link_retx\":{},\"link_acks\":{},\"link_drops\":{},\"bus_contention\":{},\"bus_deferrals\":{},\"bus_poll_drops\":{},\"bus_busy_ms\":{},\"provision_ok\":{},\"stale_events\":{},\"timeouts\":{},\"writes_ok\":{},\"writes_rejected\":{},\"events_rx\":{},\"reads_rx\":{},\"queries_sent\":{},\"replies_rx\":{},\"queries_answered\":{},\"query_timeouts\":{}}}}}",
            m.frames_tx,
            m.frames_rx,
            m.drops,
            m.duplicated,
            m.crc_errors,
            json_num(m.avg_latency_ms()),
            m.latency_max_ms,
            bind_sum(&self.snapshot, |c| c.binds_ok),
            bind_sum(&self.snapshot, |c| c.binds_fail),
            bind_sum(&self.snapshot, |c| c.resumes_ok),
            bind_sum(&self.snapshot, |c| c.group_ok),
            bind_sum(&self.snapshot, |c| c.group_missing),
            bind_sum(&self.snapshot, |c| c.group_rejects),
            bind_sum(&self.snapshot, |c| c.config_ok),
            bind_sum(&self.snapshot, |c| c.config_rejects),
            bind_sum(&self.snapshot, |c| c.reneg_ok),
            bind_sum(&self.snapshot, |c| c.cmds_sent),
            bind_sum(&self.snapshot, |c| c.cmd_acks),
            bind_sum(&self.snapshot, |c| c.done_rx),
            bind_sum(&self.snapshot, |c| c.done_errors),
            bind_sum(&self.snapshot, |c| c.desc_frag_tx),
            bind_sum(&self.snapshot, |c| c.desc_frag_rx),
            bind_sum(&self.snapshot, |c| c.desc_reassemble_ok),
            bind_sum(&self.snapshot, |c| c.desc_crc_errors),
            bind_sum(&self.snapshot, |c| c.desc_oversize),
            m.link_retx,
            m.link_acks,
            m.link_drops,
            m.bus_contention,
            m.bus_deferrals,
            m.bus_poll_drops,
            m.bus_busy_ms,
            bind_sum(&self.snapshot, |c| c.provision_ok),
            bind_sum(&self.snapshot, |c| c.stale_events),
            bind_sum(&self.snapshot, |c| c.session_timeouts),
            bind_sum(&self.snapshot, |c| c.writes_ok),
            bind_sum(&self.snapshot, |c| c.writes_rejected),
            bind_sum(&self.snapshot, |c| c.events_rx),
            bind_sum(&self.snapshot, |c| c.reads_rx),
            bind_sum(&self.snapshot, |c| c.queries_sent),
            bind_sum(&self.snapshot, |c| c.replies_rx),
            bind_sum(&self.snapshot, |c| c.queries_answered),
            bind_sum(&self.snapshot, |c| c.query_timeouts),
        ));
        s
    }
}

fn bind_sum(snap: &Snapshot, f: impl Fn(&idcell_engine::DeviceCounters) -> u64) -> u64 {
    snap.devices.iter().map(|d| f(&d.counters)).sum()
}

/// 应用一条故障注入。返回错误说明用于定位场景文件写错。
pub fn apply_fault(world: &mut World, f: &FaultDef) -> Result<(), String> {
    let ok = match f.kind.as_str() {
        "partition" => world.set_partition(&f.a, &f.b, true),
        "heal" | "reconnect" => world.set_partition(&f.a, &f.b, false),
        "stop_publish" => world.set_device_publishing(&f.device, false),
        "resume_publish" => world.set_device_publishing(&f.device, true),
        "sleep" => world.set_device_asleep(&f.device, true),
        "wake" => world.set_device_asleep(&f.device, false),
        "rx_off" => world.set_device_rx(&f.device, false),
        "rx_on" => world.set_device_rx(&f.device, true),
        "power_off" => world.set_device_power(&f.device, false),
        "power_on" => world.set_device_power(&f.device, true),
        "replay_auth" => world.replay_auth(&f.device),
        "history_unmarked" => world.inject_unmarked_history(&f.device, &f.peer),
        "offline" => {
            let code = idcell_core::consts::offline_reason::from_name(&f.code)
                .unwrap_or(idcell_core::consts::offline_reason::POLICY_REJECTED);
            world.force_offline(&f.device, code)
        }
        "cred_rotate" => world.rotate_credential(&f.device),
        "cred_revoke" => world.revoke_credential(&f.device),
        "audit_fail" => world.set_audit_fail(&f.device, f.fail),
        "time_probe" => world.probe_clock(&f.device, &f.peer),
        "read" => world.request_read(&f.device, &f.peer, f.index, f.sub),
        "write" => world.request_write_in(
            &f.device,
            &f.peer,
            f.index,
            f.sub,
            f.value,
            &f.unit,
            &f.intent,
        ),
        "renegotiate" => world.request_renegotiate(&f.device, &f.peer, f.value as u32),
        "unsubscribe" => world.request_unsubscribe(&f.device, &f.peer, f.index, f.sub),
        "query" => world.request_query(
            &f.device,
            &f.peer,
            &f.selector,
            f.mode,
            f.hop_limit,
        ),
        "group_declare" => {
            let members: Vec<&str> = f
                .expected
                .split(',')
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .collect();
            world.request_group_declare(
                &f.device,
                f.group_id,
                &members,
                f.response_timeout_ms,
                f.response_mode,
                f.group_epoch,
            )
        }
        "config" => world.request_config(
            &f.device,
            &f.peer,
            f.index,
            f.sub,
            f.value as u8,
            &f.intent,
        ),
        "cmd" => world.request_command(
            &f.device,
            &f.peer,
            f.index,
            f.sub,
            f.exec_ms,
            f.fail,
            &f.intent,
        ),
        "provision" => world.request_provision(&f.device, &f.peer, f.group_id, &f.intent),
        "sensor_fault" | "sensor" => {
            // mode: 1=卡值 2=失效 3=漂移(单位/秒) 4=跳变(偏移量)
            world.set_sensor_fault(&f.device, f.index, f.sub, f.mode.max(1), f.value)
        }
        "sensor_clear" => world.clear_sensor_fault(&f.device, f.index, f.sub),
        "raw_frame" => {
            world.inject_raw_frame(&f.device, &f.peer, f.frame_type, f.flags)
        }
        other => return Err(format!("未知故障类型 {other}")),
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "故障 {} 目标解析失败（a={} b={} device={} peer={}）",
            f.kind, f.a, f.b, f.device, f.peer
        ))
    }
}

/// CLI 和控制台共用的场景时间线。场景解析时已按时间稳定排序。
pub struct ScenarioRunner {
    scenario: Scenario,
    validation: ValidationReport,
    pub world: World,
    next_fault: usize,
}

impl ScenarioRunner {
    pub fn new(scenario: Scenario) -> Result<Self, String> {
        let validation = scenario.validate();
        validation.check()?;
        let world = scenario.build_validated_world(&validation);
        Ok(Self {
            scenario,
            validation,
            world,
            next_fault: 0,
        })
    }

    pub fn scenario(&self) -> &Scenario {
        &self.scenario
    }

    pub fn reset(&mut self) {
        self.world = self.scenario.build_validated_world(&self.validation);
        self.next_fault = 0;
    }

    // 结束时刻只结算引擎事件，定时操作的有效区间为 [0, duration_ms)。
    fn next_fault_ms(&self) -> Option<u64> {
        self.scenario.faults
            .get(self.next_fault)
            .map(|f| f.at_ms)
            .filter(|&at| at < self.scenario.duration_ms)
    }

    fn inject_next(&mut self) -> Result<(), String> {
        let fault = &self.scenario.faults[self.next_fault];
        apply_fault(&mut self.world, fault)
            .map_err(|e| format!("{} ms · {} · {e}", fault.at_ms, fault.kind))?;
        self.next_fault += 1;
        Ok(())
    }

    /// 同一毫秒先处理引擎队列，再执行定时操作。失败时保留当前操作和时钟。
    pub fn advance_to(&mut self, target_ms: u64) -> Result<(), String> {
        while let Some(at) = self.next_fault_ms().filter(|&at| at <= target_ms) {
            self.world.advance_to(at);
            self.inject_next()?;
        }
        self.world.advance_to(target_ms);
        Ok(())
    }

    pub fn run_to_end(&mut self) -> Result<(), String> {
        self.advance_to(self.scenario.duration_ms)
    }

    /// 步进一次引擎事件或一次定时操作，队列耗尽后收尾。
    pub fn step_event(&mut self) -> Result<(), String> {
        let limit = self.next_fault_ms().unwrap_or(self.scenario.duration_ms);
        if self.world.step_event_until(limit) {
            return Ok(());
        }
        self.world.advance_to(limit);
        if limit < self.scenario.duration_ms {
            self.inject_next()?;
        }
        Ok(())
    }
}

/// 按时间线注入故障并运行完整场景。
pub fn run(scenario: &Scenario, trace_path: Option<&Path>) -> Result<RunOutcome, String> {
    let mut runner = ScenarioRunner::new(scenario.clone())?;
    runner.run_to_end()?;
    let ScenarioRunner { world, validation, .. } = runner;

    let snapshot = world.snapshot(400);
    let assertions = evaluate_all(&world, &scenario.asserts);
    let passed = assertions.iter().all(|a| a.passed);

    if let Some(path) = trace_path {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("创建目录 {} 失败：{e}", parent.display()))?;
            }
        }
        std::fs::write(path, world.trace_jsonl())
            .map_err(|e| format!("写入 trace {} 失败：{e}", path.display()))?;
    }

    Ok(RunOutcome {
        scenario: scenario.name.clone(),
        now_ms: world.now_ms,
        passed,
        assertions,
        snapshot,
        validation,
    })
}
