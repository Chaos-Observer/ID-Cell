//! 场景断言评估。
//!
//! 断言在仿真结束后对最终状态求值，避免依赖中间瞬时状态。
//! 支持的 kind：
//!   stage        —— device 对 peer 的会话阶段（含 pipeline_done 别名）
//!   role         —— device 对 peer 的会话角色
//!   bound        —— binds_ok 至少一次（value 可指定最少次数）
//!   binds_ok / binds_fail / stale_events / timeouts /
//!   writes_ok / writes_rejected / events_rx —— 全局计数器阈值
//!   resumes_ok —— 断链重连复用绑定/描述缓存的次数（FR-028）
//!   resumed       —— device 对 peer 的会话是否经描述缓存复用恢复（device/peer 字段）
//!   queries_sent / replies_rx / queries_answered / query_timeouts —— 查询计数器
//!   query_replies —— 指定 device 聚合到的应答条数（device 字段）
//!   value        —— device 收到的点值（index/sub），带容差
//!   point        —— device 本地维护的点值（index/sub），带容差
//!   value_prov   —— device 收到的点值来源标记（index/sub）
//!   frame        —— 帧类型计数，frame 字段为类型名（如 EVENT）
//!   contract     —— 会话契约字段（field: index/sub/t_pub/stale/dtype/frame_points/mtu，FR-090）
//!   contract_unit —— 会话契约协商出的单位（expected 字段）
//!   offline_reason —— 收到的离线事件按原因码计数（field 为原因名，NFR-042）
//!   offline_last_ok —— 某设备最近一次离线的原因码与最后成功交互时刻（NFR-042）
//!   audit_op     —— 审计按操作类型计数（field: auth_ok/auth_fail/authz_change/lease_grant/
//!                   lease_release/lease_preempt/config_write/cred_rotate/cred_revoke/deny/forward）
//!   audit_device —— 某设备上的审计条目数（SEC-050 逐跳留痕）
//!   audit_failures / audit_incomplete / audit_export / audit_secret —— 审计完整性检查（SEC-051）

use crate::model::AssertDef;
use idcell_engine::{audit_op, json_escape, Stage, World};

#[derive(Debug, Clone)]
pub struct AssertResult {
    pub description: String,
    pub kind: String,
    pub passed: bool,
    pub detail: String,
}

impl AssertResult {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"kind\":\"{}\",\"description\":\"{}\",\"passed\":{},\"detail\":\"{}\"}}",
            json_escape(&self.kind),
            json_escape(&self.description),
            self.passed,
            json_escape(&self.detail)
        )
    }
}

fn compare(op: &str, actual: f64, expected: f64, tolerance: f64) -> bool {
    match op {
        ">" => actual > expected,
        ">=" => actual >= expected,
        "<" => actual < expected,
        "<=" => actual <= expected,
        "==" | "=" => (actual - expected).abs() <= tolerance.max(f64::EPSILON),
        "!=" => (actual - expected).abs() > tolerance.max(f64::EPSILON),
        _ => false,
    }
}

fn counter(world: &World, kind: &str) -> Option<u64> {
    let m = &world.metrics;
    Some(match kind {
        "binds_ok" => world.total_binds_ok(),
        "binds_fail" => world.total_binds_fail(),
        "stale_events" => world.total_stale_events(),
        "stale_sent" => world.total_stale_sent(),
        "offline_sent" => world.total_offline_sent(),
        "auth_replays" => world.total_auth_replays(),
        "clock_probes" => world.total_clock_probes(),
        "clock_responses" => world.total_clock_responses(),
        "clock_epoch_rejects" => world.total_clock_epoch_rejects(),
        "clock_offset_ns" => world.clock_offset_abs_ns(),
        "discover_retries" => world.total_discover_retries(),
        "discover_backoff_max_ms" => world.max_discover_backoff_ms(),
        "dep_degraded" => world.total_dep_degraded(),
        "history_replayed" => world.total_history_replayed(),
        "history_rx" => world.total_history_rx(),
        "history_rejects" => world.total_history_rejects(),
        "timeouts" => world.total_timeouts(),
        "writes_ok" => world.total_writes_ok(),
        "writes_rejected" => world.total_writes_rejected(),
        "match_miss_records" => world.total_match_miss_records(),
        "sub_rejects" => world.total_sub_rejects(),
        "writes_converted" => world.total_writes_converted(),
        "writes_unit_rejected" => world.total_writes_unit_rejected(),
        "fail_safe_actions" => world.total_fail_safe_actions(),
        "hold_suppressed" => world.total_hold_suppressed(),
        "events_rx" => world.total_events_rx(),
        "reads_rx" => world.devices.iter().map(|d| d.counters.reads_rx).sum(),
        "values_rx" => world.devices.iter().map(|d| d.counters.reads_rx + d.counters.events_rx).sum(),
        "queries_sent" => world.total_queries_sent(),
        "replies_rx" => world.total_replies_rx(),
        "queries_answered" => world.total_queries_answered(),
        "query_timeouts" => world.total_query_timeouts(),
        "logic" => world.total_logic_fired(),
        "proto_rejects" => world.total_proto_rejects(),
        "resumes_ok" => world.total_resumes_ok(),
        "group_ok" => world.total_group_ok(),
        "group_missing" => world.total_group_missing(),
        "group_rejects" => world.total_group_rejects(),
        "config_ok" => world.total_config_ok(),
        "config_rejects" => world.total_config_rejects(),
        "reneg_ok" => world.total_reneg_ok(),
        "cmds_sent" => world.total_cmds_sent(),
        "cmd_acks" => world.total_cmd_acks(),
        "commands_rx" => world.total_commands_rx(),
        "done_sent" => world.total_done_sent(),
        "done_rx" => world.total_done_rx(),
        "done_errors" => world.total_done_errors(),
        "desc_frag_tx" => world.total_desc_frag_tx(),
        "desc_frag_rx" => world.total_desc_frag_rx(),
        "desc_reassemble_ok" => world.total_desc_reassemble_ok(),
        "desc_crc_errors" => world.total_desc_crc_errors(),
        "desc_oversize" => world.total_desc_oversize(),
        "link_retx" => world.metrics.link_retx,
        "link_acks" => world.metrics.link_acks,
        "link_drops" => world.metrics.link_drops,
        "bus_contention" => world.metrics.bus_contention,
        "bus_deferrals" => world.metrics.bus_deferrals,
        "bus_poll_drops" => world.metrics.bus_poll_drops,
        "bus_busy_ms" => world.metrics.bus_busy_ms,
        "bus_arb_won" => world.metrics.bus_arb_won,
        "bus_arb_lost" => world.metrics.bus_arb_lost,
        "bus_wait_ms" => world.metrics.bus_wait_ms,
        "bus_turnarounds" => world.metrics.bus_turnarounds,
        "bus_echoes" => world.metrics.bus_echoes,
        "switched_hops" => world.metrics.switched_hops,
        "unicast_hops" => world.metrics.unicast_hops,
        "medium_count" => world.medium_total(),
        "medium_drops" => world.metrics.medium_drops,
        "plane_wait_control_ms" => world.metrics.plane_wait_control_ms,
        "plane_wait_control_max_ms" => world.metrics.plane_wait_control_max_ms,
        "plane_wait_data_ms" => world.metrics.plane_wait_data_ms,
        "bus_queue_drops" => world.metrics.bus_queue_drops,
        "validation_errors" => world.validation_errors,
        "validation_warns" => world.validation_warns,
        "actuator_moves" => world.total_actuator_moves(),
        "state_changes" => world.total_state_changes(),
        "alarms_raised" => world.total_alarms_raised(),
        "alarms_cleared" => world.total_alarms_cleared(),
        "alarms_escalated" => world.total_alarms_escalated(),
        "link_ack_tx" => world.total_link_ack_tx(),
        "dup_drops" => world.total_dup_drops(),
        "provision_sent" => world.total_provision_sent(),
        "provision_ok" => world.total_provision_ok(),
        "provision_rejects" => world.total_provision_rejects(),
        "frames_tx" => m.frames_tx,
        "frames_rx" => m.frames_rx,
        "drops" => m.drops,
        "duplicated" => m.duplicated,
        "crc_errors" => m.crc_errors,
        "bytes_tx" => m.bytes_tx,
        "bytes_rx" => m.bytes_rx,
        "latency_samples" => m.latency_samples,
        _ => return None,
    })
}

fn stage_matches(expected: &str, stage: Stage) -> bool {
    let want = expected.trim().to_ascii_lowercase();
    match want.as_str() {
        "" => stage == Stage::Active,
        "pipeline_done" | "done" => stage.is_pipeline_done(),
        other => stage.name().eq_ignore_ascii_case(other),
    }
}

/// 评估单条断言。
pub fn evaluate_one(world: &World, def: &AssertDef) -> AssertResult {
    let mut result = AssertResult {
        description: if def.description.is_empty() {
            format!("{} {}", def.kind, def.device)
        } else {
            def.description.clone()
        },
        kind: def.kind.clone(),
        passed: false,
        detail: String::new(),
    };

    let kind = def.kind.as_str();
    match kind {
        "stage" => {
            let Some(stage) = world.stage_of(&def.device, &def.peer) else {
                result.detail = format!("{}/{} 无会话", def.device, def.peer);
                return result;
            };
            result.passed = stage_matches(&def.stage, stage);
            result.detail = format!(
                "{}/{} 当前阶段 {}，期望 {}",
                def.device, def.peer, stage.name(), def.stage
            );
        }
        "role" => {
            let Some(role) = world.session_role(&def.device, &def.peer) else {
                result.detail = format!("{}/{} 无会话", def.device, def.peer);
                return result;
            };
            result.passed = role.name().eq_ignore_ascii_case(&def.stage);
            result.detail = format!("{}/{} 角色 {}，期望 {}", def.device, def.peer, role.name(), def.stage);
        }
        "prof" => {
            let Some(prof) = world.device_prof(&def.device) else {
                result.detail = format!("{} 不存在", def.device);
                return result;
            };
            result.passed = prof as f64 == def.value;
            result.detail = format!(
                "{} 协议档 {}，期望 {}",
                def.device,
                if prof == 1 { "RT" } else { "STD" },
                def.value
            );
        }
        "bound" => {
            let ok = world.total_binds_ok() as f64;
            let need = if def.value > 0.0 { def.value } else { 1.0 };
            result.passed = ok >= need;
            result.detail = format!("binds_ok={ok}，期望 >= {need}");
        }
        "history_count" => {
            let n = world.history_count(&def.device, def.index, def.sub);
            result.passed = compare(&def.op, n as f64, def.value, def.tolerance);
            result.detail = format!(
                "{} 点 ({},{}) 历史 {} 条 {} {}",
                def.device, def.index, def.sub, n, def.op, def.value
            );
        }
        "history_avg" => {
            let avg = world.history_avg(&def.device, def.index, def.sub);
            result.passed = compare(&def.op, avg, def.value, def.tolerance);
            result.detail = format!(
                "{} 点 ({},{}) 历史均值 {:.3} {} {:.3}",
                def.device, def.index, def.sub, avg, def.op, def.value
            );
        }
        "alarm" => {
            let level = world.alarm_level(&def.device, def.index, def.sub) as f64;
            result.passed = compare(&def.op, level, def.value, def.tolerance);
            result.detail = format!(
                "{} 点 ({},{}) 报警等级 {} {} {}",
                def.device, def.index, def.sub, level, def.op, def.value
            );
        }
        "point" => {
            let Some(p) = world
                .device(&def.device)
                .and_then(|d| d.points.get(&(def.index, def.sub)))
            else {
                result.detail = format!("{} 无本地点 ({},{})", def.device, def.index, def.sub);
                return result;
            };
            result.passed = compare(&def.op, p.value, def.value, def.tolerance);
            result.detail = format!(
                "{} 本地点 ({},{}) 值 {:.3} {} {:.3}（质量 {}）",
                def.device, def.index, def.sub, p.value, def.op, def.value, p.quality
            );
        }
        "value" | "value_stale" | "value_prov" | "value_quality" => {
            let peer = if def.peer.is_empty() {
                None
            } else if let Some(source) = world.device(&def.peer) {
                Some(source.did)
            } else {
                result.detail = format!("来源设备 {} 不存在", def.peer);
                return result;
            };
            let Some(reading) = world.device(&def.device)
                .and_then(|d| d.received_from(peer, def.index, def.sub))
            else {
                result.detail = format!(
                    "{} 点 ({},{}) 无读数或来源不唯一，请检查 peer",
                    def.device, def.index, def.sub
                );
                return result;
            };
            let v = reading.value;
            let stale = reading.stale;
            if kind == "value_quality" {
                result.passed = compare(&def.op, reading.quality as f64, def.value, def.tolerance);
                result.detail = format!("{} 点 {}/{} 质量码 {} {} {}",
                    def.device, def.index, def.sub, reading.quality, def.op, def.value);
            } else if kind == "value_prov" {
                let prov = reading.prov;
                result.passed = compare(&def.op, prov as f64, def.value, def.tolerance);
                result.detail = format!(
                    "{} 点 ({},{}) 来源 {prov} {} {}",
                    def.device, def.index, def.sub, def.op, def.value
                );
            } else if kind == "value_stale" {
                result.passed = compare(&def.op, u8::from(stale) as f64, def.value, def.tolerance);
                result.detail = format!("{} 来自 {} 的点 {}/{} 过期={stale}",
                    def.device, def.peer, def.index, def.sub);
            } else {
                result.passed = compare(&def.op, v, def.value, def.tolerance);
                result.detail = format!(
                    "{} 点 ({},{}) 实际 {:.3} {} {:.3}{}",
                    def.device, def.index, def.sub, v, def.op, def.value,
                    if stale { "（已过期）" } else { "" }
                );
            }
        }
        "query_replies" => {
            let count = world.query_reply_count(&def.device) as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!(
                "{} 查询应答 {count} {} {}",
                def.device, def.op, def.value
            );
        }
        "resumed" => {
            let resumed = world.session_resumed(&def.device, &def.peer);
            result.passed = resumed;
            result.detail = format!(
                "{}/{} 会话{}复用描述缓存",
                def.device,
                def.peer,
                if resumed { "已" } else { "未" }
            );
        }
        "frame" => {
            let name = if def.frame_type.is_empty() {
                def.stage.as_str()
            } else {
                def.frame_type.as_str()
            };
            let count = world.frame_type_count(name) as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!("帧 {name} 计数 {count} {} {}", def.op, def.value);
        }
        "offline_reason" => {
            match idcell_core::consts::offline_reason::from_name(&def.field) {
                Some(code) => {
                    let count = world.offline_reason_count(code) as f64;
                    result.passed = compare(&def.op, count, def.value, def.tolerance);
                    result.detail = format!(
                        "离线原因 {}（{}）计数 {count} {} {}",
                        def.field, code, def.op, def.value
                    );
                }
                None => {
                    result.detail = format!("未知离线原因 {}", def.field);
                }
            }
        }
        "offline_last_ok" => {
            let want = idcell_core::consts::offline_reason::from_name(&def.field);
            match world.last_offline(&def.device) {
                Some((code, last_ok)) if Some(code) == want => {
                    result.passed = compare(&def.op, last_ok as f64, def.value, def.tolerance);
                    result.detail = format!(
                        "{} 最近离线 {}，最后成功交互 {last_ok} ms {} {}",
                        def.device,
                        idcell_core::consts::offline_reason::name(code),
                        def.op,
                        def.value
                    );
                }
                other => {
                    result.detail = format!(
                        "{} 最近离线 {:?}，期望原因 {}",
                        def.device, other, def.field
                    );
                }
            }
        }
        "audit_op" => match audit_op::from_name(&def.field) {
            Some(op) => {
                let count = world.audit_op_count(op) as f64;
                result.passed = compare(&def.op, count, def.value, def.tolerance);
                result.detail = format!(
                    "审计 {}（{}）计数 {count} {} {}",
                    def.field, op, def.op, def.value
                );
            }
            None => {
                result.detail = format!("未知审计操作 {}", def.field);
            }
        },
        "audit_device" => {
            let count = world.audit_device_count(&def.device) as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!("{} 审计条目 {count} {} {}", def.device, def.op, def.value);
        }
        "audit_actor" => {
            let count = world.audit_actor_count(&def.device) as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!(
                "{} 作为 source_id 的审计条目 {count} {} {}",
                def.device, def.op, def.value
            );
        }
        "audit_failures" => {
            let count = world.audit_failures_total() as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!("审计写入失败 {count} {} {}", def.op, def.value);
        }
        "audit_incomplete" => {
            let count = world.audit_incomplete_total() as f64;
            result.passed = compare(&def.op, count, def.value, def.tolerance);
            result.detail = format!("五要素不完整条目 {count} {} {}", def.op, def.value);
        }
        "audit_export" => {
            let bytes = world.audit_export().len() as f64;
            result.passed = compare(&def.op, bytes, def.value, def.tolerance);
            result.detail = format!("审计导出长度 {bytes} {} {}", def.op, def.value);
        }
        "audit_secret" => {
            let hits = world.audit_secret_hits() as f64;
            result.passed = compare(&def.op, hits, def.value, def.tolerance);
            result.detail = format!("审计导出命中密钥材料 {hits} {} {}", def.op, def.value);
        }
        "contract" => {
            let Some(c) = world.contract_of(&def.device, &def.peer) else {
                result.detail = format!("{}/{} 无契约", def.device, def.peer);
                return result;
            };
            let (actual, label) = match def.field.as_str() {
                "index" => (c.index as f64, "点号"),
                "sub" => (c.sub as f64, "子号"),
                "t_pub" => (c.t_pub_ms as f64, "T_pub"),
                "stale" => (c.stale_ms as f64, "T_stale"),
                "dtype" => (c.dtype as f64, "dtype"),
                "frame_points" => (c.frame_points as f64, "单帧点数"),
                "mtu" => (c.mtu_bytes as f64, "链路 MTU"),
                other => {
                    result.detail = format!("未知契约字段 {other}");
                    return result;
                }
            };
            result.passed = compare(&def.op, actual, def.value, def.tolerance);
            result.detail = format!(
                "{}/{} 契约 {label}={actual} {} {}",
                def.device, def.peer, def.op, def.value
            );
        }
        "contract_unit" => {
            let Some(c) = world.contract_of(&def.device, &def.peer) else {
                result.detail = format!("{}/{} 无契约", def.device, def.peer);
                return result;
            };
            result.passed = c.unit == def.expected;
            result.detail = format!(
                "{}/{} 契约单位 {}，期望 {}",
                def.device, def.peer, c.unit, def.expected
            );
        }
        "budget_ram_kb" | "budget_flash_kb" => {
            let actual = if kind == "budget_ram_kb" {
                world.budget_ram_kb
            } else {
                world.budget_flash_kb
            };
            result.passed = compare(&def.op, actual, def.value, def.tolerance);
            result.detail = format!("{kind}={actual:.1} {} {}", def.op, def.value);
        }
        other => {
            let Some(actual) = counter(world, other) else {
                result.detail = format!("未知断言类型 {other}");
                return result;
            };
            let actual_f = actual as f64;
            result.passed = compare(&def.op, actual_f, def.value, def.tolerance);
            result.detail = format!("{other}={actual} {} {}", def.op, def.value);
        }
    }
    result
}

pub fn evaluate_all(world: &World, defs: &[AssertDef]) -> Vec<AssertResult> {
    defs.iter().map(|d| evaluate_one(world, d)).collect()
}
