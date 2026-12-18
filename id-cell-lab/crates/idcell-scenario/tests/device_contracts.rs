//! 直接检查两端的契约和设备值，避免只靠计数器判断接入成功。
use idcell_core::{ErrCode, Frame, decode_tlvs, encode_tlvs};
use idcell_core::consts::{ftype, tlv_type};
use idcell_engine::Action;
use idcell_engine::{Contract, Stage};
use idcell_scenario::{Scenario, ScenarioRunner};

fn start(text: &str) -> ScenarioRunner {
    ScenarioRunner::new(Scenario::parse(text).unwrap()).unwrap()
}

fn binding(runner: &ScenarioRunner, app: &str, provider: &str) -> Contract {
    let world = &runner.world;
    for (local, peer) in [(app, provider), (provider, app)] {
        assert_eq!(world.stage_of(local, peer), Some(Stage::Active));
    }
    let client = world.contract_of(app, provider).unwrap();
    let server = world.contract_of(provider, app).unwrap();
    assert_ne!(client.binding_id, 0);
    assert_eq!(client.binding_id, server.binding_id);
    assert_eq!(client.t_pub_ms, server.t_pub_ms);
    client.clone()
}

#[test]
fn registered_temperature_is_provided_under_the_negotiated_contract() {
    let mut runner = start(include_str!("../../../scenarios/capability_read.json"));
    runner.run_to_end().unwrap();
    let c = binding(&runner, "reader", "sensor");
    assert_eq!((c.index, c.sub, c.unit.as_str(), c.t_pub_ms), (2, 0, "Cel", 100));
    let sensor = runner.world.device("sensor").unwrap();
    let reader = runner.world.device("reader").unwrap();
    let value = reader.received_from(Some(sensor.did), c.index, c.sub).unwrap();
    assert_eq!((value.value, value.quality, value.stale), (25.0, 0, false));
}

#[test]
fn writable_points_require_explicit_safety_fields() {
    let case = include_str!("../../../scenarios/write_range.json");
    Scenario::parse(case).unwrap();
    for invalid in [
        case.replace("\"invertible\": true", "\"invertible\": false"),
        case.replace("\"fail_action\": 2,", ""),
        case.replace("\"fail_action\": 2", "\"fail_action\": 99"),
    ] {
        assert!(Scenario::parse(&invalid).is_err());
    }
}

#[test]
fn missing_or_unknown_quality_cannot_become_good() {
    use idcell_core::{Frame, TlvWriter, encode_value, consts::{ftype, tlv_type}};
    let mut runner = start(include_str!("../../../scenarios/capability_read.json"));
    runner.run_to_end().unwrap();
    let c = binding(&runner, "reader", "sensor");
    let src = runner.world.device("sensor").unwrap().did;
    let reader = runner.world.device_mut("reader").unwrap();
    for (seq, codes) in [(30000, vec![]), (30001, vec![99]), (30002, vec![1, 0])] {
        let mut w = TlvWriter::new();
        let raw = encode_value(c.dtype, c.scale_exp, 33.0);
        w.raw_put(2, 0, tlv_type::VALUE, &raw).unwrap();
        for code in codes {
            w.field_u8(tlv_type::QUALITY, code);
        }
        let mut f = Frame::new(ftype::READ).with_payload(w.finish());
        f.src = src;
        f.dst = reader.did;
        f.seq = seq;
        f.ts_us = u64::from(seq) * 1000;
        reader.on_frame(u64::from(seq), f);
        let value = reader.received_from(Some(src), 2, 0).unwrap();
        assert_eq!((value.value, value.quality, value.received_ms), (33.0, 1, u64::from(seq)));
    }
}

#[test]
fn independent_readers_poll_the_same_point_at_their_own_periods() {
    let mut sc = Scenario::parse(include_str!("../../../scenarios/capability_read.json")).unwrap();
    let mut fast = sc.devices[1].clone();
    fast.name = "fast".into();
    fast.did = "0000000000000003".into();
    fast.reqs[0].want_ms = 50;
    sc.devices.push(fast);
    let mut runner = ScenarioRunner::new(sc).unwrap();
    runner.run_to_end().unwrap();
    let sensor = runner.world.device("sensor").unwrap().did;
    for (name, period) in [("reader", 100), ("fast", 50)] {
        assert_eq!(binding(&runner, name, "sensor").t_pub_ms, period);
        let reader = runner.world.device(name).unwrap();
        assert_eq!(reader.counters.events_rx, 0);
        assert!(reader.counters.reads_rx >= 1000 / u64::from(period));
        assert_eq!(reader.received_from(Some(sensor), 2, 0).unwrap().value, 25.0);
    }
    let count = |name| runner.world.device(name).unwrap().counters.reads_rx;
    assert!(count("fast") > count("reader"));
}

#[test]
fn registration_checks_the_full_address_even_without_object_selection() {
    let case = include_str!("../../../scenarios/capability_read.json");
    let mut sc = Scenario::parse(case).unwrap();
    let mut other = sc.devices[0].caps[0].clone();
    other.sub = 1;
    sc.devices[0].caps.push(other);
    assert!(!sc.validate().has_errors());
    sc.devices[0].caps[1].sub = 0;
    assert!(sc.validate().has_errors());
    sc.devices[0].caps[1].index = 0xfe00;
    assert!(sc.validate().has_errors());
    for sub in ["-1", "256", "1.5"] {
        assert!(Scenario::parse(&case.replacen("\"sub\": 0", &format!("\"sub\": {sub}"), 1)).is_err());
    }
}

#[test]
fn edge_reports_each_change_once_including_the_initial_sample_at_zero() {
    let mut r = start(include_str!("../../../scenarios/capability_event.json"));
    for (at, count, value) in [(950, 1, 25.0), (1650, 2, 30.0), (2400, 3, 25.0)] {
        r.advance_to(at).unwrap();
        let reader = r.world.device("reader").unwrap();
        assert_eq!(reader.counters.events_rx, count, "{at} ms");
        assert_eq!(reader.received_from(None, 2, 0).unwrap().value, value);
    }
}

#[test]
fn capability_kind_is_independent_of_trigger_and_quantity() {
    let edge = include_str!("../../../scenarios/capability_event.json");
    let mut sc = Scenario::parse(edge).unwrap();
    // 即便状态点在变化时发送 EVENT 帧，也不能冒充独立的事件能力。
    sc.devices[1].reqs[0].kind = 1;
    let mut r = ScenarioRunner::new(sc.clone()).unwrap();
    r.run_to_end().unwrap();
    assert!(r.world.contract_of("reader", "sensor").is_none());
    sc.devices[0].caps[0].kind = 1;
    sc.devices[0].caps[0].trigger = 0;
    let mut r = ScenarioRunner::new(sc).unwrap();
    r.run_to_end().unwrap();
    binding(&r, "reader", "sensor");
    let reader = r.world.device("reader").unwrap();
    assert_eq!((reader.counters.reads_rx, reader.counters.events_rx), (0, 3));
    for field in ["kind", "trigger"] {
        let invalid = edge.replace(r#""trigger": 1"#, &format!(r#""{field}": 256"#));
        assert!(Scenario::parse(&invalid).is_err());
    }
}

#[test]
fn command_ack_precedes_completion_and_failure_has_a_reason() {
    let mut r = start(include_str!("../../../scenarios/command_flow.json"));
    r.advance_to(1900).unwrap();
    let counters = &r.world.device("hmi-cmd").unwrap().counters;
    assert_eq!((counters.cmd_acks, counters.done_rx), (2, 0));
    r.run_to_end().unwrap();
    let counters = &r.world.device("hmi-cmd").unwrap().counters;
    assert_eq!((counters.done_rx, counters.done_errors), (2, 1));
    assert_eq!((counters.reads_rx, counters.events_rx, counters.stale_events), (0, 0, 0));
    assert!(r.world.trace.entries().iter().any(|e| {
        e.kind == "cmd_done" && e.detail.contains("反转电机")
    }));
}

fn command_frame(actions: Vec<Action>, kind: u8) -> Frame {
    actions.into_iter().find_map(|a| match a {
        Action::Send { frame, .. } if frame.frame_type == kind => Some(frame),
        _ => None,
    }).expect("应发送指定命令帧")
}

fn command_pair(exec_ms: u32) -> (ScenarioRunner, Frame) {
    let mut r = start(include_str!("../../../scenarios/command_flow.json"));
    r.advance_to(1400).unwrap();
    let peer = r.world.device("act-01").unwrap().did;
    let client = r.world.device_mut("hmi-cmd").unwrap();
    let cmd = command_frame(client.request_command(1400, peer, 9, 0, exec_ms, false, "start"), ftype::CMD);
    (r, cmd)
}

fn change_field(frame: &Frame, typ: u8) -> Frame {
    let mut changed = frame.clone();
    let mut fields = decode_tlvs(&frame.payload).unwrap();
    let field = fields.iter_mut().find(|t| t.typ == typ).unwrap();
    *field.value.last_mut().unwrap() ^= 1;
    changed.payload = encode_tlvs(&fields);
    changed
}

#[test]
fn command_rejection_preserves_binding_and_allows_next_command() {
    let (mut r, cmd) = command_pair(100);
    let provider = cmd.dst;
    let motor = r.world.device_mut("act-01").unwrap();
    let rejected = command_frame(motor.on_frame(1401, change_field(&cmd, tlv_type::OWNER)), ftype::ERROR);
    assert!(motor.pending_cmds.is_empty());
    let client = r.world.device_mut("hmi-cmd").unwrap();
    let events = client.on_frame(1402, rejected);
    assert!(events.iter().any(|a| matches!(a, Action::Trace { kind: "cmd_rejected", .. })));
    assert_eq!(client.sessions[&provider].stage, Stage::Active);
    let next = command_frame(client.request_command(1403, provider, 9, 0, 100, false, "start"), ftype::CMD);
    let motor = r.world.device_mut("act-01").unwrap();
    command_frame(motor.on_frame(1404, next), ftype::ACK);
    let done = command_frame(motor.tick(1504), ftype::DONE);
    let client = r.world.device_mut("hmi-cmd").unwrap();
    client.on_frame(1505, done);
    assert_eq!((client.counters.cmd_acks, client.counters.done_rx), (0, 1));
    assert!(!client.tick(7405).iter().any(|a| matches!(a, Action::Trace { kind: "cmd_timeout", .. })));
}

#[test]
fn command_id_requires_one_nonzero_big_endian_u64() {
    let (mut r, cmd) = command_pair(100);
    let motor = r.world.device_mut("act-01").unwrap();
    for len in [4, 8, 9, 16] {
        let mut fields = decode_tlvs(&cmd.payload).unwrap();
        let id = fields.iter_mut().find(|t| t.typ == tlv_type::COMMAND_ID).unwrap();
        assert_eq!(id.value, 1u64.to_be_bytes());
        match len {
            8 => id.value.fill(0),
            16 => {
                let duplicate = id.clone();
                fields.push(duplicate);
            }
            _ => id.value = vec![1; len],
        }
        motor.on_frame(1401, cmd.clone().with_payload(encode_tlvs(&fields)));
    }
    assert_eq!(motor.counters.cmd_rejects, 4);
    assert!(motor.pending_cmds.is_empty());
    command_frame(motor.on_frame(1402, cmd), ftype::ACK);
}

#[test]
fn command_retries_do_not_restart_or_count_twice() {
    let (mut r, cmd) = command_pair(500);
    let motor = r.world.device_mut("act-01").unwrap();
    let ack = command_frame(motor.on_frame(1401, cmd.clone()), ftype::ACK);
    let repeat = command_frame(motor.on_frame(1490, cmd.clone()), ftype::ACK);
    assert_eq!(motor.pending_cmds.len(), 1);
    assert_eq!(motor.pending_cmds[0].due_ms, 1901);
    let done = command_frame(motor.tick(1901), ftype::DONE);
    let mut retry = cmd.clone();
    retry.txn += 1;
    let replay = command_frame(motor.on_frame(1902, retry.clone()), ftype::DONE);
    assert_eq!(replay.txn, retry.txn);
    assert_eq!(done.payload, replay.payload);
    command_frame(motor.on_frame(1903, change_field(&cmd, tlv_type::EXEC_MS)), ftype::ERROR);
    assert_eq!((motor.counters.commands_rx, motor.counters.done_sent, motor.counters.cmd_rejects), (1, 1, 1));
    assert!(motor.pending_cmds.is_empty());

    let client = r.world.device_mut("hmi-cmd").unwrap();
    for typ in [tlv_type::COMMAND_ID, tlv_type::BIND_ID, tlv_type::SESSION_ID, tlv_type::INDEX,
                tlv_type::GRANT_EPOCH, tlv_type::AUTHORITY_ID, tlv_type::AUTHORITY_EPOCH,
                tlv_type::MEMBER_EPOCH] {
        client.on_frame(1402, change_field(&ack, typ));
        client.on_frame(1403, change_field(&done, typ));
    }
    assert_eq!((client.counters.cmd_acks, client.counters.done_rx), (0, 0));
    client.on_frame(1404, ack.clone());
    client.on_frame(1491, repeat);
    client.on_frame(1902, replay);
    client.on_frame(1902, change_field(&done, tlv_type::RESULT));
    assert_eq!((client.counters.cmd_acks, client.counters.done_rx), (1, 0));
    client.on_frame(1903, done.clone());
    client.on_frame(1904, done);
    client.on_frame(1905, ack);
    assert_eq!((client.counters.cmd_acks, client.counters.done_rx), (1, 1));
}

#[test]
fn command_deadline_and_owner_loss_stop_execution() {
    for revoke in [false, true] {
        let (mut r, cmd) = command_pair(5000);
        let motor = r.world.device_mut("act-01").unwrap();
        let ack = command_frame(motor.on_frame(1401, cmd), ftype::ACK);
        let deadline = motor.pending_cmds[0].deadline_ms;
        let now = if revoke {
            motor.owner = None;
            1410
        } else {
            motor.owner.as_mut().unwrap().expires_ms = deadline + 1000;
            deadline
        };
        let done = command_frame(motor.tick(now), ftype::DONE);
        assert!(motor.pending_cmds.is_empty());
        let client = r.world.device_mut("hmi-cmd").unwrap();
        client.on_frame(1402, ack);
        let actions = client.on_frame(now + 1, done);
        assert_eq!((client.counters.done_rx, client.counters.done_errors), (1, 1));
        assert!(actions.iter().any(|a| matches!(a, Action::Trace { kind: "cmd_done", detail, .. }
            if detail.contains("E_LEASE") && detail.contains("失效"))));
    }
}

#[test]
fn command_missing_done_reports_one_timeout_and_ignores_late_result() {
    let (mut r, cmd) = command_pair(100);
    let motor = r.world.device_mut("act-01").unwrap();
    let ack = command_frame(motor.on_frame(1401, cmd), ftype::ACK);
    let done = command_frame(motor.tick(1501), ftype::DONE);
    let client = r.world.device_mut("hmi-cmd").unwrap();
    client.on_frame(1402, ack);
    let expired = |a: &Action| matches!(a, Action::Trace { kind: "cmd_timeout", .. });
    assert!(client.tick(7400).iter().any(expired));
    assert!(!client.tick(7401).iter().any(expired));
    client.on_frame(7402, done);
    assert_eq!(client.counters.done_rx, 0);
}

#[test]
fn reconnect_reuses_the_original_binding_after_partition() {
    let mut runner = start(include_str!("../../../scenarios/fast_reconnect.json"));
    runner.advance_to(1499).unwrap();
    let initial = binding(&runner, "hmi-01", "plc-01");
    runner.advance_to(6999).unwrap();
    assert_ne!(runner.world.stage_of("hmi-01", "plc-01"), Some(Stage::Active));
    runner.run_to_end().unwrap();
    assert!(runner.world.session_resumed("hmi-01", "plc-01"));
    let restored = binding(&runner, "hmi-01", "plc-01");
    assert_eq!(initial.binding_id, restored.binding_id);
}

#[test]
fn renegotiation_changes_period_without_replacing_binding() {
    let mut runner = start(include_str!("../../../scenarios/renegotiate.json"));
    runner.advance_to(1999).unwrap();
    let initial = binding(&runner, "app-rn", "sensor-rn");
    runner.run_to_end().unwrap();
    let updated = binding(&runner, "app-rn", "sensor-rn");
    assert_eq!((initial.t_pub_ms, updated.t_pub_ms), (500, 50));
    assert_eq!(initial.binding_id, updated.binding_id);
    assert_eq!(initial.session_id, updated.session_id);
    assert_eq!(initial.grant_epoch, updated.grant_epoch);
}

#[test]
fn rejected_timing_has_no_usable_binding() {
    let mut runner = start(include_str!("../../../scenarios/negotiate_reject.json"));
    runner.run_to_end().unwrap();
    let app = runner.world.device("app-01").unwrap();
    let sensor = runner.world.device("fast-01").unwrap();
    let session = app.session(sensor.did).unwrap();
    assert_eq!(session.stage, Stage::Failed);
    assert_eq!(session.error, Some(ErrCode::Negotiate));
    assert!(session.contract.is_none());
    assert_eq!(app.counters.events_rx, 0);
}

#[test]
fn guest_write_cannot_change_the_valve_position() {
    let mut runner = start(include_str!("../../../scenarios/write.json"));
    let valve = |r: &ScenarioRunner| r.world.device("valve-01").unwrap().points[&(7, 0)].value;
    runner.advance_to(2599).unwrap();
    assert_eq!(runner.world.total_writes_ok(), 1);
    assert_eq!(runner.world.total_writes_rejected(), 0);
    assert_eq!(valve(&runner), 65.0);
    runner.run_to_end().unwrap();
    assert_eq!(runner.world.total_writes_rejected(), 1);
    assert_eq!(valve(&runner), 65.0);
}

const TEMPERATURES: &str = include_str!("../../../scenarios/match_index.json");

#[test]
fn exact_index_is_independent_of_advertisement_order() {
    let mut scenario = Scenario::parse(TEMPERATURES).unwrap();
    for _ in 0..2 {
        let mut runner = ScenarioRunner::new(scenario.clone()).unwrap();
        runner.run_to_end().unwrap();
        assert_eq!(binding(&runner, "monitor", "thermometer").index, 2);
        assert!(runner.world.received_value("monitor", 1, 0).is_none());
        scenario.devices[0].caps.reverse();
    }
}

#[test]
fn missing_index_does_not_fall_back_to_another_temperature() {
    let mut scenario = Scenario::parse(TEMPERATURES).unwrap();
    scenario.devices[1].reqs[0].index = Some(3);
    let mut runner = ScenarioRunner::new(scenario).unwrap();
    runner.run_to_end().unwrap();
    assert!(runner.world.contract_of("monitor", "thermometer").is_none());
    assert_eq!(runner.world.device("monitor").unwrap().counters.events_rx, 0);
}

#[test]
fn invalid_indexes_cannot_silently_select_another_point() {
    for invalid in ["-1", "1.5", "65536", "null", "true"] {
        let json = TEMPERATURES.replace(r#""index": 2, "qty""#, &format!(r#""index": {invalid}, "qty""#));
        assert!(Scenario::parse(&json).unwrap_err().contains("index"));
    }
}

const OBJECTS: &str = include_str!("../../../scenarios/match_object.json");

#[test]
fn a_missing_battery_never_substitutes_ambient_data() {
    let mut runner = start(OBJECTS);
    runner.advance_to(1499).unwrap();
    assert_eq!(runner.world.received_value("monitor", 2, 0), None);
    runner.advance_to(5000).unwrap();
    assert_eq!(binding(&runner, "monitor", "pack-sensor").index, 2);
    assert!(runner.world.set_device_power("pack-sensor", false));
    runner.run_to_end().unwrap();
    assert!(runner.world.contract_of("monitor", "ambient-sensor").is_none());
    let (value, stale, _) = runner.world.received_value("monitor", 2, 0).unwrap();
    assert_eq!(value, 42.0);
    assert!(stale);
}

#[test]
fn selection_follows_the_installation_after_sensor_replacement() {
    let mut scenario = Scenario::parse(OBJECTS).unwrap();
    scenario.devices[1].did = "00000000-00000999".into();
    scenario.devices.swap(0, 1);
    scenario.devices[2].reqs[0].index = None;
    let mut runner = ScenarioRunner::new(scenario).unwrap();
    runner.run_to_end().unwrap();
    assert_eq!(binding(&runner, "monitor", "pack-sensor").index, 2);
    assert!(runner.world.contract_of("monitor", "ambient-sensor").is_none());
}

#[test]
fn unlabelled_sources_and_wrong_point_numbers_do_not_satisfy_object_requests() {
    let mut scenario = Scenario::parse(OBJECTS).unwrap();
    scenario.devices[0].caps[0].measured_object = None;
    scenario.devices[1].caps[0].index = 3;
    let mut runner = ScenarioRunner::new(scenario).unwrap();
    runner.run_to_end().unwrap();
    assert_eq!(runner.world.device("monitor").unwrap().counters.events_rx, 0);
    assert!(runner.world.device("monitor").unwrap().active_sessions().next().is_none());
}

#[test]
fn invalid_object_names_and_ambiguous_addresses_are_rejected() {
    for invalid in ["null", "false", "42", r#""  ""#] {
        let json = OBJECTS.replace(r#""battery-01""#, invalid);
        assert!(Scenario::parse(&json).unwrap_err().contains("measured_object"));
    }
    let mut scenario = Scenario::parse(OBJECTS).unwrap();
    let duplicate = scenario.devices[0].caps[0].clone();
    scenario.devices[0].caps.push(duplicate);
    assert!(scenario.validate().has_errors());
    scenario.devices[0].caps.pop();
    scenario.devices[0].did = scenario.devices[1].did.clone();
    assert!(scenario.validate().has_errors());
}

#[test]
fn public_screening_explains_rejections_even_when_another_point_binds() {
    let mut scene = Scenario::parse(TEMPERATURES).unwrap();
    scene.devices[0].caps[0].purpose = Some("setpoint".into());
    scene.devices[0].caps[1].purpose = Some("air_temperature".into());
    scene.devices[1].reqs[0].purpose = Some("air_temperature".into());
    let mut r = ScenarioRunner::new(scene).unwrap();
    r.run_to_end().unwrap();
    assert_eq!(binding(&r, "monitor", "thermometer").index, 2);
    let rejection = r.world.trace.entries().iter().find(|e| {
        e.from == "monitor" && e.to == "thermometer" && e.kind == "match_rejected"
    }).unwrap();
    assert!(rejection.detail.contains("1/0"));
    assert!(rejection.detail.contains("index 当前 1，要求 2"));
    assert!(rejection.detail.contains("purpose 当前 setpoint，要求 air_temperature"));
    assert!(!rejection.detail.contains("perm"));
}

#[test]
fn wildcard_selection_is_independent_of_descriptor_order() {
    for reverse in [false, true] {
        let mut scene = Scenario::parse(TEMPERATURES).unwrap();
        scene.devices[1].reqs[0].index = None;
        if reverse {
            scene.devices[0].caps.reverse();
        }
        let mut r = ScenarioRunner::new(scene).unwrap();
        r.run_to_end().unwrap();
        assert_eq!(binding(&r, "monitor", "thermometer").index, 1);
        assert!(r.world.trace.entries().iter().any(|e| {
            e.kind == "match" && e.from == "monitor"
                && e.detail.contains("2 组通过初筛") && e.detail.contains("1/0")
        }));
    }
}

#[test]
fn object_mismatch_identifies_the_required_installation() {
    let mut r = start(OBJECTS);
    r.advance_to(1499).unwrap();
    assert!(r.world.trace.entries().iter().any(|e| {
        e.kind == "match_rejected" && e.to == "ambient-sensor"
            && e.detail.contains("measured_object 当前 本地清单无匹配记录，要求 battery-01")
    }));
    assert!(r.world.contract_of("monitor", "ambient-sensor").is_none());
}

#[test]
fn limiting_rejection_details_does_not_hide_a_later_valid_point() {
    let mut scene = Scenario::parse(TEMPERATURES).unwrap();
    let caps = &mut scene.devices[0].caps;
    for index in 3..=10 {
        let mut point = caps[0].clone();
        point.index = index;
        caps.insert(1, point);
    }
    let mut r = ScenarioRunner::new(scene).unwrap();
    r.run_to_end().unwrap();
    assert_eq!(binding(&r, "monitor", "thermometer").index, 2);
    assert!(r.world.trace.entries().iter().any(|e| e.kind == "match_rejected_more" && e.detail.contains("另有 1 组")));
}
