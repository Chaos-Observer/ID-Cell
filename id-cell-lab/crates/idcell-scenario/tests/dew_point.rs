//! 计算节点应在两个输入均有效时提供结果，输入断流后不能刷新旧值。
use idcell_scenario::{Scenario, ScenarioRunner};
use idcell_engine::ReceivedValue;

const CASE: &str = include_str!("../../../scenarios/dew_point.json");

fn start(case: &str) -> ScenarioRunner {
    ScenarioRunner::new(Scenario::parse(case).unwrap()).unwrap()
}

fn displayed(r: &ScenarioRunner) -> Option<&ReceivedValue> {
    let calculator = r.world.device("calculator").unwrap();
    let display = r.world.device("display").unwrap();
    let contract = r.world.contract_of("display", "calculator")?;
    display.received_from(Some(calculator.did), contract.index, contract.sub)
}

#[test]
fn matched_inputs_stop_and_recover_even_when_the_value_is_unchanged() {
    let mut r = start(CASE);
    r.advance_to(1400).unwrap();
    let calc = r.world.device("calculator").unwrap();
    let battery = r.world.device("battery").unwrap();
    assert!(calc.received_from(Some(battery.did), 2, 0).is_none());
    assert!(r.world.contract_of("display", "air").is_none());
    let first = displayed(&r).unwrap();
    assert!(!first.stale && first.quality == 0 && first.prov == 2);
    assert!((first.value - 16.693).abs() < 0.01);
    r.advance_to(2200).unwrap();
    let old = displayed(&r).unwrap();
    assert!(old.stale && old.quality != 0);
    let last = old.received_ms;
    r.advance_to(2750).unwrap();
    assert_eq!(displayed(&r).unwrap().received_ms, last);
    r.run_to_end().unwrap();
    let fresh = displayed(&r).unwrap();
    assert!(!fresh.stale && fresh.quality == 0 && fresh.received_ms > 2800);
    assert!((fresh.value - 16.693).abs() < 0.01);
}

#[test]
fn purpose_is_a_hard_semantic_constraint_and_point_number_is_optional() {
    let mut r = start(CASE);
    let display = r.world.device("display").unwrap();
    let demand = &display.reqs[0];
    assert_eq!(demand.index, None);
    assert_eq!(demand.purpose.as_deref(), Some("dew_point"));
    r.advance_to(1300).unwrap();
    let provider = r.world.device("calculator").unwrap();
    let cap = provider.caps.iter().find(|c| c.index == 8).unwrap();
    assert_eq!(cap.purpose.as_deref(), Some("dew_point"));
    assert!(r.world.contract_of("display", "calculator").is_some());
}

#[test]
fn missing_or_invalid_humidity_never_produces_a_sample() {
    for case in [
        CASE.replace(r#""at_ms": 1500"#, r#""at_ms": 0"#),
        CASE.replace(r#""base": 60"#, r#""base": 0"#),
        CASE.replace(r#""base": 60"#, r#""base": 110"#),
    ] {
        let mut r = start(&case);
        r.advance_to(1300).unwrap();
        assert!(r.world.contract_of("display", "calculator").is_some());
        assert!(displayed(&r).is_none());
    }
}

#[test]
fn saturated_air_has_dew_point_equal_to_air_temperature() {
    let mut r = start(&CASE.replace(r#""base": 60"#, r#""base": 100"#));
    r.advance_to(1300).unwrap();
    assert!((displayed(&r).unwrap().value - 25.0).abs() < 1e-9);
}

#[test]
fn swapped_inputs_and_measured_output_are_invalid() {
    for case in [
        CASE.replace(r#"["2.0", "3.0"]"#, r#"["3.0", "2.0"]"#),
        CASE.replace(r#""prov": 2"#, r#""prov": 0"#),
    ] {
        assert!(ScenarioRunner::new(Scenario::parse(&case).unwrap()).is_err());
    }
}

#[test]
fn excessive_arrival_skew_and_bad_quality_block_the_output() {
    let mut r = start(CASE);
    r.advance_to(1400).unwrap();
    let humidity = r.world.device("humidity").unwrap().did;
    let display = r.world.device("display").unwrap().did;
    let calc = r.world.device_mut("calculator").unwrap();
    let key = (humidity, 3, 0);
    let t = calc.received_from(None, 2, 0).unwrap().received_ms;
    let sample = calc.recv.get_mut(&key).unwrap();
    sample.received_ms = t - 101;
    let read = idcell_core::Frame::new(idcell_core::ftype::READ)
        .route(display, calc.did)
        .with_payload(idcell_core::encode_tlvs(&[idcell_core::Tlv::new(
            8, 0, idcell_core::tlv_type::INDEX, 8u16.to_be_bytes().to_vec(),
        )]));
    let replies = |actions: Vec<idcell_engine::Action>| actions.iter().any(|a|
        matches!(a, idcell_engine::Action::Send { frame, .. }
            if frame.frame_type == idcell_core::ftype::READ));
    assert!(!replies(calc.on_frame(1401, read.clone())));
    calc.recv.get_mut(&key).unwrap().received_ms = t - 100;
    assert!(replies(calc.on_frame(1402, read.clone())));
    calc.recv.get_mut(&key).unwrap().quality = idcell_core::quality::BAD;
    assert!(!replies(calc.on_frame(1403, read)));
}

/// 独立启动验证替换后的安装清单，显示端需求保持原样。
#[test]
fn renamed_provider_and_renumbered_output_need_no_display_change() {
    let baseline = start(CASE);
    let original_did = baseline.world.device("calculator").unwrap().did;
    let original_demand = baseline.world.device("display").unwrap().reqs[0].encode();
    for (name, index) in [("calculator", 8), ("replacement", 47)] {
        let case = CASE.replace("calculator", name)
            .replace("\"index\": 8", &format!("\"index\": {index}"))
            .replace("\"8.0\"", &format!("\"{index}.0\""));
        let mut scene = Scenario::parse(&case).unwrap();
        if name == "replacement" {
            scene.devices.iter_mut().find(|d| d.name == name).unwrap().did = "0000000000000047".into();
        }
        let mut r = ScenarioRunner::new(scene).unwrap();
        r.advance_to(1300).unwrap();
        let contract = r.world.contract_of("display", name).unwrap();
        assert_eq!(contract.index, index);
        let provider = r.world.device(name).unwrap();
        let display = r.world.device("display").unwrap();
        assert_eq!(display.reqs[0].encode(), original_demand);
        if name == "replacement" { assert_ne!(provider.did, original_did); }
        let value = display.received_from(Some(provider.did), contract.index, contract.sub).unwrap();
        assert!(!value.stale && (value.value - 16.693).abs() < 0.01 && value.prov == 2);
        assert!(r.world.contract_of("display", "air").is_none());
    }
}

#[test]
fn purpose_is_not_inferred_from_labels_or_units() {
    let mut scene = Scenario::parse(CASE).unwrap();
    let display = scene.devices.iter_mut().find(|d| d.name == "display").unwrap();
    display.reqs[0].purpose = Some("other.dew_point".into());
    let mut r = ScenarioRunner::new(scene).unwrap();
    r.advance_to(1300).unwrap();
    assert!(r.world.contract_of("display", "calculator").is_none());
    assert!(r.world.contract_of("display", "air").is_none());
    assert!(displayed(&r).is_none());
}

#[test]
fn dew_point_rule_requires_the_declared_input_and_output_purposes() {
    for (from, to) in [
        ("air_temperature", "setpoint"),
        ("relative_humidity", "ratio"),
        ("dew_point", "air_temperature"),
    ] {
        assert!(ScenarioRunner::new(Scenario::parse(&CASE.replace(&format!("\"purpose\": \"{from}\""), &format!("\"purpose\": \"{to}\""))).unwrap()).is_err());
    }
    for value in ["", "DewPoint", "dew point", " dew_point", "露点"] {
        assert!(Scenario::parse(&CASE.replace("dew_point\",", &format!("{value}\","))).is_err());
    }
}

#[test]
fn matching_purpose_cannot_override_the_installation_object() {
    let mut scene = Scenario::parse(CASE).unwrap();
    let display = scene.devices.iter_mut().find(|d| d.name == "display").unwrap();
    display.reqs[0].measured_object = Some("other_room".into());
    let mut r = ScenarioRunner::new(scene).unwrap();
    r.advance_to(1300).unwrap();
    assert!(r.world.contract_of("display", "calculator").is_none());
    assert!(displayed(&r).is_none());
}

const REPLACEMENT: &str = include_str!("../../../scenarios/dew_point_replace.json");

#[test]
fn running_display_rebinds_and_ignores_a_delayed_read_from_the_old_provider() {
    use idcell_core::{Frame, Tlv, encode_tlvs, ftype, tlv_type};
    use idcell_engine::{Action, Stage};

    let mut r = start(REPLACEMENT);
    r.advance_to(1400).unwrap();
    let display = r.world.device("display").unwrap();
    let demand = display.reqs[0].encode();
    let old = r.world.device("calculator").unwrap().did;
    let new = r.world.device("replacement").unwrap().did;
    assert_ne!(old, new);
    assert_eq!(r.world.contract_of("display", "calculator").unwrap().index, 8);
    let first = displayed(&r).unwrap();
    assert!(!first.stale && (first.value - 16.693).abs() < 0.01);

    // 保留旧设备实际生成的 READ 应答，等换机完成再投递。
    let request = Frame::new(ftype::READ).route(display.did, old)
        .with_payload(encode_tlvs(&[Tlv::new(
            8, 0, tlv_type::INDEX, 8u16.to_be_bytes().to_vec(),
        )]));
    let delayed = r.world.device_mut("calculator").unwrap().on_frame(1400, request)
        .into_iter().find_map(|action| match action {
            Action::Send { frame, .. } if frame.frame_type == ftype::READ => Some(frame),
            _ => None,
        }).unwrap();

    r.advance_to(4000).unwrap();
    assert_eq!(r.world.stage_of("display", "calculator"), Some(Stage::Closed));
    let display = r.world.device("display").unwrap();
    let obsolete = display.received_from(Some(old), 8, 0).unwrap();
    assert!(obsolete.stale);
    let last = obsolete.received_ms;
    assert!(display.active_sessions().next().is_none());

    r.run_to_end().unwrap();
    assert_eq!(r.world.stage_of("display", "replacement"), Some(Stage::Active));
    let c = r.world.contract_of("display", "replacement").unwrap();
    assert_eq!((c.index, c.sub), (47, 0));
    let display = r.world.device_mut("display").unwrap();
    assert_eq!(display.reqs[0].encode(), demand);
    let fresh = display.received_from(Some(new), 47, 0).unwrap();
    assert!(!fresh.stale && fresh.quality == 0 && fresh.prov == 2);
    assert!(fresh.received_ms > 4200 && (fresh.value - 16.693).abs() < 0.01);
    let timestamp = fresh.received_ms;
    let reads = display.counters.reads_rx;
    display.on_frame(15001, delayed);
    assert_eq!(display.counters.reads_rx, reads);
    let obsolete = display.received_from(Some(old), 8, 0).unwrap();
    assert!(obsolete.stale && obsolete.received_ms == last);
    let current = display.received_from(Some(new), 47, 0).unwrap();
    assert!(!current.stale && current.received_ms == timestamp);
}

#[test]
fn silent_partition_allows_replacement_only_after_link_timeout() {
    let mut r = start(&REPLACEMENT.replace(
        r#""kind": "power_off", "device": "calculator""#,
        r#""kind": "partition", "a": "calculator", "b": "display""#,
    ));
    r.advance_to(4000).unwrap();
    assert!(displayed(&r).unwrap().stale);
    assert_eq!(r.world.device("display").unwrap().counters.session_timeouts, 0);
    r.run_to_end().unwrap();
    assert_eq!(r.world.device("display").unwrap().counters.session_timeouts, 1);
    let new = r.world.device("replacement").unwrap().did;
    let display = r.world.device("display").unwrap();
    let fresh = display.received_from(Some(new), 47, 0).unwrap();
    assert!(!fresh.stale && fresh.quality == 0 && fresh.received_ms > 4200);
}

#[test]
fn replacement_in_a_different_room_cannot_restore_the_display() {
    let mut scene = Scenario::parse(REPLACEMENT).unwrap();
    let replacement = scene.devices.iter_mut().find(|d| d.name == "replacement").unwrap();
    replacement.caps[0].measured_object = Some("other_room".into());
    for input in &mut replacement.reqs {
        input.measured_object = Some("other_room".into());
    }
    let mut r = ScenarioRunner::new(scene).unwrap();
    r.run_to_end().unwrap();
    let old = r.world.device("calculator").unwrap().did;
    let display = r.world.device("display").unwrap();
    assert!(display.received_from(Some(old), 8, 0).unwrap().stale);
    assert!(r.world.contract_of("display", "replacement").is_none());
    assert!(display.received_from(None, 47, 0).is_none());
    assert!(display.active_sessions().next().is_none());
}
