use idcell_scenario::{Scenario, ScenarioRunner};

const TARGET: &str = include_str!("../../../scenarios/target_timeout.json");
const SOURCES: &str = include_str!("../../../scenarios/source_isolation.json");

fn start(text: &str) -> ScenarioRunner {
    ScenarioRunner::new(Scenario::parse(text).unwrap()).unwrap()
}

fn position(r: &ScenarioRunner) -> f64 {
    r.world.device("valve").unwrap().points[&(7, 0)].value
}

#[test]
fn only_accepted_targets_extend_the_deadline_and_can_restart_control() {
    let mut r = start(TARGET);
    // 第二次写入在 1301 ms 到达，越界请求不续期。
    r.advance_to(1650).unwrap();
    assert_eq!(position(&r), 75.0);
    r.advance_to(1651).unwrap();
    assert_eq!(position(&r), 5.0);
    let owner = r.world.device("valve").unwrap().owner.as_ref().unwrap();
    assert!(owner.expires_ms > r.world.now_ms);
    assert!(r.world.request_write("controller", "valve", 7, 0, 60.0, "恢复"));
    r.advance_to(1653).unwrap();
    assert_eq!(position(&r), 60.0);
    r.run_to_end().unwrap();
    assert_eq!(position(&r), 5.0);
    assert_eq!(r.world.total_fail_safe_actions(), 2);
    r.reset();
    r.advance_to(1000).unwrap();
    assert_eq!(r.world.total_fail_safe_actions(), 0);
}

#[test]
fn timeout_cancels_an_unfinished_move() {
    let json = TARGET.replace(r#""values": ["#, r#""actuators":[{"index":7,"travel_ms":1000,"initial":5}],"values": ["#);
    let mut r = start(&json);
    r.advance_to(1600).unwrap();
    assert!(position(&r) > 5.0);
    r.advance_to(1651).unwrap();
    assert_eq!(position(&r), 5.0);
    assert!(r.world.device("valve").unwrap().act_states.is_empty());
    r.run_to_end().unwrap();
    assert_eq!(position(&r), 5.0);
}

#[test]
fn target_timeout_requires_an_explicit_in_range_action() {
    for invalid in ["-1", "0", "0.5", "4294967296", "null"] {
        assert!(Scenario::parse(&TARGET.replace("350", invalid)).is_err());
    }
    for invalid in ["0", "2"] {
        let text = TARGET.replace(r#""fail_action": 1"#, &format!(r#""fail_action": {invalid}"#));
        assert!(Scenario::parse(&text).unwrap().validate().has_errors());
    }
}

#[test]
fn equal_point_numbers_cannot_mask_a_disconnected_source() {
    let mut r = start(SOURCES);
    r.run_to_end().unwrap();
    let world = &r.world;
    let monitor = world.device("monitor").unwrap();
    assert!(world.received_value("monitor", 2, 0).is_none());
    for (name, value, stale) in [("battery", 42.0, true), ("ambient", 22.0, false)] {
        let peer = world.device(name).unwrap().did;
        let reading = monitor.received_from(Some(peer), 2, 0).unwrap();
        assert_eq!((reading.value, reading.stale), (value, stale));
    }
    let snapshot = world.snapshot(0);
    let values = &snapshot.devices.iter().find(|d| d.name == "monitor").unwrap().values;
    assert_eq!(values.len(), 2);
    assert!(values.iter().any(|v| v.source.as_deref() == Some("ambient") && !v.stale));
}

#[test]
fn shorter_stale_period_does_not_expire_a_slow_source() {
    let text = SOURCES.replace("power_off", "stop_publish").replace("2050", "2600");
    let mut r = start(&text);
    r.run_to_end().unwrap();
    let monitor = r.world.device("monitor").unwrap();
    for (name, stale) in [("battery", true), ("ambient", false)] {
        let peer = r.world.device(name).unwrap().did;
        assert_eq!(monitor.received_from(Some(peer), 2, 0).unwrap().stale, stale);
    }
}
