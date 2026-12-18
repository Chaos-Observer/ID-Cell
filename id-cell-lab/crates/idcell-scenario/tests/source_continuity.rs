use idcell_scenario::{Scenario, ScenarioRunner};

const CASE: &str = include_str!("../../../scenarios/source_continuity.json");

fn start(text: &str) -> ScenarioRunner {
    ScenarioRunner::new(Scenario::parse(text).unwrap()).unwrap()
}

fn value(r: &ScenarioRunner) -> f64 {
    r.world.device("monitor").unwrap().points[&(8, 0)].value
}

fn selected(r: &ScenarioRunner, name: &str) -> bool {
    let s = &r.world.device("monitor").unwrap().logic_state[0];
    s.selected_peer == Some(r.world.device(name).unwrap().did)
}

#[test]
fn switches_immediately_but_moves_by_at_most_one_degree_per_sample() {
    let mut r = start(CASE);
    r.advance_to(1500).unwrap();
    assert_eq!(value(&r), 42.0);
    r.advance_to(1750).unwrap();
    assert!(selected(&r, "backup"));
    assert_eq!(value(&r), 41.0);
    let mut previous = value(&r);
    for t in (1850..=2550).step_by(100) {
        r.advance_to(t).unwrap();
        assert!((0.0..=1.000001).contains(&(previous - value(&r))));
        previous = value(&r);
    }
    assert_eq!(previous, 36.0);
    r.run_to_end().unwrap();
    assert!(selected(&r, "backup"));
    assert_eq!(value(&r), 36.0);
    assert_eq!(r.world.trace.entries().iter().filter(|e| e.kind == "source_deviation").count(), 1);
}

#[test]
fn exact_limit_allows_recovery_and_slews_in_both_directions() {
    let mut r = start(&CASE.replace(r#""max_return_delta": 2"#, r#""max_return_delta": 6"#));
    r.advance_to(3150).unwrap();
    assert!(selected(&r, "backup"));
    assert_eq!(value(&r), 36.0);
    r.advance_to(3250).unwrap();
    assert!(selected(&r, "main"));
    assert!((36.0..=37.0).contains(&value(&r)));
    r.run_to_end().unwrap();
    assert_eq!(value(&r), 42.0);
}

#[test]
fn an_unavailable_backup_cannot_keep_blocking_the_live_primary() {
    let mut r = start(CASE);
    r.advance_to(3500).unwrap();
    assert!(selected(&r, "backup"));
    assert!(r.world.set_device_power("backup", false));
    r.advance_to(3550).unwrap();
    assert!(selected(&r, "main"));
    assert!(value(&r) <= 37.0);
}

#[test]
fn snapshot_distinguishes_slew_blocked_return_and_waiting_for_samples() {
    let mut r = start(CASE);
    let sources = |r: &ScenarioRunner| {
        r.world.snapshot(0).devices.into_iter().find(|d| d.name == "monitor").unwrap().sources
    };
    r.advance_to(1750).unwrap();
    let rows = sources(&r);
    assert!(!rows[0].available && rows[1].selected);
    assert_eq!((rows[1].input, rows[1].output), (Some(36.0), Some(41.0)));
    r.advance_to(3100).unwrap();
    assert_eq!(sources(&r)[0].blocked_limit, Some(2.0));
    assert!(r.world.snapshot(0).to_json().contains(r#""blocked_limit":2"#));
    let mut r = start(include_str!("../../../scenarios/source_failover.json"));
    // READ 请求与响应各经过一次 2 ms 链路。
    r.advance_to(3104).unwrap();
    assert_eq!(sources(&r)[0].remaining_ms, Some(100));
    r.advance_to(3204).unwrap();
    assert!(sources(&r)[0].selected);
    assert_eq!(sources(&r)[0].remaining_ms, None);
}

#[test]
fn invalid_limits_fail_during_parse() {
    for invalid in ["-1", "0", "null", "false"] {
        let text = CASE.replace(r#""max_output_rate": 10"#, &format!(r#""max_output_rate": {invalid}"#));
        assert!(Scenario::parse(&text).is_err());
    }
    assert!(Scenario::parse(&CASE.replace("aggregate", "threshold")).is_err());
    assert!(Scenario::parse(&CASE.replace(r#""max_return_delta": 2"#, r#""max_return_delta": -1"#)).is_err());
}
