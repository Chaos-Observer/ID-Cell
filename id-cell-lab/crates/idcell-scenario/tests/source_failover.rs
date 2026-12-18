use idcell_core::consts::quality;
use idcell_scenario::{Scenario, ScenarioRunner};

const CASE: &str = include_str!("../../../scenarios/source_failover.json");

fn start() -> ScenarioRunner {
    ScenarioRunner::new(Scenario::parse(CASE).unwrap()).unwrap()
}

fn check(r: &ScenarioRunner, peer: &str, value: f64) {
    let monitor = r.world.device("monitor").unwrap();
    let did = r.world.device(peer).unwrap().did;
    assert_eq!(monitor.logic_state[0].selected_peer, Some(did));
    let output = &monitor.points[&(8, 0)];
    assert_eq!((output.value, output.quality), (value, quality::GOOD));
}

#[test]
fn failover_is_immediate_but_return_requires_fresh_samples() {
    let mut r = start();
    r.advance_to(1400).unwrap();
    check(&r, "main", 42.0);
    r.advance_to(1800).unwrap();
    check(&r, "backup", 36.0);
    r.advance_to(2900).unwrap();
    check(&r, "backup", 36.0);
    let monitor = r.world.device("monitor").unwrap();
    let (_, since) = monitor.logic_state[0].recovering.unwrap();
    r.advance_to(since + 499).unwrap();
    check(&r, "backup", 36.0);
    r.advance_to(since + 500).unwrap();
    check(&r, "main", 42.0);
    r.run_to_end().unwrap();
    assert_eq!(r.world.total_logic_fired(), 3);
}

#[test]
fn interrupted_recovery_restarts_the_wait() {
    let mut r = start();
    r.advance_to(2800).unwrap();
    assert!(r.world.set_device_publishing("main", false));
    r.advance_to(3200).unwrap();
    assert!(r.world.set_device_publishing("main", true));
    r.advance_to(3500).unwrap();
    check(&r, "backup", 36.0);
    r.run_to_end().unwrap();
    check(&r, "main", 42.0);
}

#[test]
fn loss_of_both_sources_invalidates_output_and_recovery_restores_it() {
    let mut r = start();
    r.advance_to(2000).unwrap();
    assert!(r.world.set_device_power("backup", false));
    r.advance_to(2100).unwrap();
    let monitor = r.world.device("monitor").unwrap();
    assert!(monitor.logic_state[0].selected_peer.is_none());
    assert_eq!(monitor.points[&(8, 0)].quality, quality::BAD);
    r.advance_to(2900).unwrap();
    check(&r, "main", 42.0);
}

#[test]
fn pinned_source_ignores_another_healthy_device_with_the_same_point() {
    let mut scenario = Scenario::parse(CASE).unwrap();
    let rule = &mut scenario.devices[2].logic[0];
    rule.source_peers = vec!["backup".into()];
    rule.recover_ms = 0;
    let mut r = ScenarioRunner::new(scenario).unwrap();
    r.run_to_end().unwrap();
    check(&r, "backup", 36.0);
    assert_eq!(r.world.total_logic_fired(), 1);
}

#[test]
fn incompatible_and_unknown_sources_are_rejected() {
    let mut scenario = Scenario::parse(CASE).unwrap();
    scenario.devices[1].caps[0].measured_object = Some("ambient".into());
    assert!(scenario.validate().has_errors());
    let mut scenario = Scenario::parse(CASE).unwrap();
    scenario.devices[2].logic[0].source_peers[1] = "unknown".into();
    assert!(scenario.validate().has_errors());
    assert!(Scenario::parse(&CASE.replace(r#"["main", "backup"]"#, r#"["main", "main"]"#)).is_err());
}
