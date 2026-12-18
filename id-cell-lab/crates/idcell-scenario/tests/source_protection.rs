use idcell_core::consts::quality;
use idcell_scenario::{Scenario, ScenarioRunner};

const CASE: &str = include_str!("../../../scenarios/source_protection.json");

fn check(r: &mut ScenarioRunner, at: u64, peer: Option<&str>, value: f64, actions: u64) {
    r.advance_to(at).unwrap();
    let heater = r.world.device("heater").unwrap();
    let state = &heater.logic_state[0];
    let p = &heater.points[&(8, 0)];
    assert_eq!(state.selected_peer, peer.map(|s| r.world.device(s).unwrap().did), "{at}");
    assert_eq!(p.value, value, "{at}");
    assert_eq!(p.quality, if peer.is_some() { quality::GOOD } else { quality::BAD });
    assert_eq!(heater.counters.fail_safe_actions, actions, "{at}");
}

#[test]
fn outlier_is_visible_but_cannot_drive_the_heater() {
    let mut r = ScenarioRunner::new(Scenario::parse(CASE).unwrap()).unwrap();
    check(&mut r, 1400, Some("main"), 60.0, 0);
    check(&mut r, 1800, Some("backup"), 20.0, 0);
    let snap = r.world.snapshot(0);
    let rows = &snap.devices.iter().find(|d| d.name == "heater").unwrap().sources;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].input, Some(122.0));
    assert!(rows[0].out_of_range && !rows[0].available);
    assert!(rows.iter().all(|s| s.peer != "ambient"));
    check(&mut r, 2310, None, 0.0, 1);
    check(&mut r, 2950, None, 0.0, 1);
    check(&mut r, 5500, Some("replacement"), 60.0, 1);
}

#[test]
fn object_selection_needs_explicit_unambiguous_configuration() {
    for bounds in ["[90, -30]", "[0]", "[0, false]", "null"] {
        assert!(Scenario::parse(&CASE.replace("[-30, 90], \"op\"", &format!("{bounds}, \"op\""))).is_err());
    }
    assert!(Scenario::parse(&CASE.replace("\"source_object\"", "\"source_peers\": [\"main\"], \"source_object\"")).is_err());
    let mut sc = Scenario::parse(CASE).unwrap();
    sc.devices.last_mut().unwrap().reqs[0].measured_object = None;
    assert!(sc.validate().has_errors());
}
