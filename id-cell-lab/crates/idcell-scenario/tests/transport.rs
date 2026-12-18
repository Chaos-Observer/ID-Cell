//! 同一份水温描述和需求只更换通信环境。所有时间都来自虚拟时钟。
use idcell_core::ErrCode;
use idcell_engine::Stage;
use idcell_scenario::{Scenario, ScenarioRunner};

const WATER: &str = include_str!("../../../scenarios/capability_read.json");

fn scenario(link: &str) -> Result<Scenario, String> {
    let source = WATER.replace(
        r#"{ "media": "loopback", "delay_ms": 1, "t_link_min_ms": 1 }"#,
        link,
    );
    assert_ne!(source, WATER, "水温示例的链路配置未替换");
    Scenario::parse(&source)
}

fn run(sc: Scenario) -> ScenarioRunner {
    let mut runner = ScenarioRunner::new(sc).unwrap();
    runner.run_to_end().unwrap();
    runner
}

fn check_reader(r: &ScenarioRunner, name: &str, period: u32) {
    for (local, remote) in [(name, "sensor"), ("sensor", name)] {
        assert_eq!(r.world.stage_of(local, remote), Some(Stage::Active), "{local}");
        let c = r.world.contract_of(local, remote).unwrap();
        assert_eq!((c.index, c.sub, c.unit.as_str()), (2, 0, "Cel"));
        assert_eq!(c.t_pub_ms, period, "{local}");
    }
    let sensor = r.world.device("sensor").unwrap();
    let reader = r.world.device(name).unwrap();
    let sample = reader.received_from(Some(sensor.did), 2, 0).unwrap();
    assert_eq!((sample.value, sample.quality, sample.stale), (25.0, 0, false));
    assert_eq!(reader.counters.events_rx, 0);
    assert!(reader.counters.reads_rx >= 2);
}

#[test]
fn same_point_over_different_media() {
    for (media, floor, expected) in [
        ("loopback", 0, 100),
        ("uart", 20, 100),
        ("ethernet", 120, 120),
        ("can", 160, 160),
        ("ble", 200, 200),
    ] {
        let segment = matches!(media, "can" | "ble");
        let link = format!(r#"{{"media":"{media}","t_link_min_ms":{floor},"delay_ms":1,"segment":{segment}}}"#);
        let runner = run(scenario(&link).unwrap());
        check_reader(&runner, "reader", expected);
        let c = runner.world.contract_of("sensor", "reader").unwrap();
        let physical_mtu = runner.scenario().default_link.mtu;
        assert_eq!(c.mtu_bytes, if segment { 0 } else { physical_mtu });
    }
}

#[test]
fn slow_link_rejects_binding_and_delivers_no_values() {
    let r = run(scenario(r#"{"media":"uart","t_link_min_ms":501}"#).unwrap());
    let reader = r.world.device("reader").unwrap();
    let peer = r.world.device("sensor").unwrap().did;
    let session = reader.session(peer).unwrap();
    assert_eq!(session.error, Some(ErrCode::Negotiate));
    assert!(session.contract.is_none());
    assert_eq!(reader.counters.reads_rx, 0);
}

#[test]
fn two_links_keep_independent_periods_and_frame_budgets() {
    let mut sc = Scenario::parse(&WATER.replace(
        r#""devices": ["#,
        r#""require_link":true, "links":[
            {"a":"reader","b":"sensor","media":"uart","t_link_min_ms":20,"mtu":512},
            {"a":"slow","b":"sensor","media":"ethernet","t_link_min_ms":200,"mtu":1024}
        ], "devices": ["#,
    )).unwrap();
    sc.devices[0].link_min_ms = 110;
    sc.devices[0].link_mtu = 800;
    let mut slow = sc.devices[1].clone();
    sc.devices[1].link_min_ms = 130;
    slow.name = "slow".into();
    slow.did = "0000000000000003".into();
    sc.devices.push(slow);
    let mut r = ScenarioRunner::new(sc).unwrap();
    r.advance_to(1200).unwrap();
    check_reader(&r, "reader", 130);
    check_reader(&r, "slow", 200);
    assert_eq!(r.world.contract_of("sensor", "reader").unwrap().mtu_bytes, 512);
    assert_eq!(r.world.contract_of("sensor", "slow").unwrap().mtu_bytes, 800);
    assert!(r.world.request_renegotiate("slow", "sensor", 40));
    assert!(r.world.request_renegotiate("reader", "sensor", 800));
    r.run_to_end().unwrap();
    check_reader(&r, "reader", 130);
    check_reader(&r, "slow", 200);
}

#[test]
fn malformed_profile_is_reported_before_simulation() {
    for bad in [
        r#"{"media":"urta"}"#,
        r#"{"topology":"unknown"}"#,
        r#"{"mtu":65536}"#,
        r#"{"host_proxy":2}"#,
        r#"{"t_link_min_ms":-1}"#,
        r#"{"t_link_min_ms":1.5}"#,
    ] {
        assert!(scenario(bad).is_err(), "{bad}");
    }
}
