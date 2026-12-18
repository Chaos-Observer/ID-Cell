//! Replay the two temperature probes through selftest-source --compare.
//! Sample inputs come from the receiver cache, expected outputs from the local rule.
use idcell_engine::Stage;
use idcell_scenario::{Scenario, ScenarioRunner};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

const FAILOVER: &str = include_str!("../../../scenarios/source_failover.json");
const CONTINUITY: &str = include_str!("../../../scenarios/source_continuity.json");

fn compare(exe: &Path, name: &str, scenario: Scenario) {
    let mut runner = ScenarioRunner::new(scenario).unwrap();
    let monitor = runner.world.device("monitor").unwrap();
    let rule = &monitor.rules[0];
    let peers = rule.source_peers.clone();
    assert_eq!(peers.len(), 2);
    let (index, sub) = rule.sources[0];
    assert_eq!((index, sub), (2, 0));
    let output = rule.output;
    let receiver = runner.scenario().devices.iter().find(|d| d.name == "monitor").unwrap();
    let stale = receiver.reqs[0].stale_ms;
    let mut stream = format!(
        "{} {} {} {} {stale} {} {} {}\n",
        rule.recover_ms,
        u8::from(rule.max_return_delta.is_some()),
        rule.max_return_delta.unwrap_or_default(),
        rule.max_output_rate.unwrap_or_default(),
        u8::from(rule.input_range.is_some()),
        rule.input_range.unwrap_or_default().0,
        rule.input_range.unwrap_or_default().1,
    );
    let mut last = [None; 2];
    let mut rows = 0;
    let mut switches = Vec::new();
    let mut previous = None;
    while runner.world.now_ms < runner.scenario().duration_ms {
        runner.step_event().unwrap();
        let now = runner.world.now_ms;
        let monitor = runner.world.device("monitor").unwrap();
        let mut event = None;
        for (i, &peer) in peers.iter().enumerate() {
            let contract = monitor
                .session(peer)
                .filter(|s| s.stage == Stage::Active && !s.stale)
                .and_then(|s| s.contract.as_ref())
                .filter(|c| (c.index, c.sub) == (index, sub));
            let sample = monitor.received_from(Some(peer), index, sub).filter(|v| !v.stale);
            let next = match contract.zip(sample) {
                Some((c, v)) if last[i] != Some(v.received_ms) => {
                    assert_eq!(v.received_ms, now);
                    assert_eq!(c.stale_ms, stale);
                    last[i] = Some(now);
                    ('S', i, c.t_pub_ms, v.quality, v.value)
                }
                None if last[i].is_some() => {
                    let at = last[i].take().unwrap();
                    // Let C detect expiry independently. Only explicit losses need I.
                    if now - at > u64::from(stale) {
                        continue;
                    }
                    ('I', i, 0, 0, 0.0)
                }
                _ => continue,
            };
            assert!(event.replace(next).is_none(), "multiple inputs at {now}");
        }
        if event.is_none() && rows == 0 {
            continue;
        }
        let (op, i, period, quality, input) = event.unwrap_or(('P', 0, 0, 0, 0.0));
        let selected = monitor.logic_state[0]
            .selected_peer
            .map(|did| peers.iter().position(|p| *p == did).unwrap() as i32)
            .unwrap_or(-1);
        let point = &monitor.points[&output];
        if previous != Some(selected) {
            switches.push((now, selected));
            previous = Some(selected);
        }
        writeln!(
            stream,
            "{op} {now} {i} {period} {quality} {input} {selected} {} {}",
            point.quality, point.value
        )
        .unwrap();
        rows += 1;
    }
    assert!(switches.len() >= 2, "{name} did not switch sources");
    let mut child = Command::new(exe)
        .arg("--compare")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("provide the path to the built selftest-source executable");
    let sent = child.stdin.take().unwrap().write_all(stream.as_bytes());
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{name} failed, transitions {switches:?}");
    sent.unwrap();
    let checked = String::from_utf8(result.stdout).unwrap();
    let count = checked.trim().parse::<usize>()
        .unwrap_or_else(|e| panic!("{name}: expected row count, got {checked:?} ({e})"));
    assert_eq!(count, rows, "{name}: incomplete C replay");
    println!("{name}: {rows} rows OK, (ms, source) {switches:?}");
}

fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("usage: source_compare <selftest-source>");
    let exe = Path::new(&path);
    let failover = Scenario::parse(FAILOVER).unwrap();
    let continuity = Scenario::parse(CONTINUITY).unwrap();
    compare(exe, "failover", failover.clone());
    compare(exe, "continuity", continuity.clone());
    let mut outlier = failover.clone();
    outlier.devices[2].logic[0].input_range = Some((-30.0, 90.0));
    outlier.faults[0].kind = "sensor_fault".into();
    outlier.faults[0].index = 2;
    outlier.faults[0].mode = 4;
    outlier.faults[0].value = 80.0;
    outlier.faults[1].kind = "sensor_clear".into();
    outlier.faults[1].index = 2;
    compare(exe, "outlier", outlier);

    let mut equal = continuity.clone();
    equal.devices[2].logic[0].max_return_delta = Some(6.0);
    compare(exe, "equal-delta", equal);

    let mut interrupted = failover;
    for (i, at) in [(0, 2800), (1, 3200)] {
        let mut fault = interrupted.faults[i].clone();
        fault.at_ms = at;
        interrupted.faults.push(fault);
    }
    compare(exe, "interrupted", interrupted);

    for (case, at) in [("all-lost", 2000), ("forced-return", 3500)] {
        let mut scenario = continuity.clone();
        let mut loss = scenario.faults[0].clone();
        loss.kind = "power_off".into();
        loss.device = "backup".into();
        loss.at_ms = at;
        scenario.faults.push(loss);
        scenario.faults.sort_by_key(|f| f.at_ms);
        compare(exe, case, scenario);
    }
}
