use idcell_scenario::{run, Scenario, ScenarioRunner};

const PARTITION: &str = include_str!("../../../scenarios/partition.json");
const WRITE: &str = include_str!("../../../scenarios/write.json");

#[test]
fn fragmented_playback_matches_cli_write_outcome() {
    let scenario = Scenario::parse(WRITE).unwrap();
    let outcome = run(&scenario, None).unwrap();
    assert!(outcome.passed);
    let mut playback = ScenarioRunner::new(scenario).unwrap();
    for time in [1, 1999, 2000, 2001, 2599, 2600, 2600, 3799, 5001] {
        playback.advance_to(time).unwrap();
    }
    assert_eq!(playback.world.total_writes_ok(), 1);
    assert_eq!(playback.world.total_writes_rejected(), 1);
    assert_eq!(playback.world.snapshot(400).to_json(), outcome.snapshot.to_json());
}

#[test]
fn partition_occurs_once_at_boundary_and_again_after_reset() {
    let mut runner = ScenarioRunner::new(Scenario::parse(PARTITION).unwrap()).unwrap();
    for _ in 0..2 {
        runner.advance_to(1199).unwrap();
        assert!(!runner.world.links.iter().any(|l| l.partitioned));
        runner.advance_to(1200).unwrap();
        assert!(runner.world.links.iter().any(|l| l.partitioned));
        runner.advance_to(1200).unwrap();
        runner.advance_to(2600).unwrap();
        assert!(!runner.world.links.iter().any(|l| l.partitioned));
        for (kind, at) in [("partition", 1200), ("repair", 2600)] {
            let times: Vec<_> = runner.world.trace.entries().iter()
                .filter(|e| e.kind == kind)
                .map(|e| e.t_ms)
                .collect();
            assert_eq!(times, [at]);
        }
        runner.reset();
        assert_eq!(runner.world.now_ms, 0);
    }
}

#[test]
fn step_and_playback_agree_even_for_simultaneous_faults_and_end_boundary() {
    let mut scenario = Scenario::parse(PARTITION).unwrap();
    scenario.faults[1].at_ms = 1200;
    let mut invalid = scenario.faults[0].clone();
    invalid.at_ms = scenario.duration_ms;
    invalid.a = "missing".into();
    scenario.faults.push(invalid);

    let mut runner = ScenarioRunner::new(scenario).unwrap();
    runner.run_to_end().unwrap();
    let expected = runner.world.trace_jsonl();
    runner.reset();
    let mut saw_partition = false;
    for _ in 0..100_000 {
        runner.step_event().unwrap();
        if runner.world.links.iter().any(|l| l.partitioned) {
            assert_eq!(runner.world.now_ms, 1200);
            saw_partition = true;
        }
        if runner.world.finished {
            break;
        }
    }
    assert!(saw_partition);
    assert!(runner.world.finished);
    runner.step_event().unwrap();
    assert_eq!(runner.world.now_ms, 9000);
    assert_eq!(runner.world.trace_jsonl(), expected);
}
