//! 固定链路与种子，只改变新设备的上电时刻，按仿真毫秒记录显示端的实际恢复。
use idcell_engine::Stage;
use idcell_scenario::{Scenario, ScenarioRunner};

const CASE: &str = include_str!("../../../scenarios/dew_point_replace.json");
const WINDOW_MS: u64 = 20_000;

fn valid(r: &ScenarioRunner, source: &str, index: u16, since: u64) -> bool {
    let world = &r.world;
    let peer = world.device(source).unwrap().did;
    world.stage_of("display", source) == Some(Stage::Active)
        && world.device("display").unwrap()
            .received_from(Some(peer), index, 0)
            .is_some_and(|v| {
                v.received_ms >= since && !v.stale && v.quality == 0 && v.prov == 2
                    && (v.value - 16.693).abs() <= 0.01
            })
}

fn measure(on: u64) -> Result<(Option<u64>, Option<u64>), String> {
    let mut scene = Scenario::parse(CASE)?;
    let off = scene.faults.iter()
        .find(|f| f.device == "calculator" && f.kind == "power_off")
        .ok_or("场景缺少原设备断电事件")?.at_ms;
    if on <= off || off == 0 {
        return Err("替代设备须在原设备离线后上电".into());
    }
    scene.faults.iter_mut()
        .find(|f| f.device == "replacement" && f.kind == "power_on")
        .ok_or("场景缺少替代设备上电事件")?.at_ms = on;
    scene.duration_ms = on + WINDOW_MS;
    let mut r = ScenarioRunner::new(scene)?;
    r.advance_to(off - 1)?;
    if !valid(&r, "calculator", 8, 0) {
        return Err("断电前没有有效露点，无法测量换机恢复".into());
    }

    let mut bound = None;
    let old = r.world.device("calculator").unwrap().did;
    for elapsed in 0..=WINDOW_MS {
        r.advance_to(on + elapsed)?;
        if r.world.stage_of("display", "replacement") == Some(Stage::Active) {
            bound.get_or_insert(elapsed);
            if valid(&r, "replacement", 47, on) {
                let display = r.world.device("display").unwrap();
                if !display.received_from(Some(old), 8, 0).is_some_and(|v| v.stale) {
                    return Err("恢复时旧读数仍然有效或缺失".into());
                }
                return Ok((bound, Some(elapsed)));
            }
        }
    }
    Ok((bound, None))
}

fn main() -> Result<(), String> {
    let times = [1600, 2400, 2700, 4200, 8000, 9200];
    let mut recovered = 0;
    let field = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_default();
    println!("power_on_ms,bind_wait_ms,valid_wait_ms,status");
    for on in times {
        let (bound, valid) = measure(on)?;
        let status = if valid.is_some() {
            recovered += 1;
            "ok"
        } else {
            "timeout"
        };
        println!("{on},{},{},{status}", field(bound), field(valid));
    }
    if recovered != times.len() {
        return Err(format!("{} ms 内恢复 {recovered}/{} 组", WINDOW_MS, times.len()));
    }
    Ok(())
}
