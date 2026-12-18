//! 在已绑定的命令点上交换完整认证帧。测试密钥只用于本机子进程。
use idcell_core::{FLAG_AUTH, Frame, decode_tlvs, ftype, tlv_type};
use idcell_engine::{Action, Contract};
use idcell_scenario::{Scenario, ScenarioRunner};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};

const KEY: [u8; 32] = [0x5a; 32];

fn peer(role: &str, contract: &Contract) -> Child {
    Command::new(std::env::args_os().nth(1).expect("command-peer executable"))
        .arg(role)
        .arg(contract.binding_id.to_string())
        .arg(contract.session_id.to_string())
        .arg(contract.grant_epoch.to_string())
        .arg(contract.owner_token.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn().unwrap()
}

fn send(child: &mut Child, actions: Vec<Action>, kind: u8) {
    let mut frame = actions.into_iter().find_map(|a| match a {
        Action::Send { frame, .. } if frame.frame_type == kind => Some(frame),
        _ => None,
    }).expect("缺少预期发送帧");
    frame.flags |= FLAG_AUTH;
    let bytes = frame.encode_with_key(Some(&KEY)).unwrap();
    let line: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    writeln!(child.stdin.as_mut().unwrap(), "{line}").unwrap();
}

fn receive(line: &str, kind: u8, id: u64) -> Frame {
    let line = line.trim();
    let bytes: Vec<_> = (0..line.len()).step_by(2)
        .map(|i| u8::from_str_radix(&line[i..i+2], 16).unwrap()).collect();
    let (frame, n) = Frame::decode_with_key(&bytes, Some(&KEY)).unwrap();
    assert_eq!(n, bytes.len());
    assert_ne!(frame.flags & FLAG_AUTH, 0);
    assert_eq!(frame.frame_type, kind);
    let fields = decode_tlvs(&frame.payload).unwrap();
    let number = fields.iter().find(|t| t.typ == tlv_type::COMMAND_ID).unwrap();
    assert_eq!(number.value, id.to_be_bytes());
    frame
}

fn main() {
    let scenario = Scenario::parse(include_str!("../../../scenarios/command_flow.json")).unwrap();
    let mut runner = ScenarioRunner::new(scenario).unwrap();
    runner.advance_to(1400).unwrap();
    let world = &mut runner.world;
    let contract = world.contract_of("hmi-cmd", "act-01").unwrap().clone();
    let motor_id = world.device("act-01").unwrap().did;
    let client = world.device_mut("hmi-cmd").unwrap();
    let mut provider = peer("provider", &contract);
    // 低 32 位相同，前两条参数相同，仍须执行两次。
    let ids = [0x8000_0001_0000_002a, 0x8000_0002_0000_002a, 0x8000_0003_0000_002a];
    for (i, id) in ids.into_iter().enumerate() {
        client.next_cmd_id = id;
        let arg = if i == 2 { 150.0 } else { 25.5 };
        let actions = client.request_command_with_arg(1400, motor_id, 9, 0, arg, 100, false, "run");
        send(&mut provider, actions, ftype::CMD);
    }
    let output = provider.wait_with_output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let mut replies = text.lines();
    for (i, id) in ids.into_iter().enumerate() {
        let now = 1401 + i as u64 * 200;
        if i < 2 {
            let ack = receive(replies.next().unwrap(), ftype::ACK, id);
            client.on_frame(now, ack);
            assert_eq!(client.counters.cmd_acks, (i+1) as u64);
        }
        let kind = if i == 2 { ftype::ERROR } else { ftype::DONE };
        let frame = receive(replies.next().unwrap(), kind, id);
        let events = client.on_frame(now + 100, frame);
        let expected = ["OK", "motor blocked", "E_RANGE"][i];
        assert!(events.iter().any(|a| matches!(a, Action::Trace { kind: "cmd_done" | "cmd_rejected", detail, .. }
            if detail.contains(expected) && detail.contains(&id.to_string()))), "{events:?}");
    }
    assert!(replies.next().is_none());
    assert_eq!((client.counters.done_rx, client.counters.done_errors), (2, 1));
    println!("Rust -> C: 64-bit IDs, success, failure, range rejection OK");

    let mut consumer = peer("consumer", &contract);
    let mut line = String::new();
    BufReader::new(consumer.stdout.take().unwrap()).read_line(&mut line).unwrap();
    let cmd = receive(&line, ftype::CMD, u64::MAX);
    let motor = world.device_mut("act-01").unwrap();
    let actions = motor.on_frame(1401, cmd);
    assert_eq!(motor.pending_cmds.len(), 1, "{actions:?}");
    assert_eq!(motor.pending_cmds[0].arg, 25.5);
    send(&mut consumer, actions, ftype::ACK);
    send(&mut consumer, motor.tick(1601), ftype::DONE);
    assert!(consumer.wait().unwrap().success());
    println!("C -> Rust: UINT64_MAX, scalar value, ACK and DONE callbacks OK");
}
