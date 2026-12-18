//! 从空会话驱动 C 参考节点。固定凭证和虚拟时钟仅供本机验证。
use idcell_core::{
    Capability, Did, FLAG_AUTH, Frame, Requirement, Tlv, TlvWriter, TypePair,
    bind_phase as phase, crypto::sha256, decode_tlvs, desc, dtype, encode_tlvs,
    ftype, hmac_sha256, kind, qty, tlv_type as t,
};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};

// C 参考协议的描述摘要字段，按 HELLO/BIND 帧语境解释。
const PUBLIC_DIGEST: u8 = 0x59;
const AUTH_DIGEST: u8 = 0x5a;
const BIND_POINT: u8 = 0x47;
const CRED: [u8; 32] = [0x5a; 32];
const CONTEXT: [u8; 6] = [
    t::BIND_ID, t::SESSION_ID, t::GRANT_EPOCH, t::AUTHORITY_ID,
    t::AUTHORITY_EPOCH, t::MEMBER_EPOCH,
];

fn one(fields: &[Tlv], typ: u8) -> &Tlv {
    let mut items = fields.iter().filter(|x| x.typ == typ);
    let item = items.next().unwrap_or_else(|| panic!("missing TLV {typ:#x}"));
    assert!(items.next().is_none(), "duplicate TLV {typ:#x}");
    item
}

fn select(fields: &[Tlv], types: &[u8]) -> Vec<Tlv> {
    fields.iter().filter(|x| types.contains(&x.typ)).cloned().collect()
}

struct Client {
    child: Child,
    output: BufReader<ChildStdout>,
    local: Did,
    peer: Did,
    seq: u16,
    key: Option<[u8; 32]>,
}

impl Client {
    fn new() -> Self {
        let mut child = Command::new(std::env::args_os().nth(1).expect("session-provider executable"))
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Self { child, output, local: Did::from_u64(0x92), peer: Did::broadcast(), seq: 0, key: None }
    }

    // 每次 poll 都有结束标记，即使设备没有回复也能有界地推进时间。
    fn poll(&mut self, bytes: &[u8]) -> Vec<Frame> {
        let input = self.child.stdin.as_mut().unwrap();
        let line: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        writeln!(input, "{line}").unwrap();
        let mut frames = Vec::new();
        loop {
            let mut line = String::new();
            assert_ne!(self.output.read_line(&mut line).unwrap(), 0, "provider exited");
            let line = line.trim();
            if line == "." { break; }
            let data: Vec<_> = (0..line.len()).step_by(2)
                .map(|i| u8::from_str_radix(&line[i..i + 2], 16).unwrap()).collect();
            let (frame, used) = Frame::decode_with_key(&data, self.key.as_ref().map(|k| k.as_slice())).unwrap();
            assert_eq!(used, data.len());
            if frame.dst == self.local && (self.peer.is_broadcast() || frame.src == self.peer) {
                frames.push(frame);
            }
        }
        frames
    }

    fn exchange(&mut self, typ: u8, payload: Vec<u8>, expected: u8) -> Vec<Tlv> {
        self.seq += 1;
        let mut request = Frame::new(typ).route(self.local, self.peer)
            .txn(self.seq).seq(self.seq).with_payload(payload);
        if self.key.is_some() { request.flags |= FLAG_AUTH; }
        let bytes = request.encode_with_key(self.key.as_ref().map(|k| k.as_slice())).unwrap();
        self.wait_for(&bytes, self.seq, expected)
    }

    fn wait_for(&mut self, bytes: &[u8], txn: u16, expected: u8) -> Vec<Tlv> {
        for tick in 0..50 {
            for frame in self.poll(if tick == 0 { bytes } else { &[] }) {
                if frame.frame_type != ftype::HELLO && frame.txn != txn { continue; }
                if frame.frame_type != expected && frame.frame_type != ftype::ERROR { continue; }
                assert_eq!(frame.flags & FLAG_AUTH != 0, self.key.is_some());
                let fields = decode_tlvs(&frame.payload).unwrap();
                if frame.frame_type != expected {
                    panic!("{} rejected: {:?}", ftype::name(expected), one(&fields, 0x74).as_str());
                }
                if expected == ftype::HELLO {
                    assert!(!frame.src.is_broadcast());
                    self.peer = frame.src;
                }
                return fields;
            }
        }
        panic!("timeout waiting for {} txn {txn}", ftype::name(expected));
    }
}

fn descriptors(fields: &[Tlv], public: bool) -> Vec<Capability> {
    let items = select(fields, &[t::CAP_DESC]);
    let mut canonical = if public {
        b"IDCELL-PUBLIC-DESC-V1".to_vec()
    } else {
        b"IDCELL-AUTHORIZED-DESC-V1".to_vec()
    };
    canonical.extend(encode_tlvs(&items));
    let tag = if public { PUBLIC_DIGEST } else { AUTH_DIGEST };
    assert_eq!(one(fields, tag).value, sha256(&canonical));
    items.iter().map(|item| {
        let mut cap = Capability::decode(&item.value).unwrap();
        cap.index = item.idx;
        cap.sub = item.sub;
        cap
    }).collect()
}

fn discover(client: &mut Client) -> (Vec<Requirement>, u32) {
    let mut probe = TlvWriter::new();
    probe.field_u8(t::MESSAGE, 2);
    probe.field_u8(t::ROLE, 2);
    probe.field_u64(t::ORIGINATOR, client.local.to_u64());
    probe.field_u64(t::QUERY_ID, 1);
    probe.field_str(t::SCOPE, "default");
    probe.field_u8(t::HOP_LIMIT, 0);
    let hello = client.exchange(ftype::DISCOVER, probe.finish(), ftype::HELLO);
    assert_eq!(one(&hello, t::ORIGINATOR).value, client.local.0);
    assert_eq!(one(&hello, t::QUERY_ID).as_u64(), Some(1));
    let caps = descriptors(&hello, true);
    let mut requests = Vec::new();
    let mut w = TlvWriter::new();
    for (kind, want_ms) in [(kind::STATE, 100), (kind::COMMAND, 200)] {
        let mut req = Requirement {
            purpose: Some(if kind == kind::STATE { "setpoint" } else { "restore" }.into()),
            qty: qty::TEMPERATURE, unit: "Cel".into(), perm: 2, want_ms, stale_ms: 1000,
            accept_units: vec!["Cel".into()], accept_types: vec![TypePair::new(dtype::F64, 0)],
            range: (0.0, 100.0), kind, ..Default::default()
        };
        let cap = caps.iter().find(|c| desc::matches_public(&req, c).is_ok()).expect("no matching point");
        assert_eq!(cap.purpose, req.purpose);
        let mut wrong = req.clone();
        wrong.purpose = Some("dew_point".into());
        assert!(desc::matches_public(&wrong, cap).is_err());
        req.index = Some(cap.index);
        req.label = cap.label.clone();
        w.raw_put(cap.index, cap.sub, t::REQ_DESC, &req.encode()).unwrap();
        requests.push(req);
    }
    let matched = client.exchange(ftype::MATCH, w.finish(), ftype::MATCH);
    let results = select(&matched, &[t::MATCH_RES]);
    assert_eq!(results.len(), requests.len());
    for (point, req) in results.iter().zip(&requests) {
        assert_eq!(&point.value[..2], &req.index.unwrap().to_be_bytes());
        assert_eq!(point.value[3], req.perm);
    }
    println!("DISCOVER / MATCH: 2 temperature points selected by kind and purpose");
    (requests, one(&hello, t::DESC_VER).as_u32().unwrap())
}

fn negotiate(client: &mut Client, requests: &[Requirement], version: u32) -> Vec<Tlv> {
    let mut w = TlvWriter::new();
    for req in requests {
        w.field_u32(t::TPUB, req.want_ms);
        w.field_u32(t::STALE, req.stale_ms);
    }
    w.field_u32(t::TTL, 3000);
    let offer = client.exchange(ftype::NEGOTIATE, w.finish(), ftype::NEGOTIATE);
    assert_eq!(one(&offer, t::DESC_VER).as_u32(), Some(version));
    assert_eq!(one(&offer, t::TTL).as_u32(), Some(3000));
    let points = select(&offer, &[BIND_POINT]);
    assert_eq!(points.len(), requests.len());
    // 标准结构 1 的字段名、编码、单位、缩放、关键标记和必填标记。
    let digest = sha256(b"\x00\x05value\x00\x03f64\x00\x03Cel\x00\x01\x01");
    for (i, (point, req)) in points.iter().zip(requests).enumerate() {
        let v = &point.value;
        assert_eq!((point.idx, point.sub), (req.index.unwrap(), 0));
        assert_eq!(v[0], req.perm);
        assert_eq!(&v[3..5], &[dtype::F64, 0]);
        assert_eq!(&v[5..13], &1u64.to_be_bytes());
        assert_eq!(&v[13..15], &((i + 1) as u16).to_be_bytes());
        assert_eq!(v[15..47], digest);
        assert_eq!(v[47..51], req.want_ms.to_be_bytes());
        assert_eq!(v[51..55], req.stale_ms.to_be_bytes());
        assert_eq!(&v[55..], b"\x03Cel");
    }
    println!("NEGOTIATE: 100 / 200 ms, f64 Cel, schema digest OK");
    select(&offer, &[t::DESC_VER, t::TTL, t::ARB, t::PERM, BIND_POINT])
}

fn bind(client: &mut Client, requests: &[Requirement], offer: &[Tlv]) -> Vec<Tlv> {
    // 仅用于独立进程内的互通测试，每轮生成新的挑战。
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .unwrap().as_nanos().to_be_bytes();
    let mut w = TlvWriter::new();
    w.raw_put(0, 0, t::NONCE, &nonce).unwrap();
    let auth = client.exchange(ftype::AUTH, w.finish(), ftype::AUTH);
    let mut pair = [client.local, client.peer];
    pair.sort();
    let txn = client.seq.to_be_bytes();
    let ids = [pair[0].0, pair[1].0].concat();
    let proof = hmac_sha256(&CRED, &[&nonce[..], &ids, &txn].concat());
    assert_eq!(one(&auth, t::AUTH_PROOF).value, proof);
    let extract = hmac_sha256(&CRED, &[&b"IDCELL-AUTH-EXTRACT-V1"[..], &nonce].concat());
    let key = |binding: u32, session: u64| {
        let info = [&b"IDCELL-SESSION-KEY-V1"[..], &ids, &txn,
            &binding.to_be_bytes(), &session.to_be_bytes(), &[1]].concat();
        hmac_sha256(&extract, &info)
    };
    client.key = Some(key(0, 0));
    let mut prepare = offer.to_vec();
    prepare.push(Tlv::new(0, 0, t::BIND_PHASE, vec![phase::PREPARE]));
    let prepared = client.exchange(ftype::BIND, encode_tlvs(&prepare), ftype::BIND);
    assert_eq!(one(&prepared, t::BIND_PHASE).value, [phase::PREPARED]);
    for field in offer { assert!(prepared.contains(field)); }
    let caps = descriptors(&prepared, false);
    assert_eq!(caps.len(), requests.len());
    for req in requests {
        let cap = caps.iter().find(|c| Some(c.index) == req.index && c.sub == 0).unwrap();
        desc::matches(req, cap).unwrap();
        assert!(cap.writable() && cap.invertible);
    }
    let binding = one(&prepared, t::BIND_ID).as_u32().unwrap();
    let session = one(&prepared, t::SESSION_ID).as_u64().unwrap();
    assert!(binding != 0 && session != 0 && one(&prepared, t::OWNER).as_u32().unwrap() != 0);
    client.key = Some(key(binding, session));
    let mut commit = select(&prepared, &CONTEXT);
    commit.extend(select(&prepared, &[t::DESC_VER, t::TTL, t::ARB, t::OWNER, t::PERM, AUTH_DIGEST]));
    commit.push(Tlv::new(0, 0, t::BIND_PHASE, vec![phase::COMMIT]));
    let active = client.exchange(ftype::BIND, encode_tlvs(&commit), ftype::BIND);
    assert_eq!(one(&active, t::BIND_PHASE).value, [phase::COMMITTED]);
    for item in commit.iter().filter(|f| f.typ != t::BIND_PHASE) {
        assert_eq!(one(&active, item.typ), item);
    }
    println!("AUTH / BIND: verified proof, authorized descriptors and session key");
    active
}

fn check_context(reply: &[Tlv], active: &[Tlv]) {
    for typ in CONTEXT { assert_eq!(one(reply, typ), one(active, typ)); }
}

fn read(client: &mut Client, active: &[Tlv], state: &Tlv, expected: f64) {
    let mut fields = select(active, &CONTEXT);
    fields.push(Tlv::new(state.idx, state.sub, t::VALUE, vec![]));
    fields.push(Tlv::new(0, 0, t::SCHEMA_REF, state.value[13..15].to_vec()));
    let reply = client.exchange(ftype::READ, encode_tlvs(&fields), ftype::READ);
    check_context(&reply, active);
    let value = one(&reply, t::VALUE);
    assert_eq!((value.idx, value.sub), (state.idx, state.sub));
    assert_eq!(one(&reply, t::SCHEMA_REF).value, state.value[13..15]);
    assert_eq!(one(&reply, t::QUALITY).value, [0]);
    assert_eq!(value.as_f64(), Some(expected));
}

fn operation(active: &[Tlv], point: &Tlv, id: u64, value: f64, intent: &str) -> Vec<u8> {
    let mut w = TlvWriter::new();
    for field in select(active, &CONTEXT) {
        w.raw_put(0, 0, field.typ, &field.value).unwrap();
    }
    w.field_u32(t::OWNER, one(active, t::OWNER).as_u32().unwrap());
    w.field_u64(t::COMMAND_ID, id);
    w.field_u32(t::VALID_FOR, 500);
    w.field_str(t::INTENT, intent);
    w.put_u16(point.idx, point.sub, t::INDEX, point.idx);
    w.put_f64(point.idx, point.sub, t::VALUE, value);
    w.raw_put(0, 0, t::SCHEMA_REF, &point.value[13..15]).unwrap();
    w.finish()
}

fn main() {
    let mut client = Client::new();
    let (requests, version) = discover(&mut client);
    let offer = negotiate(&mut client, &requests, version);
    let active = bind(&mut client, &requests, &offer);
    let points = select(&offer, &[BIND_POINT]);
    let (state, command) = (&points[0], &points[1]);
    read(&mut client, &active, state, 25.0);
    let write = operation(&active, state, 1, 42.5, "set");
    let result = client.exchange(ftype::WRITE, write, ftype::DONE);
    check_context(&result, &active);
    assert_eq!(one(&result, t::COMMAND_ID).as_u64(), Some(1));
    assert_eq!(one(&result, t::RESULT).as_str(), Some("OK"));
    read(&mut client, &active, state, 42.5);
    let invalid = operation(&active, state, 2, 150.0, "set");
    let error = client.exchange(ftype::WRITE, invalid, ftype::ERROR);
    check_context(&error, &active);
    assert_eq!(one(&error, t::COMMAND_ID).as_u64(), Some(2));
    assert_eq!(one(&error, t::ERR_BODY).as_str(), Some("E_RANGE"));
    read(&mut client, &active, state, 42.5);
    println!("READ / WRITE: 25 -> 42.5 Cel, 150 rejected, still 42.5 Cel");
    let id = 0x1_0000_0003;
    let cmd = operation(&active, command, id, 25.0, "restore");
    let ack = client.exchange(ftype::CMD, cmd.clone(), ftype::ACK);
    let txn = client.seq;
    read(&mut client, &active, state, 42.5);
    let done = client.wait_for(&[], txn, ftype::DONE);
    let replay = client.exchange(ftype::CMD, cmd, ftype::DONE);
    assert_eq!(done, replay);
    for receipt in [&ack, &done] {
        check_context(receipt, &active);
        assert_eq!(one(receipt, t::COMMAND_ID).value, id.to_be_bytes());
        assert_eq!(one(receipt, t::INDEX).as_u16(), Some(command.idx));
        assert_eq!(one(receipt, t::RESULT).value, [0]);
    }
    read(&mut client, &active, state, 25.0);
    assert!(client.child.wait().unwrap().success());
    println!("CMD: 42.5 at ACK -> 25 after DONE, one execution including retry");
}
