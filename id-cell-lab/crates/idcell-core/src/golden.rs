//! 跨实现金样本帧（Rust 与 C 参考实现共用同一组线上字节）。
//!
//! 这些向量是**字节级契约**：任何一方改动帧布局、TLV 编码或 CRC/鉴权算法，
//! 都会在 `tests/golden.rs` 或 C 侧 `tests/golden_vectors.c` 里立刻失败。
//! Rust 侧的 `cargo run -p idcell-core --example golden_dump` 会导出 C 头文件。

use crate::{ftype, tlv_type, Did, Frame, TlvWriter};

pub const KEY: &[u8] = b"idcell-lab-key";

fn did(v: u64) -> Did {
    let mut b = [0u8; 8];
    b[2..].copy_from_slice(&v.to_be_bytes()[2..]);
    Did(b)
}

fn base(ft: u8, seq: u16, ts_us: u64) -> Frame {
    Frame::new(ft)
        .seq(seq)
        .txn(0x0102)
        .route(did(0x0000_0000_0000_00A1), did(0x0000_0000_0000_00B2))
        .group(7)
        .at_us(ts_us)
}

/// 构造全部金样本帧：(名称, 帧, 是否带鉴权标签)。
pub fn vectors() -> Vec<(&'static str, Frame, bool)> {
    let mut out = Vec::new();

    // 1) 广播发现探针：最小载荷。
    let mut w = TlvWriter::new();
    w.field_u8(tlv_type::MESSAGE, 2); // DISCOVER_PROBE
    w.field_u8(tlv_type::HOP_LIMIT, 4);
    out.push(("discover", base(ftype::DISCOVER, 1, 0).with_payload(w.finish()), false));

    // 2) HELLO：公共描述片段（能力 1 条的文本字段）。
    let mut w = TlvWriter::new();
    w.field_u32(tlv_type::DESC_VER, 1);
    w.field_u32(tlv_type::DESC_CRC, 0xDEAD_BEEF);
    w.put_u8(1, 0, tlv_type::CAP_DESC, 1);
    w.field_str(tlv_type::STR, "水温");
    w.field_str(tlv_type::UNIT, "C");
    out.push(("hello", base(ftype::HELLO, 2, 1_000).with_payload(w.finish()), false));

    // 3) MATCH：需求选择器。
    let mut w = TlvWriter::new();
    w.put_u16(1, 0, tlv_type::INDEX, 1);
    w.field_u8(tlv_type::PERM, 1);
    w.field_u32(tlv_type::TPUB, 100);
    w.field_str(tlv_type::SELECTOR, "1");
    out.push(("match", base(ftype::MATCH, 3, 2_000).with_payload(w.finish()), false));

    // 4) EVENT：f64 值 + 质量码。
    let mut w = TlvWriter::new();
    let raw = crate::encode_value(crate::consts::dtype::F64, 0, 23.5);
    let _ = w.raw_put(1, 0, tlv_type::VALUE, &raw);
    w.field_u8(tlv_type::QUALITY, 0);
    w.field_u8(tlv_type::PROV, 1);
    out.push(("event", base(ftype::EVENT, 4, 3_000).with_payload(w.finish()), false));

    // 5) ACK：读取应答。
    let mut w = TlvWriter::new();
    w.put_u8(1, 0, tlv_type::RESULT, 0);
    out.push(("ack", base(ftype::ACK, 5, 4_000).with_payload(w.finish()), false));

    // 6) WRITE：值 + 租约令牌 + 意图。
    let mut w = TlvWriter::new();
    w.put_u16(1, 0, tlv_type::INDEX, 1);
    let raw = crate::encode_value(crate::consts::dtype::F64, 0, 42.0);
    let _ = w.raw_put(1, 0, tlv_type::VALUE, &raw);
    w.field_u32(tlv_type::OWNER, 0x4A11_0001);
    w.field_str(tlv_type::INTENT, "设定目标温度");
    out.push(("write", base(ftype::WRITE, 6, 5_000).with_payload(w.finish()), false));

    // 7) 带 HMAC 的 AUTH 请求。
    let mut w = TlvWriter::new();
    w.field_u64(tlv_type::SESSION_ID, 0x1111_2222_3333_4444);
    let _ = w.raw_put(0, 0, tlv_type::NONCE, &[0u8; 16]);
    let _ = w.raw_put(0, 0, tlv_type::AUTH_PROOF, &[0x5Au8; 16]);
    let mut auth = base(ftype::AUTH, 7, 6_000).with_payload(w.finish());
    auth.flags |= crate::consts::FLAG_AUTH;
    out.push(("auth", auth, true));

    // 8) 时钟服务应答：15 B 定长 CLOCK 记录（0xFE00 为协议保留索引）。
    const CLOCK_INDEX: u16 = 0xFE00;
    let mut rec = Vec::with_capacity(15);
    rec.extend_from_slice(&123_456u64.to_be_bytes());
    rec.extend_from_slice(&1_000_000u32.to_be_bytes());
    rec.extend_from_slice(&1u16.to_be_bytes());
    rec.push(0);
    let mut w = TlvWriter::new();
    w.put_u16(CLOCK_INDEX, 0, tlv_type::INDEX, CLOCK_INDEX);
    w.field_u8(tlv_type::RESULT, 0);
    let _ = w.raw_put(CLOCK_INDEX, 0, tlv_type::VALUE, &rec);
    out.push(("clock", base(ftype::ACK, 8, 7_000).with_payload(w.finish()), false));

    out
}

/// 期望线上字节（十六进制）：Rust 与 C 双方都以此为准，不允许单方面修改。
pub const EXPECTED: &[(&str, &str)] = &[
    ("discover", "a5a50b00000100010102000e00000000000000a100000000000000b200070000000000000000004c0001020000005100010442ac5aa5"),
    ("hello", "a5a50b00000200020102002e00000000000000a100000000000000b200070000000003e80000002c0004000000010000002d0004deadbeef00010020000101000000370006e6b0b4e6b8a900000031000143ccb75aa5"),
    ("match", "a5a50b00000300030102002000000000000000a100000000000000b200070000000007d00001003300020001000000320001010000003000040000006400000059000131d5315aa5"),
    ("event", "a5a50b00000c00040102001c00000000000000a100000000000000b20007000000000bb800010028000840378000000000000000003c00010000000035000101ee7e5aa5"),
    ("ack", "a5a50b00000e00050102000700000000000000a100000000000000b20007000000000fa000010034000100e74d5aa5"),
    ("write", "a5a50b00000900060102003800000000000000a100000000000000b20007000000001388000100330002000100010028000840450000000000000000002a00044a110001000000290012e8aebee5ae9ae79baee6a087e6b8a9e5baa61b2b5aa5"),
    ("auth", "a5a50b00200600070102003a00000000000000a100000000000000b200070000000017700000003e00081111222233334444000000270010000000000000000000000000000000000000002600105a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5aaebc2975cc9c14c7fdc7ee52a357aa6f1e0c5aa5"),
    ("clock", "a5a50b00000e00080102002400000000000000a100000000000000b20007000000001b58fe0000330002fe0000000034000100fe000028000f000000000001e240000f42400001005b925aa5"),
];

/// 描述符视图决定字段集合，能力摘要还包含外层 CAP_DESC 地址。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescriptorView {
    Public,
    Authorized,
    Requirement,
}

/// 固定样本同时供两种实现独立编码、解码和摘要校验。
pub struct DescriptorVector {
    pub name: &'static str,
    pub view: DescriptorView,
    pub purpose: &'static str,
    pub hex: &'static str,
    /// 需求没有描述摘要。能力摘要覆盖域标识和 47/0 外层 CAP_DESC。
    pub digest: &'static str,
}

pub fn descriptor_capability(purpose: &str) -> crate::Capability {
    crate::Capability {
        index: 47,
        label: "room.dew_point".into(),
        purpose: if purpose.is_empty() { None } else { Some(purpose.into()) },
        kind: crate::kind::STATE,
        dir: 1,
        perm: 1,
        qty: crate::qty::TEMPERATURE,
        unit: "Cel".into(),
        accept_units: vec!["Cel".into()],
        dtype: crate::dtype::F64,
        accept_types: vec![crate::TypePair::new(crate::dtype::F64, 0)],
        range: (-40.0, 80.0),
        precision: 0.1,
        t_prod_ms: 100,
        stale_ms: 500,
        provenance: 2,
        ..Default::default()
    }
}

pub fn descriptor_requirement(purpose: &str) -> crate::Requirement {
    crate::Requirement {
        label: "room.display".into(),
        purpose: if purpose.is_empty() { None } else { Some(purpose.into()) },
        qty: crate::qty::TEMPERATURE,
        unit: "Cel".into(),
        accept_units: vec!["Cel".into()],
        accept_types: vec![crate::TypePair::new(crate::dtype::F64, 0)],
        perm: 1,
        index: None,
        want_ms: 100,
        stale_ms: 500,
        range: (-20.0, 60.0),
        kind: crate::kind::STATE,
    }
}

// 按字段表独立构造的固定 TLV 与 SHA-256 期望值。
// golden_dump 只导出这些期望值，不能用当前编码器的输出覆盖它们。
pub const DESCRIPTOR_VECTORS: &[DescriptorVector] = &[
    DescriptorVector {
        name: "public_legacy", view: DescriptorView::Public,
        purpose: "",
        hex: "00000040000e726f6f6d2e6465775f706f696e7400000041000100000000420001010000004400010500000045000343656c00000046000343656c00000047000101000000550001090000005600010000000057000209000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100",
        digest: "c97a30c48d78691c1e5c4ca274337518cd1896b315b5ef1c09ce0161c7d6df93",
    },
    DescriptorVector {
        name: "authorized_legacy", view: DescriptorView::Authorized,
        purpose: "",
        hex: "00000040000e726f6f6d2e6465775f706f696e740000004100010000000042000101000000430001010000004400010500000045000343656c00000046000343656c0000004700010100000055000109000000560001000000005700020900000000480008c04400000000000000000048000840540000000000000000004900083fb999999999999a0000004a00000000004b0001000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100000000500001000000005100010000000052000102000000530000",
        digest: "7665252fbed8d641ec758db7e8991ae216db579ef2ad54424b883428f1622212",
    },
    DescriptorVector {
        name: "requirement_legacy", view: DescriptorView::Requirement,
        purpose: "",
        hex: "00000060000c726f6f6d2e646973706c61790000006100010500000062000343656c00000063000343656c0000006a0002090000000064000101000000650002ffff00000066000400000064000000670004000001f4000000680008c034000000000000000000680008404e00000000000000000069000100",
        digest: "",
    },
    DescriptorVector {
        name: "public_purpose", view: DescriptorView::Public,
        purpose: "dew_point",
        hex: "00000040000e726f6f6d2e6465775f706f696e740000005900096465775f706f696e7400000041000100000000420001010000004400010500000045000343656c00000046000343656c00000047000101000000550001090000005600010000000057000209000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100",
        digest: "bb9d5b4b223c6f179fe270dfadb39d740921a5b0971873845fa4e45a8c244872",
    },
    DescriptorVector {
        name: "authorized_purpose", view: DescriptorView::Authorized,
        purpose: "dew_point",
        hex: "00000040000e726f6f6d2e6465775f706f696e740000005900096465775f706f696e740000004100010000000042000101000000430001010000004400010500000045000343656c00000046000343656c0000004700010100000055000109000000560001000000005700020900000000480008c04400000000000000000048000840540000000000000000004900083fb999999999999a0000004a00000000004b0001000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100000000500001000000005100010000000052000102000000530000",
        digest: "5cc67d930e0f6ab3e36c5b5cd8ead6d9f535d46871b0df77e8a309a593c9ec77",
    },
    DescriptorVector {
        name: "requirement_purpose", view: DescriptorView::Requirement,
        purpose: "dew_point",
        hex: "00000060000c726f6f6d2e646973706c61790000006c00096465775f706f696e740000006100010500000062000343656c00000063000343656c0000006a0002090000000064000101000000650002ffff00000066000400000064000000670004000001f4000000680008c034000000000000000000680008404e00000000000000000069000100",
        digest: "",
    },
    DescriptorVector {
        name: "public_purpose_48", view: DescriptorView::Public,
        purpose: "vendor.room-01.dew_point........................",
        hex: "00000040000e726f6f6d2e6465775f706f696e7400000059003076656e646f722e726f6f6d2d30312e6465775f706f696e742e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e00000041000100000000420001010000004400010500000045000343656c00000046000343656c00000047000101000000550001090000005600010000000057000209000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100",
        digest: "b0b7b54013766c49435dafb4f83867e95a8be6b8131b4411c5d788a89f286d94",
    },
    DescriptorVector {
        name: "authorized_purpose_48", view: DescriptorView::Authorized,
        purpose: "vendor.room-01.dew_point........................",
        hex: "00000040000e726f6f6d2e6465775f706f696e7400000059003076656e646f722e726f6f6d2d30312e6465775f706f696e742e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e0000004100010000000042000101000000430001010000004400010500000045000343656c00000046000343656c0000004700010100000055000109000000560001000000005700020900000000480008c04400000000000000000048000840540000000000000000004900083fb999999999999a0000004a00000000004b0001000000004c0004000000640000004d0004000001f40000004e0004000000000000004f000100000000500001000000005100010000000052000102000000530000",
        digest: "b1a88ac08d2562cbf29d01c821a3e8b624e914ecef41a554fe7f57a3f82cd60f",
    },
    DescriptorVector {
        name: "requirement_purpose_48", view: DescriptorView::Requirement,
        purpose: "vendor.room-01.dew_point........................",
        hex: "00000060000c726f6f6d2e646973706c61790000006c003076656e646f722e726f6f6d2d30312e6465775f706f696e742e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e2e0000006100010500000062000343656c00000063000343656c0000006a0002090000000064000101000000650002ffff00000066000400000064000000670004000001f4000000680008c034000000000000000000680008404e00000000000000000069000100",
        digest: "",
    },
];
