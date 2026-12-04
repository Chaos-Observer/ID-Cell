//! 金样本帧回归：Rust 编解码必须与 `golden::EXPECTED` 的线上字节完全一致。
//!
//! C 参考实现用同一组字节做往返校验（tests/golden_vectors.c），
//! 任何一方改了帧布局、TLV 编码或 CRC/HMAC，这里都会失败。

use idcell_core::golden;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn encodes_expected_bytes() {
    let vectors = golden::vectors();
    assert_eq!(vectors.len(), golden::EXPECTED.len(), "向量数量与期望表不一致");

    for (name, frame, auth) in vectors {
        let bytes = if auth {
            frame.encode_with_key(Some(golden::KEY)).expect("鉴权帧编码失败")
        } else {
            frame.encode_with_key(None).expect("编码失败")
        };
        let want = golden::EXPECTED
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, h)| *h)
            .unwrap_or_else(|| panic!("缺少 {name} 的期望字节"));
        assert_eq!(hex(&bytes), want, "{name} 的线上字节与金样本不一致");
    }
}

#[test]
fn decodes_and_roundtrips() {
    for (name, want_hex) in golden::EXPECTED {
        let bytes: Vec<u8> = (0..want_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&want_hex[i..i + 2], 16).expect("非法十六进制"))
            .collect();
        let key = if bytes[4] & 0x20 != 0 {
            Some(golden::KEY)
        } else {
            None
        };
        let (frame, consumed) = idcell_core::Frame::decode_with_key(&bytes, key)
            .unwrap_or_else(|e| panic!("{name} 解码失败：{e:?}"));
        assert_eq!(consumed, bytes.len(), "{name} 帧长与缓冲不一致");

        let re = frame.encode_with_key(key).expect("重编码失败");
        assert_eq!(hex(&re), *want_hex, "{name} 编解码往返后字节不一致");
    }
}
