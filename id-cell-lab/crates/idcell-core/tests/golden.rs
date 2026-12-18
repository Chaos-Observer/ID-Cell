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

fn unhex(value: &str) -> Vec<u8> {
    assert_eq!(value.len() % 2, 0);
    (0..value.len()).step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).expect("invalid fixture hex"))
        .collect()
}

#[test]
fn descriptors_encode_expected_bytes_and_digests() {
    use golden::DescriptorView::*;
    for vector in golden::DESCRIPTOR_VECTORS {
        let cap = golden::descriptor_capability(vector.purpose);
        let bytes = match vector.view {
            Public => cap.encode_public(),
            Authorized => cap.encode_full(),
            Requirement => golden::descriptor_requirement(vector.purpose).encode(),
        };
        assert_eq!(hex(&bytes), vector.hex, "{} encoding", vector.name);
        if vector.view != Requirement {
            let mut canonical = match vector.view {
                Public => b"IDCELL-PUBLIC-DESC-V1".to_vec(),
                _ => b"IDCELL-AUTHORIZED-DESC-V1".to_vec(),
            };
            canonical.extend(idcell_core::encode_tlvs(&[idcell_core::Tlv::new(
                cap.index, cap.sub, idcell_core::tlv_type::CAP_DESC, bytes,
            )]));
            assert_eq!(hex(&idcell_core::crypto::sha256(&canonical)),
                vector.digest, "{} digest", vector.name);
        } else {
            assert!(vector.digest.is_empty(), "requirements have no descriptor digest");
        }
    }
}

#[test]
fn descriptors_decode_fixed_bytes_and_roundtrip() {
    use golden::DescriptorView::*;
    for vector in golden::DESCRIPTOR_VECTORS {
        let bytes = unhex(vector.hex);
        let expected_purpose = if vector.purpose.is_empty() { None } else { Some(vector.purpose) };
        let encoded = if vector.view == Requirement {
            let req = idcell_core::Requirement::decode(&bytes).expect(vector.name);
            assert_eq!(req, golden::descriptor_requirement(vector.purpose), "{}", vector.name);
            assert_eq!(req.purpose.as_deref(), expected_purpose);
            req.encode()
        } else {
            let mut cap = idcell_core::Capability::decode(&bytes).expect(vector.name);
            assert_eq!(cap.purpose.as_deref(), expected_purpose);
            // 点地址来自外层 CAP_DESC，内层解码不恢复地址。
            cap.index = 47;
            if vector.view == Authorized {
                assert_eq!(cap, golden::descriptor_capability(vector.purpose), "{}", vector.name);
                cap.encode_full()
            } else {
                cap.encode_public()
            }
        };
        assert_eq!(encoded, bytes, "{} roundtrip", vector.name);
    }
}

#[test]
fn optional_purpose_leaves_every_other_descriptor_byte_unchanged() {
    for tagged in golden::DESCRIPTOR_VECTORS.iter().filter(|v| !v.purpose.is_empty()) {
        let legacy = golden::DESCRIPTOR_VECTORS.iter()
            .find(|v| v.view == tagged.view && v.purpose.is_empty()).unwrap();
        let field = if tagged.view == golden::DescriptorView::Requirement {
            idcell_core::req_field::PURPOSE
        } else {
            idcell_core::cap_field::PURPOSE
        };
        let mut fields = idcell_core::decode_tlvs(&unhex(tagged.hex)).unwrap();
        assert_eq!(fields[1].typ, field, "{} purpose follows LABEL", tagged.name);
        assert_eq!(fields.iter().filter(|t| t.typ == field).count(), 1);
        fields.retain(|t| t.typ != field);
        assert_eq!(hex(&idcell_core::encode_tlvs(&fields)), legacy.hex, "{}", tagged.name);
        if !tagged.digest.is_empty() {
            assert_ne!(tagged.digest, legacy.digest, "{} digest includes purpose", tagged.name);
        }
    }
}
