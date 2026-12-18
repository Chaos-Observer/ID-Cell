//! 会话鉴权与握手证明。

use super::{Action, Device, Role, Stage, get_u32, get_u64, result_code};
use crate::audit::audit_op;
use idcell_core::consts::{bind_phase, ftype, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs, hmac_sha256};

impl Device {
    pub(super) fn on_auth(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let role = self.sessions.get(&f.src).map(|s| s.role);
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => return,
        };
        if role == Some(Role::Consumer) {
            let code = result_code(&tlvs);
            if code != ErrCode::Ok {
                self.fail_session(f.src, code, out);
                return;
            }
            // FR-006：授权视图必须与公共视图同 desc_version / 同完整性摘要。
            let ver = get_u32(&tlvs, tlv_type::DESC_VER);
            let crc = get_u32(&tlvs, tlv_type::DESC_CRC);
            if let Some(cache) = self.desc_cache.get(&f.src).cloned() {
                if ver != Some(cache.desc_version) || crc != Some(cache.desc_crc) {
                    self.counters.binds_fail += 1;
                    out.push(self.trace(
                        "auth_reject",
                        f.src,
                        "授权视图与公共描述视图版本/摘要不一致 → 拒绝进入 BIND".to_string(),
                    ));
                    self.fail_session(f.src, ErrCode::State, out);
                    return;
                }
            }
            let Some(sess) = self.sessions.get(&f.src).cloned() else {
                return;
            };
            let contract = sess.contract.clone().unwrap_or_default();
            let txn = self.next_txn();
            let mut w = TlvWriter::new();
            w.field_u8(tlv_type::BIND_PHASE, bind_phase::PREPARE);
            w.field_u32(tlv_type::BIND_ID, contract.binding_id);
            w.field_u64(tlv_type::SESSION_ID, contract.session_id);
            w.field_u32(tlv_type::TTL, contract.ttl_ms);
            w.field_u32(tlv_type::OWNER, 0);
            w.put_u16(contract.index, contract.sub, tlv_type::INDEX, contract.index);
            // 断链重连时声明旧绑定/旧会话，供提供方校验并复用绑定号；实际会话仍是新 session_id。
            if let Some(old) = self.bindings.get(&(f.src, contract.index, contract.sub)).cloned() {
                if old.binding_id != 0 && old.session_id != 0 && old.session_id != contract.session_id {
                    w.field_u32(tlv_type::OLD_BINDING, old.binding_id);
                    w.field_u64(tlv_type::OLD_SESSION, old.session_id);
                    w.field_u64(tlv_type::OLD_GRANT, old.grant_epoch);
                }
            }
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.stage = Stage::Binding;
                s.txn = txn;
                s.next_retry_ms = now + 600;
            }
            out.push(self.frame_flags(
                now,
                ftype::BIND,
                f.src,
                txn,
                w.finish(),
                if self.preempt {
                    idcell_core::consts::FLAG_PREEMPT
                } else {
                    0
                },
            ));
            out.push(self.trace("bind", f.src, "鉴权通过，BIND prepare".to_string()));
            return;
        }

        // Provider 校验 HMAC 证明。
        let nonce = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::NONCE)
            .map(|t| t.value.clone())
            .unwrap_or_default();
        let got = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::AUTH_PROOF)
            .map(|t| t.value.clone())
            .unwrap_or_default();
        let session_id = get_u64(&tlvs, tlv_type::SESSION_ID).unwrap_or(0);
        let nonce_arr: Option<[u8; 16]> = nonce.as_slice().try_into().ok();
        let ok = nonce_arr.is_some()
            && got.len() == 16
            && auth_proof(&self.key, &nonce_arr.unwrap(), session_id, f.src, self.did) == got[..16];
        // SEC-008：nonce 一次性使用。重放直接拒绝，且不改动既有会话状态。
        if ok && self.used_nonces.contains_key(&nonce_arr.unwrap()) {
            self.counters.auth_replays += 1;
            // 静默丢弃：不应答，避免把伪造帧的失败结果回给真实对端而误杀既有会话。
            out.push(self.trace("auth_replay", f.src, "重复 nonce → 拒绝重放"));
            return;
        }
        let code = if ok { ErrCode::Ok } else { ErrCode::Perm };
        let (auth_idx, auth_sub) = self
            .sessions
            .get(&f.src)
            .and_then(|s| s.target)
            .unwrap_or((0, 0));
        self.audit(
            now,
            f.src,
            if ok {
                audit_op::AUTH_OK
            } else {
                audit_op::AUTH_FAIL
            },
            auth_idx,
            auth_sub,
            0,
            if ok { 0xFF } else { 0 },
            code,
        );
        if !ok {
            self.counters.binds_fail += 1;
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.stage = Stage::Failed;
                s.error = Some(ErrCode::Perm);
            }
            out.push(self.trace("auth_reject", f.src, "HMAC 证明不匹配 → E_PERM".to_string()));
        } else if let Some(s) = self.sessions.get_mut(&f.src) {
            s.stage = Stage::Authed;
        }
        if ok {
            if let Some(n) = nonce_arr {
                self.used_nonces.insert(n, now + 300_000);
                self.used_nonces.retain(|_, exp| *exp > now);
            }
        }
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::RESULT, code as u8);
        w.field_u64(tlv_type::SESSION_ID, session_id);
        w.field_u32(tlv_type::DESC_VER, self.desc_version);
        w.field_u32(tlv_type::DESC_CRC, self.desc_crc);
        // 鉴权结果帧必须带 HMAC，避免结果被伪造。
        out.push(self.frame_flags(
            now,
            ftype::AUTH,
            f.src,
            f.txn,
            w.finish(),
            idcell_core::consts::FLAG_AUTH,
        ));
    }
}

/// 生成 nonce：用本设备密钥做 HMAC，未持有密钥的第三方无法预测（SEC-008）。
pub(super) fn make_nonce(key: &[u8], did: Did, now: u64, txn: u16) -> [u8; 16] {
    let mut msg = Vec::with_capacity(18);
    msg.extend_from_slice(&did.0);
    msg.extend_from_slice(&now.to_be_bytes());
    msg.extend_from_slice(&txn.to_be_bytes());
    let mac = hmac_sha256(key, &msg);
    let mut n = [0u8; 16];
    n.copy_from_slice(&mac[..16]);
    n
}

pub(super) fn auth_proof(key: &[u8], nonce: &[u8; 16], session_id: u64, src: Did, dst: Did) -> [u8; 16] {
    let mut msg = Vec::with_capacity(48);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&session_id.to_be_bytes());
    msg.extend_from_slice(&src.0);
    msg.extend_from_slice(&dst.0);
    let mac = hmac_sha256(key, &msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}
