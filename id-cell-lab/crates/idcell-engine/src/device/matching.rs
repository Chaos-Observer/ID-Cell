//! 能力匹配、约束复核和拒绝原因。

use super::{Action, Device, Role, Session, Stage, result_code};
use idcell_core::consts::{err_field, ftype, tlv_type};
use idcell_core::desc::{ConstraintMiss, constraint_misses};
use idcell_core::{Did, ErrCode, Frame, Requirement, TlvWriter, decode_tlvs};

impl Device {
    pub(super) fn match_request(
        &mut self,
        now: u64,
        peer: Did,
        index: u16,
        sub: u8,
        req: &Requirement,
    ) -> Action {
        let txn = self.next_txn();
        if let Some(sess) = self.sessions.get_mut(&peer) {
            sess.stage = Stage::Matched;
            sess.txn = txn;
            sess.next_retry_ms = now + 600;
        }
        let mut w = TlvWriter::new();
        let _ = w.raw_put(index, sub, tlv_type::REQ_DESC, &req.encode());
        w.put_u16(index, sub, tlv_type::INDEX, index);
        self.frame(now, ftype::MATCH, peer, txn, w.finish())
    }

    pub(super) fn on_match(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let role = self.sessions.get(&f.src).map(|s| s.role);
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => return,
        };
        if role == Some(Role::Consumer) {
            let code = result_code(&tlvs);
            if code == ErrCode::Ok {
                let Some(sess) = self.sessions.get(&f.src).cloned() else {
                    return;
                };
                let (idx, sub) = sess.target.unwrap_or((0, 0));
                let req = sess.requirement.clone().unwrap_or_default();
                let txn = self.next_txn();
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.stage = Stage::Negotiating;
                    s.txn = txn;
                    s.next_retry_ms = now + 600;
                }
                let mut w = TlvWriter::new();
                w.put_u16(idx, sub, tlv_type::INDEX, idx);
                w.field_u32(tlv_type::TPUB, req.want_ms.max(self.link_min_ms));
                w.field_u32(tlv_type::STALE, req.stale_ms);
                w.field_u8(tlv_type::PERM, req.perm);
                w.field_str(tlv_type::UNIT, &req.unit);
                out.push(self.frame(now, ftype::NEGOTIATE, f.src, txn, w.finish()));
                out.push(self.trace("negotiate", f.src, "MATCH 通过，发起周期协商".to_string()));
            } else {
                self.fail_session(f.src, code, out);
            }
            return;
        }

        // Provider 侧：处理 MATCH 请求。
        let req_tlv = tlvs.iter().find(|t| t.typ == tlv_type::REQ_DESC);
        let Some(req_tlv) = req_tlv else {
            self.send_error(now, f.src, ErrCode::NoDev, "MATCH 缺少需求描述", out);
            return;
        };
        let (index, sub) = (req_tlv.idx, req_tlv.sub);
        let Ok(req) = Requirement::decode(&req_tlv.value) else {
            self.send_error(now, f.src, ErrCode::NoDev, "需求描述解码失败", out);
            return;
        };
        let Some(cap) = self.cap(index, sub).cloned() else {
            self.send_match_result(now, f.src, f.txn, index, sub, ErrCode::NoDev, out);
            return;
        };
        // FR-012/FR-013：任一硬约束不满足即不命中，并逐条列出全部未满足项。
        let misses = constraint_misses(&req, &cap, true);
        if !misses.is_empty() {
            self.counters.binds_fail += 1;
            self.counters.match_miss_records += misses.len() as u64;
            self.send_nomatch(now, f.src, f.txn, index, sub, &misses, out);
            let fields: Vec<&str> = misses.iter().map(|m| m.field).collect();
            out.push(self.trace(
                "match_reject",
                f.src,
                format!("MATCH 拒绝：E_NOMATCH（未满足 {}）", fields.join(",")),
            ));
            return;
        }
        let mut sess = self.sessions.get(&f.src).cloned().unwrap_or_else(|| {
            Session::new(f.src, Role::Provider, now)
        });
        sess.role = Role::Provider;
        sess.stage = Stage::Matched;
        sess.target = Some((index, sub));
        sess.requirement = Some(req);
        sess.txn = f.txn;
        self.sessions.insert(f.src, sess);
        self.send_match_result(now, f.src, f.txn, index, sub, ErrCode::Ok, out);
        out.push(self.trace(
            "matched",
            f.src,
            format!("接受 MATCH，能力点 {}/{}", index, sub),
        ));
    }

    fn send_match_result(
        &mut self,
        now: u64,
        peer: Did,
        txn: u16,
        index: u16,
        sub: u8,
        code: ErrCode,
        out: &mut Vec<Action>,
    ) {
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, code as u8);
        if code != ErrCode::Ok {
            w.field_u8(err_field::CODE, code as u8);
            w.field_str(err_field::REASON, code.name());
            w.field_u8(err_field::RETRY, u8::from(code.retryable()));
        }
        out.push(self.frame(now, ftype::MATCH, peer, txn, w.finish()));
    }

    /// E_NOMATCH 错误体：每条未满足约束一组（CODE/OBJECT/CURRENT/REQUIRED），
    /// 供需求方逐条定位（FR-013）。
    fn send_nomatch(
        &mut self,
        now: u64,
        peer: Did,
        txn: u16,
        index: u16,
        sub: u8,
        misses: &[ConstraintMiss],
        out: &mut Vec<Action>,
    ) {
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::NoMatch as u8);
        w.field_u8(err_field::CODE, ErrCode::NoMatch as u8);
        let summary = misses
            .iter()
            .map(|m| format!("{} 当前 {} 需 {}", m.field, m.current, m.required))
            .collect::<Vec<_>>()
            .join("；");
        w.field_str(err_field::REASON, &format!("约束未满足：{summary}"));
        for m in misses {
            w.field_u8(err_field::CODE, m.code as u8);
            w.field_str(err_field::OBJECT, m.field);
            w.field_str(err_field::CURRENT, &m.current);
            w.field_str(err_field::REQUIRED, &m.required);
        }
        out.push(self.frame(now, ftype::MATCH, peer, txn, w.finish()));
    }
}
