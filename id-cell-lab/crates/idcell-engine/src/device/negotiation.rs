//! 协商类型、周期和链路承载能力，处理运行期重协商。

use super::auth::{auth_proof, make_nonce};
use super::{
    Action, Contract, DEFAULT_ARB, DEFAULT_TTL_MS, Device, Role, Stage, get_str, get_u16, get_u32,
    get_u64, get_u8, result_code,
};
use crate::audit::audit_op;
use crate::link::LinkLimits;
use idcell_core::consts::{
    HDR_LEN, MAX_PAYLOAD, TLV_HDR_LEN, TRAILER_LEN, dtype, err_field, ftype, tlv_type,
};
use idcell_core::{Did, ErrCode, Frame, Requirement, TlvWriter, decode_tlvs};

impl Device {
    pub(super) fn on_negotiate(
        &mut self, now: u64, f: &Frame, path: LinkLimits, out: &mut Vec<Action>,
    ) {
        let role = self.sessions.get(&f.src).map(|s| s.role);
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => return,
        };
        if role == Some(Role::Consumer) {
            let code = result_code(&tlvs);
            if code != ErrCode::Ok {
                if self.sessions.get(&f.src).is_some_and(|s| s.stage == Stage::Active) {
                    out.push(self.trace("renegotiate_reject", f.src, "重协商失败，保留原契约"));
                    return;
                }
                self.fail_session(f.src, code, out);
                return;
            }
            let Some(sess) = self.sessions.get(&f.src).cloned() else {
                return;
            };
            // Active 会话上的 NEGOTIATE 是“重新协商”：原地更新 T_pub/T_stale，
            // 不重建会话、不重新鉴权、不影响已有绑定与租约。
            if sess.stage == Stage::Active {
                let t_pub = get_u32(&tlvs, tlv_type::TPUB)
                    .or_else(|| sess.contract.as_ref().map(|c| c.t_pub_ms))
                    .unwrap_or(0);
                let stale = get_u32(&tlvs, tlv_type::STALE)
                    .or_else(|| sess.contract.as_ref().map(|c| c.stale_ms))
                    .unwrap_or(0);
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    if let Some(c) = s.contract.as_mut() {
                        c.t_pub_ms = t_pub;
                        if stale > 0 {
                            c.stale_ms = stale;
                        }
                    }
                    s.stale = false;
                }
                out.push(self.trace(
                    "renegotiated",
                    f.src,
                    format!("重新协商生效：T_pub = {t_pub} ms"),
                ));
                return;
            }
            let mut contract = sess.contract.clone().unwrap_or_default();
            contract.t_pub_ms = get_u32(&tlvs, tlv_type::TPUB).unwrap_or(contract.t_pub_ms);
            contract.ttl_ms = get_u32(&tlvs, tlv_type::TTL).unwrap_or(DEFAULT_TTL_MS);
            contract.arb = get_u32(&tlvs, tlv_type::ARB).unwrap_or(DEFAULT_ARB);
            contract.binding_id = get_u32(&tlvs, tlv_type::BIND_ID).unwrap_or(0);
            contract.session_id = get_u64(&tlvs, tlv_type::SESSION_ID).unwrap_or(0);
            contract.grant_epoch = get_u64(&tlvs, tlv_type::GRANT_EPOCH).unwrap_or(0);
            contract.authority_id = get_u64(&tlvs, tlv_type::AUTHORITY_ID).unwrap_or(0);
            contract.authority_epoch = get_u64(&tlvs, tlv_type::AUTHORITY_EPOCH).unwrap_or(0);
            contract.member_epoch = get_u64(&tlvs, tlv_type::MEMBER_EPOCH).unwrap_or(0);
            contract.schema_ref = get_u16(&tlvs, tlv_type::SCHEMA_REF).unwrap_or(0);
            contract.unit = get_str(&tlvs, tlv_type::UNIT).unwrap_or_default();
            contract.dtype = get_u8(&tlvs, tlv_type::DTYPE).unwrap_or(8);
            contract.scale_exp = get_u8(&tlvs, tlv_type::SCALE).unwrap_or(0);
            contract.stale_ms = get_u32(&tlvs, tlv_type::STALE)
                .or_else(|| sess.requirement.as_ref().map(|r| r.stale_ms))
                .unwrap_or(500);
            contract.index = sess.target.map(|t| t.0).unwrap_or(0);
            contract.sub = sess.target.map(|t| t.1).unwrap_or(0);
            let txn = self.next_txn();
            let nonce = make_nonce(&self.key, self.did, now, txn);
            let proof = auth_proof(&self.key, &nonce, contract.session_id, self.did, f.src);
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.stage = Stage::Authenticating;
                s.contract = Some(contract.clone());
                s.nonce = nonce;
                s.txn = txn;
                s.next_retry_ms = now + 600;
            }
            let mut w = TlvWriter::new();
            w.field_u64(tlv_type::SESSION_ID, contract.session_id);
            let _ = w.raw_put(0, 0, tlv_type::NONCE, &nonce);
            let _ = w.raw_put(0, 0, tlv_type::AUTH_PROOF, &proof);
            w.field_u32(tlv_type::BIND_ID, contract.binding_id);
            out.push(self.frame_flags(now, ftype::AUTH, f.src, txn, w.finish(), idcell_core::consts::FLAG_AUTH));
            out.push(self.trace(
                "auth",
                f.src,
                format!("协商完成 T_pub={} ms，发起鉴权", contract.t_pub_ms),
            ));
            return;
        }

        // Provider 侧：处理协商请求。
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            self.send_error(now, f.src, ErrCode::State, "未匹配即协商", out);
            return;
        };
        let (index, sub) = sess.target.unwrap_or((0, 0));
        let Some(cap) = self.cap(index, sub).cloned() else {
            self.send_error(now, f.src, ErrCode::NoDev, "能力点不存在", out);
            return;
        };
        let want = get_u32(&tlvs, tlv_type::TPUB).unwrap_or(50);
        let want_stale = get_u32(&tlvs, tlv_type::STALE).unwrap_or(1000);
        // 设备限制是本地上限，路径来自本次投递，不能写回设备影响其他绑定。
        let limits = path.combine(LinkLimits { min_ms: self.link_min_ms, mtu: self.link_mtu });
        let t_pub = cap.t_prod_ms.max(want).max(limits.min_ms).max(1);
        let stale_cap = cap.stale_ms.max(1);
        let stale = want_stale.min(stale_cap).max(1);
        // Active 会话上的 RENEGOTIATE：原地更新契约，保持绑定与租约不变
        if sess.stage == Stage::Active {
            if t_pub > stale {
                let reason = format!("重新协商被拒：T_pub {t_pub} ms > T_stale {stale} ms");
                let mut w = TlvWriter::new();
                w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Negotiate as u8);
                w.field_u8(err_field::CODE, ErrCode::Negotiate as u8);
                w.field_str(err_field::REASON, &reason);
                w.field_u8(err_field::RETRY, 1);
                out.push(self.frame(now, ftype::NEGOTIATE, f.src, f.txn, w.finish()));
                out.push(self.trace("negotiate_reject", f.src, reason));
                return;
            }
            if let Some(s) = self.sessions.get_mut(&f.src) {
                if let Some(c) = s.contract.as_mut() {
                    c.t_pub_ms = t_pub;
                    c.stale_ms = stale;
                }
                let _ = &s.requirement;
                s.last_pub_ms = 0;
                s.last_pub_ts = None;
            }
            let mut w = TlvWriter::new();
            w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
            w.field_u32(tlv_type::TPUB, t_pub);
            w.field_u32(tlv_type::STALE, stale);
            out.push(self.frame(now, ftype::NEGOTIATE, f.src, f.txn, w.finish()));
            out.push(self.trace(
                "renegotiated",
                f.src,
                format!("重新协商 T_pub = {t_pub} ms（原地生效）"),
            ));
            return;
        }
        if t_pub > stale {
            let reason = format!(
                "T_pub={t_pub} ms 超过 T_stale={stale} ms（T_prod={}，T_want={want}，T_link_min={}）",
                cap.t_prod_ms, limits.min_ms
            );
            self.counters.binds_fail += 1;
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.stage = Stage::Failed;
                s.error = Some(ErrCode::Negotiate);
            }
            let mut w = TlvWriter::new();
            w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Negotiate as u8);
            w.field_u8(err_field::CODE, ErrCode::Negotiate as u8);
            w.field_str(err_field::REASON, &reason);
            w.field_u8(err_field::RETRY, 1);
            w.field_u32(err_field::REQUIRED, want);
            w.field_u32(err_field::CURRENT, t_pub);
            out.push(self.frame(now, ftype::NEGOTIATE, f.src, f.txn, w.finish()));
            out.push(self.trace("negotiate_reject", f.src, reason));
            return;
        }
        // FR-090：链路 MTU 参与协商判定——单帧可用载荷 ÷ 单点编码长度 ≥ 发布点数；
        // 放不下时只缩小单帧点数或类型，绝不改变单位/量种。
        let Some((neg_dtype, frame_points)) = fit_dtype_to_mtu(cap.dtype, limits.mtu) else {
            let reason = format!(
                "链路 MTU {} B 无法容纳单点编码（最小类型也不行）→ E_NEGOTIATE",
                limits.mtu
            );
            self.counters.binds_fail += 1;
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.stage = Stage::Failed;
                s.error = Some(ErrCode::Negotiate);
            }
            let mut w = TlvWriter::new();
            w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Negotiate as u8);
            w.field_u8(err_field::CODE, ErrCode::Negotiate as u8);
            w.field_str(err_field::REASON, &reason);
            w.field_u8(err_field::RETRY, 0);
            out.push(self.frame(now, ftype::NEGOTIATE, f.src, f.txn, w.finish()));
            out.push(self.trace("negotiate_reject", f.src, reason));
            return;
        };
        // 同一 peer/点在同一描述版本内复用 binding_id；重连只换 session_id（FR-028）。
        let binding_id = self.binding_for(f.src, index, sub);
        let session_id = ((now as u64) << 20) ^ ((self.id as u64) << 8) ^ 0x51ED_0001;
        // 每次绑定换发新授权纪元：重连只复用描述缓存与绑定号，权限必须重新确认。
        self.grant_epoch = self.grant_epoch.wrapping_add(1).max(1);
        let grant_epoch = self.grant_epoch;
        let contract = Contract {
            binding_id,
            session_id,
            grant_epoch,
            authority_id: self.did.to_u64(),
            authority_epoch: 1,
            member_epoch: u64::from(self.group_epoch),
            schema_ref: 1, // 仿真契约只绑定一个标量点
            owner_token: 0,
            ttl_ms: DEFAULT_TTL_MS,
            t_pub_ms: t_pub,
            arb: DEFAULT_ARB,
            index,
            sub,
            perm: cap.perm,
            unit: cap.unit.clone(),
            dtype: neg_dtype,
            scale_exp: cap.scale_exp,
            stale_ms: stale,
            frame_points,
            mtu_bytes: limits.mtu,
        };
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.stage = Stage::Negotiating;
            s.contract = Some(contract.clone());
            s.requirement = Some(Requirement {
                want_ms: want,
                stale_ms: want_stale,
                ..s.requirement.clone().unwrap_or_default()
            });
            s.txn = f.txn;
        }
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        w.field_u32(tlv_type::TPUB, t_pub);
        w.field_u32(tlv_type::STALE, stale);
        w.field_u32(tlv_type::TTL, DEFAULT_TTL_MS);
        w.field_u32(tlv_type::ARB, DEFAULT_ARB);
        w.field_u32(tlv_type::BIND_ID, binding_id);
        w.field_u64(tlv_type::SESSION_ID, session_id);
        w.field_u64(tlv_type::GRANT_EPOCH, grant_epoch);
        if cap.kind == idcell_core::consts::kind::COMMAND {
            w.field_u64(tlv_type::AUTHORITY_ID, contract.authority_id);
            w.field_u64(tlv_type::AUTHORITY_EPOCH, contract.authority_epoch);
            w.field_u64(tlv_type::MEMBER_EPOCH, contract.member_epoch);
            w.field_u16(tlv_type::SCHEMA_REF, contract.schema_ref);
        }
        w.field_u32(tlv_type::DESC_VER, self.desc_version);
        w.field_u32(tlv_type::DESC_CRC, self.desc_crc);
        w.field_u8(tlv_type::PERM, cap.perm);
        w.field_str(tlv_type::UNIT, &cap.unit);
        w.field_u8(tlv_type::DTYPE, neg_dtype);
        w.field_u8(tlv_type::SCALE, cap.scale_exp);
        // SEC-049：授权变更（协商授予的 perm）必须留审计。
        self.audit(
            now,
            f.src,
            audit_op::AUTHZ_CHANGE,
            index,
            sub,
            cap.perm,
            cap.perm,
            ErrCode::Ok,
        );
        out.push(self.frame(now, ftype::NEGOTIATE, f.src, f.txn, w.finish()));
        out.push(self.trace(
            "negotiated",
            f.src,
            format!(
                "T_pub = max(T_prod {}, T_want {}, T_link_min {}) = {} ms；链路 MTU {} B，单帧 {} 点，dtype {}",
                cap.t_prod_ms, want, limits.min_ms, t_pub, limits.mtu, frame_points, dtype::name(neg_dtype)
            ),
        ));
    }

    /// 消费方接受提供方的重协商通知：校验 HMAC 后更新契约权限与授权纪元（SEC-025）。
    pub(super) fn on_renegotiate(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let index = get_u16(&tlvs, tlv_type::INDEX).unwrap_or(0);
        let sub = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::INDEX)
            .map(|t| t.sub)
            .unwrap_or(0);
        let new_perm = get_u8(&tlvs, tlv_type::PERM).unwrap_or(0);
        let epoch = get_u64(&tlvs, tlv_type::GRANT_EPOCH).unwrap_or(0);
        let bind_id = get_u32(&tlvs, tlv_type::BIND_ID).unwrap_or(0);
        let session_id = get_u64(&tlvs, tlv_type::SESSION_ID).unwrap_or(0);
        let nonce = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::NONCE)
            .map(|t| t.value.clone())
            .unwrap_or_default();
        let proof = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::AUTH_PROOF)
            .map(|t| t.value.clone())
            .unwrap_or_default();
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            return;
        };
        let Some(contract) = sess.contract.clone() else {
            return;
        };
        let nonce_arr: Option<[u8; 16]> = nonce.as_slice().try_into().ok();
        let expected = nonce_arr.map(|n| auth_proof(&self.key, &n, session_id, f.src, self.did));
        if sess.stage != Stage::Active
            || contract.binding_id != bind_id
            || contract.session_id != session_id
            || expected.map(|e| e.to_vec()) != Some(proof)
        {
            out.push(self.trace(
                "renegotiate_reject",
                f.src,
                "重协商校验失败（会话/绑定/HMAC 不匹配）".to_string(),
            ));
            return;
        }
        if let Some(s) = self.sessions.get_mut(&f.src) {
            if let Some(c) = s.contract.as_mut() {
                c.perm = new_perm;
                c.grant_epoch = epoch;
            }
            s.last_rx_ms = now;
        }
        self.counters.reneg_ok += 1;
        out.push(self.trace(
            "renegotiate_ok",
            f.src,
            format!("已接受重协商：{index}/{sub} → P{new_perm}，授权纪元 g{epoch}"),
        ));
    }

    /// 运行中重新协商发布周期（不改绑定、不重新鉴权）。
    /// want_ms 为期望的 T_pub；0 表示沿用当前契约值。
    pub fn request_renegotiate(&mut self, now: u64, peer: Did, want_ms: u32) -> Vec<Action> {
        let Some(sess) = self.sessions.get(&peer) else {
            return vec![self.trace("renegotiate_skip", peer, "会话不存在，无法重新协商")];
        };
        if sess.stage != Stage::Active {
            return vec![self.trace("renegotiate_skip", peer, "会话未处于 active，无法重新协商")];
        }
        let (index, sub, cur_t_pub, cur_stale) = match sess.contract.as_ref() {
            Some(c) => (c.index, c.sub, c.t_pub_ms, c.stale_ms),
            None => (0, 0, 0, 0),
        };
        let want = (if want_ms == 0 { cur_t_pub } else { want_ms }).max(self.link_min_ms);
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        w.field_u32(tlv_type::TPUB, want);
        w.field_u32(tlv_type::STALE, cur_stale);
        let txn = self.next_txn();
        vec![
            self.frame(now, ftype::RENEGOTIATE, peer, txn, w.finish()),
            self.trace("renegotiate", peer, format!("请求重新协商 T_pub = {want} ms")),
        ]
    }
}

/// 值的原始编码字节数（FR-090 单点编码长度中的值部分）。
fn value_width(dtype: u8) -> usize {
    match dtype {
        dtype::I8 | dtype::U8 | dtype::BOOL => 1,
        dtype::I16 | dtype::U16 => 2,
        dtype::I32 | dtype::U32 | dtype::F32 => 4,
        _ => 8,
    }
}

/// 发布一帧时单点除值编码外的固定开销：QUALITY + PROV + SCHEMA_ID。
const PUBLISH_POINT_EXTRA: usize =
    (TLV_HDR_LEN + 1) + (TLV_HDR_LEN + 1) + (TLV_HDR_LEN + 8);

/// 单点在线路上的编码长度：VALUE TLV 头 + 值 + 附带字段。
fn point_code_len(dtype: u8) -> usize {
    TLV_HDR_LEN + value_width(dtype) + PUBLISH_POINT_EXTRA
}

/// 单帧可用载荷 ÷ 单点编码长度；0 表示一帧放不下一个点（FR-090）。
fn frame_point_capacity(mtu: u16, dtype: u8) -> u32 {
    let budget = if mtu > 0 {
        (mtu as usize).saturating_sub(HDR_LEN + TRAILER_LEN)
    } else {
        MAX_PAYLOAD
    };
    (budget / point_code_len(dtype)) as u32
}

/// 在 MTU 限制下选择可承载的单点类型：只缩小 dtype，绝不改变单位或量种（FR-090）。
fn fit_dtype_to_mtu(dtype: u8, mtu: u16) -> Option<(u8, u32)> {
    let mut cur = dtype;
    loop {
        let cap = frame_point_capacity(mtu, cur);
        if cap >= 1 {
            return Some((cur, cap));
        }
        if mtu == 0 {
            return Some((cur, 0));
        }
        cur = match cur {
            dtype::F64 => dtype::F32,
            dtype::I64 => dtype::I32,
            dtype::I32 => dtype::I16,
            dtype::I16 => dtype::I8,
            dtype::U64 => dtype::U32,
            dtype::U32 => dtype::U16,
            dtype::U16 => dtype::U8,
            _ => return None,
        };
    }
}
