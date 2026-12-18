//! 绑定准备、提交、快速恢复和待处理授权。

use super::{
    Action, BindingCache, DEFAULT_TTL_MS, Device, Lease, Role, Stage, get_u16, get_u32, get_u64,
    get_u8, result_code,
};
use crate::audit::audit_op;
use idcell_core::consts::{bind_phase, err_field, ftype, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs};

impl Device {
    /// 提供方侧稳定绑定号：同一 peer/点在描述版本不变时保持不变；
    /// 描述发生实质变更（desc_version 变化）时自然派生新 binding_id（FR-028）。
    pub(super) fn binding_for(&mut self, peer: Did, index: u16, sub: u8) -> u32 {
        let key = (peer, index, sub);
        if let Some(b) = self.bindings.get(&key) {
            if b.desc_version == self.desc_version && b.binding_id != 0 {
                return b.binding_id;
            }
        }
        let seed = (self.did.0[4] as u32) << 24
            | (self.did.0[5] as u32) << 16
            | (self.did.0[6] as u32) << 8
            | self.did.0[7] as u32;
        let mut x = seed
            ^ (peer.0[7] as u32).wrapping_mul(0x9E37_79B9)
            ^ (index as u32).wrapping_mul(0x85EB_CA6B)
            ^ ((sub as u32) << 16)
            ^ self.desc_version.wrapping_mul(0xC2B2_AE35);
        x ^= x >> 15;
        x = x.wrapping_mul(0x2545_F491);
        x ^= x >> 13;
        let id = x.max(1);
        let entry = self.bindings.entry(key).or_default();
        entry.binding_id = id;
        entry.desc_version = self.desc_version;
        entry.desc_crc = self.desc_crc;
        entry.index = index;
        entry.sub = sub;
        id
    }

    pub(super) fn on_bind(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let role = self.sessions.get(&f.src).map(|s| s.role);
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => return,
        };
        let phase = get_u8(&tlvs, tlv_type::BIND_PHASE).unwrap_or(0);
        if role != Some(Role::Provider) {
            // Consumer 侧：处理 PROVIDER 的 prepare/commit 应答。
            let code = result_code(&tlvs);
            if code != ErrCode::Ok {
                self.fail_session(f.src, code, out);
                return;
            }
            let token = get_u32(&tlvs, tlv_type::OWNER).unwrap_or(0);
            let Some(sess) = self.sessions.get(&f.src).cloned() else {
                return;
            };
            match phase {
                bind_phase::PREPARED => {
                    let mut contract = sess.contract.clone().unwrap_or_default();
                    if token != 0 {
                        contract.owner_token = token;
                    }
                    let resumed = get_u8(&tlvs, tlv_type::RESUMED) == Some(1);
                    if let Some(s) = self.sessions.get_mut(&f.src) {
                        s.contract = Some(contract.clone());
                        s.owner_token = contract.owner_token;
                        s.stage = Stage::BindingPrepared;
                        s.bind_phase = phase;
                        s.resumed = resumed;
                    }
                    if resumed {
                        out.push(self.trace(
                            "resume_ok",
                            f.src,
                            format!("提供方确认复用绑定 0x{:08X}，已换发新 owner_token=0x{:08X}", contract.binding_id, contract.owner_token),
                        ));
                    }
                    let txn = self.next_txn();
                    let mut w = TlvWriter::new();
                    w.field_u8(tlv_type::BIND_PHASE, bind_phase::COMMIT);
                    w.field_u32(tlv_type::BIND_ID, contract.binding_id);
                    w.field_u64(tlv_type::SESSION_ID, contract.session_id);
                    w.field_u32(tlv_type::OWNER, contract.owner_token);
                    w.put_u16(contract.index, contract.sub, tlv_type::INDEX, contract.index);
                    if let Some(s) = self.sessions.get_mut(&f.src) {
                        s.txn = txn;
                        s.next_retry_ms = now + 600;
                    }
                    out.push(self.frame(now, ftype::BIND, f.src, txn, w.finish()));
                    out.push(self.trace(
                        "bind",
                        f.src,
                        format!("PREPARED，owner_token=0x{:08X}，提交 COMMIT", contract.owner_token),
                    ));
                }
                bind_phase::COMMITTED => {
                    let (index, sub) = sess.target.unwrap_or((0, 0));
                    // 记录本次成功绑定的 binding_id/session_id，供下次断链重连校验与复用。
                    if let Some(contract) = sess.contract.clone() {
                        let (ver, crc) = self
                            .desc_cache
                            .get(&f.src)
                            .map(|d| (d.desc_version, d.desc_crc))
                            .unwrap_or((self.desc_version, 0));
                        self.bindings.insert(
                            (f.src, index, sub),
                            BindingCache {
                                binding_id: contract.binding_id,
                                desc_version: ver,
                                desc_crc: crc,
                                session_id: contract.session_id,
                                grant_epoch: contract.grant_epoch,
                                index,
                                sub,
                            },
                        );
                    }
                    if let Some(s) = self.sessions.get_mut(&f.src) {
                        s.stage = Stage::Active;
                        s.bind_phase = phase;
                        s.last_rx_ms = now;
                        s.last_hb_ms = now;
                        s.last_update_ms = now;
                        s.stale = false;
                        s.next_retry_ms = 0;
                    }
                    self.counters.binds_ok += 1;
                    self.discovery_started = false;
                    self.discover_attempt = 0;
                    if sess.requirement.as_ref().is_some_and(|r| r.kind == idcell_core::consts::kind::COMMAND) {
                        out.push(self.trace("active", f.src, format!("命令点 {index}/{sub} 已绑定")));
                        return;
                    }
                    let txn = self.next_txn();
                    let mut w = TlvWriter::new();
                    w.put_u16(index, sub, tlv_type::INDEX, index);
                    w.field_u32(tlv_type::TPUB, sess.contract.as_ref().map(|c| c.t_pub_ms).unwrap_or(50));
                    if let Some(s) = self.sessions.get_mut(&f.src) {
                        s.txn = txn;
                    }
                    out.push(self.frame(now, ftype::SUBSCRIBE, f.src, txn, w.finish()));
                    out.push(self.trace(
                        "active",
                        f.src,
                        format!("绑定 ACTIVE，订阅能力点 {}/{}", index, sub),
                    ));
                }
                _ => {}
            }
            return;
        }

        // Provider 侧：处理 PREPARE / COMMIT / RELEASE。
        let index = get_u16(&tlvs, tlv_type::INDEX).unwrap_or(0);
        let sub = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::INDEX)
            .map(|t| t.sub)
            .unwrap_or(0);
        let bind_id = self.binding_for(f.src, index, sub);
        let session_id = get_u64(&tlvs, tlv_type::SESSION_ID).unwrap_or(0);
        let old_binding = get_u32(&tlvs, tlv_type::OLD_BINDING).unwrap_or(0);
        let old_session = get_u64(&tlvs, tlv_type::OLD_SESSION).unwrap_or(0);
        let old_grant = get_u64(&tlvs, tlv_type::OLD_GRANT).unwrap_or(0);
        let requested_ttl = get_u32(&tlvs, tlv_type::TTL).unwrap_or(DEFAULT_TTL_MS);
        let owner_token = get_u32(&tlvs, tlv_type::OWNER).unwrap_or(0);
        // FR-028：旧 binding_id + 旧 session_id 都匹配、且描述版本未变，才认定“重连复用”。
        // 即使复用，下面也会换发新 owner_token，旧 token 绝不恢复。
        let resumed = old_session != 0
            && old_session != session_id
            && (old_grant == 0 || old_grant < self.grant_epoch)
            && self
                .bindings
                .get(&(f.src, index, sub))
                .map(|b| {
                    b.binding_id == old_binding
                        && b.session_id == old_session
                        && b.desc_version == self.desc_version
                })
                .unwrap_or(false);
        if resumed {
            self.counters.resumes_ok += 1;
        }
        match phase {
            bind_phase::PREPARE => {
                // 写租约只约束可写点；只读点允许多个订阅者并存（FR-036/NFR-014）。
                let writable = self.cap(index, sub).map(|c| c.writable()).unwrap_or(false);
                let owner_writable = |me: &Self, o: &Lease| {
                    me.cap(o.index, o.sub)
                        .map(|c| c.writable())
                        .unwrap_or(false)
                };
                if writable {
                    if let Some(existing) = self.owner.clone() {
                        if existing.peer != f.src
                            && existing.expires_ms > now
                            && owner_writable(self, &existing)
                        {
                            if f.flags & idcell_core::consts::FLAG_PREEMPT != 0 {
                                self.pending_preempt = Some(f.src);
                                let txn = self.next_txn();
                                let mut w = TlvWriter::new();
                                w.put_u16(existing.index, existing.sub, tlv_type::INDEX, existing.index);
                                w.field_str(tlv_type::STR, "新的更高优先 owner 请求接管");
                                out.push(self.frame(now, ftype::PREEMPT, existing.peer, txn, w.finish()));
                                self.audit(
                                    now,
                                    f.src,
                                    audit_op::LEASE_PREEMPT,
                                    existing.index,
                                    existing.sub,
                                    0,
                                    0,
                                    ErrCode::Ok,
                                );
                                out.push(self.trace(
                                    "preempt",
                                    existing.peer,
                                    "收到抢占请求，通知旧 owner 释放".to_string(),
                                ));
                            } else {
                                self.counters.binds_fail += 1;
                                self.send_bind_result(
                                    now, f.src, f.txn, bind_phase::ABORT, bind_id, session_id, 0,
                                    ErrCode::Lease, false, out,
                                );
                                out.push(self.trace(
                                    "bind_reject",
                                    f.src,
                                    "写租约被占用 → E_LEASE".to_string(),
                                ));
                            }
                            return;
                        }
                    }
                }
                // 只读绑定也发放 token，但不能顶掉别的对端持有的可写租约。
                let can_take = match &self.owner {
                    None => true,
                    Some(o) => {
                        o.peer == f.src || o.expires_ms <= now || !owner_writable(self, o)
                    }
                };
                let token = if can_take {
                    self.next_token = self.next_token.wrapping_add(0x0101);
                    let t = self.next_token ^ (now as u32).rotate_left(13);
                    let t = if t == 0 { 0x5EED } else { t };
                    self.owner = Some(Lease {
                        peer: f.src,
                        token: t,
                        expires_ms: now + requested_ttl.max(1000) as u64,
                        index,
                        sub,
                    });
                    t
                } else {
                    0
                };
                // SEC-049：租约授予留审计（请求 perm 与授予 perm 一并记录）。
                let granted = self.cap(index, sub).map(|c| c.perm).unwrap_or(0);
                self.audit(
                    now,
                    f.src,
                    audit_op::LEASE_GRANT,
                    index,
                    sub,
                    granted,
                    granted,
                    ErrCode::Ok,
                );
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    if let Some(c) = s.contract.as_mut() {
                        c.owner_token = token;
                        c.binding_id = bind_id;
                        c.session_id = session_id;
                    }
                    s.owner_token = token;
                    s.bind_phase = bind_phase::PREPARED;
                    s.stage = Stage::BindingPrepared;
                    if resumed {
                        // OLD_* 只在 PREPARE 携带；在此记下重连前会话/纪元，供历史补发携带原始来源（FR-071）。
                        let old = self
                            .bindings
                            .get(&(f.src, index, sub))
                            .map(|b| (b.session_id, b.grant_epoch))
                            .unwrap_or((0, 0));
                        s.resumed = true;
                        s.history_replayed = false;
                        s.history_origin_session = old.0;
                        s.history_origin_epoch = old.1;
                    }
                }
                self.send_bind_result(
                    now, f.src, f.txn, bind_phase::PREPARED, bind_id, session_id, token,
                    ErrCode::Ok, resumed, out,
                );
                out.push(self.trace(
                    "bind_prepare",
                    f.src,
                    if writable {
                        format!(
                            "授予写租约 owner_token=0x{:08X}，TTL={} ms",
                            token,
                            requested_ttl.max(1000)
                        )
                    } else {
                        "只读点不发放写租约".to_string()
                    },
                ));
            }
            bind_phase::COMMIT => {
                let writable = self.cap(index, sub).map(|c| c.writable()).unwrap_or(false);
                let valid = !writable
                    || self
                        .owner
                        .as_ref()
                        .map(|o| o.peer == f.src && o.token == owner_token && o.expires_ms > now)
                        .unwrap_or(false);
                if !valid {
                    self.counters.binds_fail += 1;
                    self.send_bind_result(
                        now, f.src, f.txn, bind_phase::ABORT, bind_id, session_id, 0,
                        ErrCode::Lease, false, out,
                    );
                    return;
                }
                if writable {
                    if let Some(o) = self.owner.as_mut() {
                        o.expires_ms = now + requested_ttl.max(1000) as u64;
                    }
                }
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.stage = Stage::Active;
                    s.bind_phase = bind_phase::COMMITTED;
                    s.last_rx_ms = now;
                }
                // 只有到 COMMIT 才登记新 session_id：旧会话号从此失效，但绑定号保持稳定。
                let entry = self.bindings.entry((f.src, index, sub)).or_default();
                entry.binding_id = bind_id;
                entry.session_id = session_id;
                entry.grant_epoch = self.grant_epoch;
                entry.desc_version = self.desc_version;
                entry.desc_crc = self.desc_crc;
                entry.index = index;
                entry.sub = sub;
                self.counters.binds_ok += 1;
                self.send_bind_result(
                    now, f.src, f.txn, bind_phase::COMMITTED, bind_id, session_id, owner_token,
                    ErrCode::Ok, resumed, out,
                );
                out.push(self.trace("active", f.src, "两阶段绑定完成，进入 ACTIVE".to_string()));
            }
            bind_phase::RELEASE => {
                self.release_output(now, f.src, "控制权释放", out);
                self.audit(
                    now,
                    f.src,
                    audit_op::LEASE_RELEASE,
                    index,
                    sub,
                    0,
                    0,
                    ErrCode::Ok,
                );
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.stage = Stage::Closed;
                    s.owner_token = 0;
                    s.bind_phase = bind_phase::RELEASE;
                }
                self.send_bind_result(
                    now, f.src, f.txn, bind_phase::COMMITTED, bind_id, session_id, 0,
                    ErrCode::Ok, false, out,
                );
                out.push(self.trace("release", f.src, "旧 owner 已释放写租约".to_string()));
                if let Some(pending) = self.pending_preempt.take() {
                    if pending != f.src {
                        self.grant_pending(now, pending, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn grant_pending(&mut self, now: u64, peer: Did, out: &mut Vec<Action>) {
        let Some(sess) = self.sessions.get(&peer).cloned() else {
            return;
        };
        let Some(contract) = sess.contract.clone() else {
            return;
        };
        self.next_token = self.next_token.wrapping_add(0x0101);
        let token = (self.next_token ^ (now as u32).rotate_left(13)) | 1;
        self.owner = Some(Lease {
            peer,
            token,
            expires_ms: now + contract.ttl_ms.max(1000) as u64,
            index: contract.index,
            sub: contract.sub,
        });
        if let Some(s) = self.sessions.get_mut(&peer) {
            s.owner_token = token;
            s.stage = Stage::BindingPrepared;
            s.bind_phase = bind_phase::PREPARED;
        }
        self.send_bind_result(
            now, peer, sess.txn, bind_phase::PREPARED, contract.binding_id, contract.session_id,
            token, ErrCode::Ok, false, out,
        );
        out.push(self.trace("preempt_grant", peer, "旧 owner 释放，写租约转交新 owner".to_string()));
    }

    #[allow(clippy::too_many_arguments)]
    fn send_bind_result(
        &mut self,
        now: u64,
        peer: Did,
        txn: u16,
        phase: u8,
        bind_id: u32,
        session_id: u64,
        token: u32,
        code: ErrCode,
        resumed: bool,
        out: &mut Vec<Action>,
    ) {
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::BIND_PHASE, phase);
        w.field_u32(tlv_type::BIND_ID, bind_id);
        w.field_u64(tlv_type::SESSION_ID, session_id);
        w.field_u32(tlv_type::OWNER, token);
        w.field_u8(tlv_type::RESULT, code as u8);
        if resumed {
            w.field_u8(tlv_type::RESUMED, 1);
        }
        if code != ErrCode::Ok {
            w.field_u8(err_field::CODE, code as u8);
            w.field_str(err_field::REASON, code.name());
        }
        out.push(self.frame(now, ftype::BIND, peer, txn, w.finish()));
    }
}
