//! 写入裁决、所有权租约、抢占与失效保护。

use super::{
    ActState, Action, DEFAULT_TTL_MS, Device, PointState, Role, RunMode, Stage, get_str,
    get_u16, get_u32,
};
use crate::audit::audit_op;
use idcell_core::consts::{bind_phase, err_field, ftype, quality, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs, decode_value, encode_value};

impl Device {
    pub(super) fn release_output(&mut self, now: u64, peer: Did, reason: &str, out: &mut Vec<Action>) {
        if self.owner.as_ref().is_some_and(|o| o.peer == peer) {
            let owner = self.owner.take().unwrap();
            self.apply_fail_safe_key(now, (owner.index, owner.sub), reason, out);
        }
    }

    pub(crate) fn refresh_target(&mut self, now: u64, key: (u16, u8)) {
        if let Some(&timeout) = self.target_timeouts.get(&key) {
            self.target_deadlines.insert(key, now.saturating_add(timeout as u64));
        }
    }

    pub(super) fn check_target_deadlines(&mut self, now: u64, out: &mut Vec<Action>) {
        let expired: Vec<_> = self.target_deadlines.iter()
            .filter_map(|(&key, &deadline)| (deadline <= now).then_some(key))
            .collect();
        for key in expired {
            self.apply_fail_safe_key(now, key, "控制目标过期", out);
        }
    }

    /// 失效输出按点配置，1 为量程下限，2 为归零。
    pub(super) fn apply_fail_safe_key(
        &mut self,
        now: u64,
        key: (u16, u8),
        reason: &str,
        out: &mut Vec<Action>,
    ) {
        // 已回落的限时点在下一次接受有效目标前不重复执行。
        if self.target_timeouts.contains_key(&key) && self.target_deadlines.remove(&key).is_none() {
            return;
        }
        let Some(cap) = self.cap(key.0, key.1).cloned() else {
            return;
        };
        if cap.fail_action == 0 {
            return;
        }
        let target = if cap.fail_action == 2 { 0.0 } else { cap.range.0 };
        // 正在运动的执行器立即停止，避免继续保持旧目标。
        self.act_states.remove(&key);
        for (rule, state) in self.rules.iter().zip(&mut self.logic_state) {
            if rule.target.is_empty() && rule.output == key {
                state.last_out = None;
                state.last_sample_ms = None;
                state.pending = None;
            }
        }
        if let Some(p) = self.points.get_mut(&key) {
            p.value = target;
            p.ts_ms = now;
            p.quality = quality::UNCERTAIN;
        }
        self.record_hist(key, now);
        self.counters.fail_safe_actions += 1;
        out.push(self.trace(
            "fail_safe",
            Did::broadcast(),
            format!(
                "通信失效（{reason}）：输出 {}/{} {} = {:.3}",
                key.0,
                key.1,
                if cap.fail_action == 2 { "归零" } else { "置安全值" },
                target
            ),
        ));
    }

    pub(super) fn check_leases(&mut self, now: u64, out: &mut Vec<Action>) {
        let Some(owner) = self.owner.clone() else {
            return;
        };
        if now < owner.expires_ms {
            return;
        }
        self.owner = None;
        if let Some(sess) = self.sessions.get_mut(&owner.peer) {
            if sess.role == Role::Provider {
                sess.owner_token = 0;
                if sess.stage == Stage::Active {
                    sess.stage = Stage::Closed;
                }
            }
        }
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.field_u32(tlv_type::OWNER, 0);
        w.field_u32(tlv_type::TTL, 0);
        w.put_u16(owner.index, owner.sub, tlv_type::INDEX, owner.index);
        out.push(self.frame(now, ftype::LEASE, owner.peer, txn, w.finish()));
        out.push(self.trace("lease_expired", owner.peer, "写租约 TTL 到期，所有权释放"));
        // 租约过期说明控制方已停止续约：输出点按 fail_action 进入失效安全位。
        self.apply_fail_safe_key(now, (owner.index, owner.sub), "写租约过期", out);
    }

    pub(super) fn on_write(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Provider | RunMode::Both) {
            return;
        }
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let index = get_u16(&tlvs, tlv_type::INDEX).unwrap_or(0);
        let sub = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::INDEX)
            .map(|t| t.sub)
            .unwrap_or(0);
        let token = get_u32(&tlvs, tlv_type::OWNER).unwrap_or(0);
        let intent = get_str(&tlvs, tlv_type::INTENT).unwrap_or_default();
        let value = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::VALUE)
            .and_then(|t| {
                let cap = self.cap(index, sub)?;
                decode_value(cap.dtype, cap.scale_exp, &t.value)
            });
        let Some(cap) = self.cap(index, sub).cloned() else {
            self.send_error(now, f.src, ErrCode::NoDev, "WRITE 目标不存在", out);
            return;
        };
        if cap.kind != idcell_core::consts::kind::STATE || !cap.writable() {
            self.counters.writes_rejected += 1;
            self.send_error(now, f.src, ErrCode::Unsafe, "该能力点不可写", out);
            return;
        }
        let lease_ok = self
            .owner
            .as_ref()
            .map(|o| {
                // 存量设备允许一个会话读取传感器并写另一个输出点。
                // 限时目标必须绑定自身的租约，才能在释放时定位回落输出。
                let point_ok = !self.target_timeouts.contains_key(&(index, sub))
                    || (o.index, o.sub) == (index, sub);
                o.peer == f.src && o.token == token && o.expires_ms > now && point_ok
            })
            .unwrap_or(false);
        if !lease_ok {
            self.counters.writes_rejected += 1;
            self.send_error(now, f.src, ErrCode::Lease, "owner_token 缺失、错误或已过期", out);
            out.push(self.trace("write_reject", f.src, "写被拒：无有效 owner_token → E_LEASE".to_string()));
            return;
        }
        if intent.trim().is_empty() {
            self.counters.writes_rejected += 1;
            self.audit(now, f.src, audit_op::DENY, index, sub, 0, 0, ErrCode::Perm);
            self.send_error(now, f.src, ErrCode::Perm, "写操作缺少意图结构", out);
            out.push(self.trace("write_reject", f.src, "写被拒：缺少意图 → E_PERM".to_string()));
            return;
        }
        let Some(mut value) = value else {
            self.counters.writes_rejected += 1;
            self.send_error(now, f.src, ErrCode::Ctx, "WRITE 缺少可解释的值载荷", out);
            return;
        };
        // 应用层单位换算：写入方可按 accept_units 声明的单位表达，提供方换算到规范单位。
        let src_unit = get_str(&tlvs, tlv_type::UNIT).unwrap_or_default();
        if !src_unit.is_empty() && !src_unit.eq_ignore_ascii_case(&cap.unit) {
            let declared = cap.accept_units.is_empty()
                || cap
                    .accept_units
                    .iter()
                    .any(|u| u.eq_ignore_ascii_case(&src_unit));
            let need = idcell_core::units::conv_class(cap.qty, cap.qty, &src_unit, &cap.unit);
            if !declared || need == 0 || need > cap.conv_class {
                self.counters.writes_rejected += 1;
                self.counters.writes_unit_rejected += 1;
                self.send_error(
                    now,
                    f.src,
                    ErrCode::Unit,
                    &format!("单位 {src_unit} 不可换算为 {}（conv_class={}）", cap.unit, cap.conv_class),
                out);
                out.push(self.trace(
                    "write_reject",
                    f.src,
                    format!("写被拒：单位 {src_unit} → {} 不在换算能力内 → E_UNIT", cap.unit),
                ));
                return;
            }
            match idcell_core::units::convert(cap.qty, cap.qty, &src_unit, &cap.unit, value) {
                Ok(v) => {
                    self.counters.writes_converted += 1;
                    out.push(self.trace(
                        "write_convert",
                        f.src,
                        format!("单位换算 {value:.3} {src_unit} → {v:.3} {}", cap.unit),
                    ));
                    value = v;
                }
                Err(e) => {
                    self.counters.writes_rejected += 1;
                    self.counters.writes_unit_rejected += 1;
                    self.send_error(now, f.src, ErrCode::Unit, &e.to_string(), out);
                    return;
                }
            }
        }
        if value < cap.range.0 || value > cap.range.1 {
            self.counters.writes_rejected += 1;
            let mut w = TlvWriter::new();
            w.field_u8(err_field::CODE, ErrCode::Range as u8);
            w.field_str(err_field::REASON, "值超出声明量程");
            w.field_f64(err_field::RANGE_LO, cap.range.0);
            w.field_f64(err_field::RANGE_HI, cap.range.1);
            w.field_f64(err_field::VALUE, value);
            w.put_u16(index, sub, tlv_type::INDEX, index);
            out.push(self.frame(now, ftype::ERROR, f.src, f.txn, w.finish()));
            out.push(self.trace(
                "write_reject",
                f.src,
                format!("写被拒：{} 超出 [{}, {}]", value, cap.range.0, cap.range.1),
            ));
            return;
        }
        let key = (index, sub);
        if let Some(act) = self.actuators.get(&key).cloned() {
            // 执行器：受理写入后按行程时间/速率逼近目标，期间上报真实位置。
            let current = self.points.get(&key).map(|p| p.value).unwrap_or(0.0);
            let was_on = current >= 0.5;
            let will_on = value >= 0.5;
            let last = self
                .act_states
                .get(&key)
                .map(|s| s.last_switch_ms)
                .unwrap_or(0);
            let mut start = now;
            if was_on != will_on && last > 0 {
                let hold = if was_on { act.min_on_ms } else { act.min_off_ms };
                if hold > 0 {
                    start = now.max(last + hold);
                }
            }
            let duration = if act.rate > 0.0 {
                (((value - current).abs() / act.rate) * 1000.0)
                    .round()
                    .max(1.0) as u64
            } else {
                (act.travel_ms as u64).max(1)
            };
            let end = start + duration;
            self.act_states.insert(
                key,
                ActState {
                    target: value,
                    from: current,
                    start_ms: start,
                    end_ms: end,
                    last_switch_ms: if was_on != will_on { end } else { last },
                },
            );
            self.counters.actuator_moves += 1;
            out.push(self.trace(
                "actuator",
                f.src,
                format!(
                    "执行器 {index}/{sub} 目标 {value:.3}，{} ms 到位{}",
                    duration,
                    if start > now {
                        format!("（最小保持等待 {} ms）", start - now)
                    } else {
                        String::new()
                    }
                ),
            ));
        } else {
            let p = self.points.entry((index, sub)).or_insert(PointState {
                value: 0.0,
                ts_ms: now,
                quality: quality::GOOD,
            });
            p.value = value;
            p.ts_ms = now;
            p.quality = quality::GOOD;
        }
        self.refresh_target(now, key);
        self.counters.writes_ok += 1;
        self.record_hist((index, sub), now);
        self.update_alarms(now);
        if let Some(o) = self.owner.as_mut() {
            o.expires_ms = now + DEFAULT_TTL_MS as u64;
        }
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        w.put_u16(index, sub, tlv_type::INDEX, index);
        out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
        out.push(self.trace(
            "write_ok",
            f.src,
            format!("写入 {}/{} = {:.3} {}（意图：{}）", index, sub, value, cap.unit, intent),
        ));
    }

    pub(super) fn on_lease(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let token = get_u32(&tlvs, tlv_type::OWNER).unwrap_or(0);
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.owner_token = token;
            if let Some(c) = s.contract.as_mut() {
                c.owner_token = token;
            }
            if token == 0 {
                s.stage = Stage::Closed;
                out.push(self.trace("lease_lost", f.src, "写租约被收回".to_string()));
            }
        }
        let _ = now;
    }

    pub(super) fn on_preempt(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            return;
        };
        if sess.stage != Stage::Active {
            return;
        }
        let contract = sess.contract.clone().unwrap_or_default();
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::BIND_PHASE, bind_phase::RELEASE);
        w.field_u32(tlv_type::BIND_ID, contract.binding_id);
        w.field_u64(tlv_type::SESSION_ID, contract.session_id);
        w.field_u32(tlv_type::OWNER, sess.owner_token);
        w.put_u16(contract.index, contract.sub, tlv_type::INDEX, contract.index);
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.stage = Stage::Closed;
            s.owner_token = 0;
        }
        out.push(self.frame(now, ftype::BIND, f.src, txn, w.finish()));
        out.push(self.trace(
            "preempted",
            f.src,
            "收到 PREEMPT，停止控制并释放 owner_token".to_string(),
        ));
    }

    pub fn request_write(
        &mut self,
        now: u64,
        peer: Did,
        index: u16,
        sub: u8,
        value: f64,
        intent: &str,
    ) -> Vec<Action> {
        self.request_write_in(now, peer, index, sub, value, "", intent)
    }

    /// 带来源单位的写入：提供方按 conv_class/accept_units 做应用层换算。
    pub fn request_write_in(
        &mut self,
        now: u64,
        peer: Did,
        index: u16,
        sub: u8,
        value: f64,
        unit: &str,
        intent: &str,
    ) -> Vec<Action> {
        let token = self
            .sessions
            .get(&peer)
            .map(|s| s.owner_token)
            .unwrap_or(0);
        // 值载荷必须按协商出的 (dtype, scale) 编码；消费者自身没有该点的能力描述，
        // 因此优先取本端会话契约，其次才有能力描述符可依。
        let (dtype, scale) = self
            .sessions
            .get(&peer)
            .and_then(|s| s.contract.as_ref())
            .filter(|c| c.index == index && c.sub == sub)
            .map(|c| (c.dtype, c.scale_exp))
            .or_else(|| self.cap(index, sub).map(|c| (c.dtype, c.scale_exp)))
            .unwrap_or((idcell_core::consts::dtype::F64, 0));
        let mut w = TlvWriter::new();
        w.put_u16(index, sub, tlv_type::INDEX, index);
        let raw = encode_value(dtype, scale, value);
        let _ = w.raw_put(index, sub, tlv_type::VALUE, &raw);
        if !unit.is_empty() {
            w.field_str(tlv_type::UNIT, unit);
        }
        w.field_u32(tlv_type::OWNER, token);
        w.field_str(tlv_type::INTENT, intent);
        w.field_u32(tlv_type::VALID_FOR, DEFAULT_TTL_MS / 2);
        w.field_u64(tlv_type::COMMAND_ID, self.next_command_id());
        let txn = self.next_txn();
        vec![self.frame(now, ftype::WRITE, peer, txn, w.finish())]
    }
}
