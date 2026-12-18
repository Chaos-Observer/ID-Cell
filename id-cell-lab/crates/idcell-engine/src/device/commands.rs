//! 配置、命令执行和入网参数变更。

use super::auth::{auth_proof, make_nonce};
use super::{
    Action, Contract, Device, PendingCmd, RunMode, Stage, get_str, get_u16, get_u32, get_u8,
    result_code,
};
use crate::audit::audit_op;
use idcell_core::consts::{CONFIG_MIN_PERM, err_field, ftype, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs};

#[derive(Debug, Clone)]
pub(super) struct SentCmd {
    txn: u16,
    context: CommandContext,
    point: (u16, u8),
    acked: bool,
    pub(super) expires_ms: u64,
}

/// CMD 和回执携带同一份绑定和授权信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CommandContext {
    binding: u32,
    session: u64,
    grant: u64,
    authority: u64,
    authority_epoch: u64,
    member_epoch: u64,
}

impl From<&Contract> for CommandContext {
    fn from(c: &Contract) -> Self {
        Self {
            binding: c.binding_id, session: c.session_id, grant: c.grant_epoch,
            authority: c.authority_id, authority_epoch: c.authority_epoch,
            member_epoch: c.member_epoch,
        }
    }
}

type Fields<'a> = &'a [idcell_core::Tlv];

fn unique(fields: Fields<'_>, typ: u8, len: usize) -> Option<&idcell_core::Tlv> {
    let mut items = fields.iter().filter(|t| t.typ == typ);
    let t = items.next()?;
    (items.next().is_none() && t.value.len() == len).then_some(t)
}

fn command_id(fields: Fields<'_>) -> Option<u64> {
    unique(fields, tlv_type::COMMAND_ID, 8)?.as_u64().filter(|id| *id != 0)
}

impl CommandContext {
    fn read(fields: Fields<'_>) -> Option<Self> {
        let number = |typ| unique(fields, typ, 8)?.as_u64();
        Some(Self {
            binding: unique(fields, tlv_type::BIND_ID, 4)?.as_u32()?,
            session: number(tlv_type::SESSION_ID)?,
            grant: number(tlv_type::GRANT_EPOCH)?,
            authority: number(tlv_type::AUTHORITY_ID)?,
            authority_epoch: number(tlv_type::AUTHORITY_EPOCH)?,
            member_epoch: number(tlv_type::MEMBER_EPOCH)?,
        })
    }

    fn write(self, w: &mut TlvWriter, id: u64, index: u16, sub: u8) {
        w.put_u16(index, sub, tlv_type::INDEX, index);
        w.field_u32(tlv_type::BIND_ID, self.binding);
        w.field_u64(tlv_type::SESSION_ID, self.session);
        w.field_u64(tlv_type::GRANT_EPOCH, self.grant);
        w.field_u64(tlv_type::AUTHORITY_ID, self.authority);
        w.field_u64(tlv_type::AUTHORITY_EPOCH, self.authority_epoch);
        w.field_u64(tlv_type::MEMBER_EPOCH, self.member_epoch);
        w.field_u64(tlv_type::COMMAND_ID, id);
    }
}

impl Device {
    /// 发起 CONFIG：与数据写入受同一套权限判定（FR-065）。
    pub fn request_config(
        &mut self,
        now: u64,
        peer: Did,
        index: u16,
        sub: u8,
        new_perm: u8,
        intent: &str,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        let token = self
            .sessions
            .get(&peer)
            .and_then(|s| s.contract.as_ref())
            .map(|c| c.owner_token)
            .unwrap_or(0);
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.put_u16(index, sub, tlv_type::INDEX, index);
        w.field_u8(tlv_type::PERM, new_perm.min(3));
        w.field_str(tlv_type::INTENT, intent);
        w.field_u32(tlv_type::OWNER, token);
        out.push(self.frame(now, ftype::CONFIG, peer, txn, w.finish()));
        out.push(self.trace(
            "config",
            peer,
            format!("申请配置 {index}/{sub} 权限等级 → P{}", new_perm.min(3)),
        ));
        out
    }

    /// 下发命令（FR-039 三段语义）：CMD 发出后先收 ACK（已受理），执行完成后由提供方回 DONE。
    /// `exec_ms` 仅表示仿真的执行耗时；`fail` 为真时提供方在 DONE 中报告失败原因。
    pub fn request_command(
        &mut self,
        now: u64,
        peer: Did,
        index: u16,
        sub: u8,
        exec_ms: u32,
        fail: bool,
        intent: &str,
    ) -> Vec<Action> {
        self.request_command_with_arg(now, peer, index, sub, 0.0, exec_ms, fail, intent)
    }

    pub fn request_command_with_arg(
        &mut self, now: u64, peer: Did, index: u16, sub: u8, arg: f64,
        exec_ms: u32, fail: bool, intent: &str,
    ) -> Vec<Action> {
        if !arg.is_finite() || intent.len() >= 64 || intent.contains('\0') {
            return vec![self.trace("cmd_skip", peer, "命令参数或意图无效")];
        }
        let mut out = Vec::new();
        let Some(sess) = self.sessions.get(&peer) else {
            out.push(self.trace("cmd_skip", peer, "会话不存在，无法下发命令"));
            return out;
        };
        if sess.stage != Stage::Active {
            out.push(self.trace("cmd_skip", peer, "会话未处于 active，无法下发命令"));
            return out;
        }
        let Some(contract) = sess.contract.as_ref() else {
            return vec![self.trace("cmd_skip", peer, "命令缺少有效契约")];
        };
        let token = contract.owner_token;
        let context = CommandContext::from(contract);
        let valid_ms = contract.ttl_ms.clamp(1, 60_000);
        let raw = idcell_core::encode_value(contract.dtype, contract.scale_exp, arg);
        let mut w = TlvWriter::new();
        let _ = w.raw_put(index, sub, tlv_type::VALUE, &raw);
        w.field_f64(tlv_type::F64, arg);
        w.field_u16(tlv_type::SCHEMA_REF, contract.schema_ref);
        let cmd_id = self.next_command_id();
        let txn = self.next_txn();
        context.write(&mut w, cmd_id, index, sub);
        w.field_u32(tlv_type::OWNER, token);
        self.sent_cmds.insert((peer, cmd_id), SentCmd {
            txn, context, point: (index, sub), acked: false,
            expires_ms: now.saturating_add(2 * u64::from(valid_ms)),
        });
        w.field_u32(tlv_type::VALID_FOR, valid_ms);
        w.field_u32(tlv_type::EXEC_MS, exec_ms.max(1));
        if fail {
            w.field_u8(tlv_type::EXEC_FAIL, 1);
        }
        w.field_str(tlv_type::INTENT, intent);
        out.push(self.frame(now, ftype::CMD, peer, txn, w.finish()));
        self.counters.cmds_sent += 1;
        out.push(self.trace(
            "cmd_sent",
            peer,
            format!("命令 {cmd_id} 已下发（预计 {exec_ms} ms 完成）"),
        ));
        out
    }

    /// 入网/配网（PROVISION）：在已认证会话上申请加入指定组，受 HMAC 保护（SEC-025）。
    pub fn request_provision(
        &mut self,
        now: u64,
        peer: Did,
        gid: u16,
        intent: &str,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(sess) = self.sessions.get(&peer) else {
            out.push(self.trace("provision_skip", peer, "会话不存在，无法入网"));
            return out;
        };
        if sess.stage != Stage::Active {
            out.push(self.trace("provision_skip", peer, "会话未处于 active，无法入网"));
            return out;
        }
        let session_id = sess.contract.as_ref().map(|c| c.session_id).unwrap_or(0);
        let txn = self.next_txn();
        let nonce = make_nonce(&self.key, self.did, now, txn);
        let proof = auth_proof(&self.key, &nonce, session_id, self.did, peer);
        let mut w = TlvWriter::new();
        w.field_u16(tlv_type::GROUP_ID, gid);
        w.field_str(tlv_type::INTENT, intent);
        w.field_u64(tlv_type::SESSION_ID, session_id);
        let _ = w.raw_put(0, 0, tlv_type::NONCE, &nonce);
        let _ = w.raw_put(0, 0, tlv_type::AUTH_PROOF, &proof);
        out.push(self.frame_flags(
            now,
            ftype::PROVISION,
            peer,
            txn,
            w.finish(),
            idcell_core::consts::FLAG_AUTH,
        ));
        self.counters.provision_sent += 1;
        out.push(self.trace(
            "provision_sent",
            peer,
            format!("申请入网并加入组 {gid}（{intent}）"),
        ));
        out
    }

    pub(super) fn on_config(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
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
        let new_perm = get_u8(&tlvs, tlv_type::PERM).unwrap_or(0).min(3);
        let intent = get_str(&tlvs, tlv_type::INTENT).unwrap_or_default();
        let Some(cap) = self.cap(index, sub).cloned() else {
            self.send_error(now, f.src, ErrCode::NoDev, "CONFIG 目标不存在", out);
            return;
        };
        let (active, current_perm) = self
            .sessions
            .get(&f.src)
            .map(|s| {
                (
                    s.stage == Stage::Active,
                    s.requirement.as_ref().map(|r| r.perm).unwrap_or(0),
                )
            })
            .unwrap_or((false, 0));
        if !active {
            self.counters.config_rejects += 1;
            self.send_error(now, f.src, ErrCode::State, "CONFIG 需要 Active 会话", out);
            return;
        }
        let lease_ok = self
            .owner
            .as_ref()
            .map(|o| o.peer == f.src && (o.index, o.sub) == (index, sub)
                && o.token == token && o.expires_ms > now)
            .unwrap_or(false);
        if !lease_ok {
            self.counters.config_rejects += 1;
            self.send_error(now, f.src, ErrCode::Lease, "CONFIG 缺少有效 owner_token", out);
            return;
        }
        if intent.trim().is_empty() {
            self.counters.config_rejects += 1;
            self.send_error(now, f.src, ErrCode::Perm, "CONFIG 缺少意图结构", out);
            return;
        }
        // FR-065：配置项至少需要 P2；权限不足返回 E_PERM，错误体带被拒项、所需与当前权限。
        let required = cap.perm.max(CONFIG_MIN_PERM);
        if current_perm < required {
            self.counters.config_rejects += 1;
            let mut w = TlvWriter::new();
            w.field_u8(err_field::CODE, ErrCode::Perm as u8);
            w.put_u16(index, sub, err_field::INDEX, index);
            w.field_u8(err_field::REQUIRED, required);
            w.field_u8(err_field::CURRENT, current_perm);
            w.field_str(err_field::REASON, "配置项需要更高实权限");
            out.push(self.frame(now, ftype::ERROR, f.src, f.txn, w.finish()));
            self.audit(
                now,
                f.src,
                audit_op::DENY,
                index,
                sub,
                required,
                current_perm,
                ErrCode::Perm,
            );
            out.push(self.trace(
                "config_reject",
                f.src,
                format!("CONFIG {index}/{sub} 被拒：需要 P{required}，当前 P{current_perm} → E_PERM"),
            ));
            return;
        }
        if let Some(c) = self
            .caps
            .iter_mut()
            .find(|c| c.index == index && c.sub == sub)
        {
            c.perm = new_perm;
        }
        self.counters.config_ok += 1;
        // SEC-049：配置写入留审计。
        self.audit(
            now,
            f.src,
            audit_op::CONFIG_WRITE,
            index,
            sub,
            required,
            new_perm,
            ErrCode::Ok,
        );
        // CONFIG 生效后主动重协商：换发新 grant_epoch 并发出受 HMAC 保护的 RENEGOTIATE（SEC-025）。
        self.grant_epoch = self.grant_epoch.wrapping_add(1).max(1);
        let epoch = self.grant_epoch;
        let session_id = self
            .sessions
            .get(&f.src)
            .and_then(|s| s.contract.as_ref())
            .map(|c| c.session_id)
            .unwrap_or(0);
        let bind_id = self
            .bindings
            .get(&(f.src, index, sub))
            .map(|b| b.binding_id)
            .unwrap_or(0);
        if let Some(s) = self.sessions.get_mut(&f.src) {
            if let Some(c) = s.contract.as_mut() {
                c.perm = new_perm;
                c.grant_epoch = epoch;
            }
            s.last_rx_ms = now;
        }
        let txn = self.next_txn();
        let nonce = make_nonce(&self.key, self.did, now, txn);
        let proof = auth_proof(&self.key, &nonce, session_id, self.did, f.src);
        let mut rw = TlvWriter::new();
        rw.put_u16(index, sub, tlv_type::INDEX, index);
        rw.field_u8(tlv_type::PERM, new_perm);
        rw.field_u64(tlv_type::GRANT_EPOCH, epoch);
        rw.field_u32(tlv_type::BIND_ID, bind_id);
        rw.field_u64(tlv_type::SESSION_ID, session_id);
        let _ = rw.raw_put(0, 0, tlv_type::NONCE, &nonce);
        let _ = rw.raw_put(0, 0, tlv_type::AUTH_PROOF, &proof);
        out.push(self.frame_flags(
            now,
            ftype::RENEGOTIATE,
            f.src,
            txn,
            rw.finish(),
            idcell_core::consts::FLAG_AUTH,
        ));
        self.counters.reneg_sent += 1;
        out.push(self.trace(
            "renegotiate",
            f.src,
            format!("配置生效，发起重协商：P{new_perm}，g{epoch}"),
        ));
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::RESULT, ErrCode::Ok as u8);
        w.put_u16(index, sub, tlv_type::INDEX, index);
        w.field_u8(tlv_type::PERM, new_perm);
        out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
        out.push(self.trace(
            "config_ok",
            f.src,
            format!("配置 {index}/{sub} 权限等级 → P{new_perm}，既有契约不随之改变"),
        ));
    }

    fn reject_command(&mut self, now: u64, f: &Frame, code: ErrCode, reason: &str, out: &mut Vec<Action>) {
        let Ok(fields) = decode_tlvs(&f.payload) else { return };
        let mut w = TlvWriter::new();
        let index = get_u16(&fields, tlv_type::INDEX).unwrap_or(0);
        let sub = fields.iter().find(|t| t.typ == tlv_type::INDEX).map_or(0, |t| t.sub);
        self.counters.cmd_rejects += 1;
        let (Some(context), Some(id)) = (CommandContext::read(&fields), command_id(&fields)) else {
            out.push(self.trace("cmd_reject", f.src, "命令编号或上下文无效"));
            return;
        };
        context.write(&mut w, id, index, sub);
        w.field_str(tlv_type::ERR_BODY, code.name());
        w.field_u8(tlv_type::RESULT, code as u8);
        w.field_u8(err_field::CODE, code as u8);
        w.field_str(err_field::REASON, reason);
        out.push(self.frame(now, ftype::ERROR, f.src, f.txn, w.finish()));
        out.push(self.trace("cmd_reject", f.src, format!("{} {}", code.name(), reason)));
    }

    /// 提供方受理 CMD：立即回 ACK（已受理），执行完成后再发 DONE（FR-039）。
    pub(super) fn on_cmd(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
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
        let (Some(cmd_id), Some(context)) = (command_id(&tlvs), CommandContext::read(&tlvs)) else {
            self.counters.cmd_rejects += 1;
            out.push(self.trace("cmd_reject", f.src, "命令编号或上下文无效"));
            return;
        };
        let exec_ms = get_u32(&tlvs, tlv_type::EXEC_MS).unwrap_or(200).max(1);
        let fail = get_u8(&tlvs, tlv_type::EXEC_FAIL).unwrap_or(0) != 0;
        let intent = get_str(&tlvs, tlv_type::INTENT).unwrap_or_default();
        let Some(cap) = self.cap(index, sub).cloned() else {
            self.reject_command(now, f, ErrCode::NoDev, "CMD 目标不存在", out);
            return;
        };
        if cap.kind != idcell_core::consts::kind::COMMAND || !cap.writable() {
            self.reject_command(now, f, ErrCode::Unsafe, "该能力点不可执行命令", out);
            return;
        }
        let binding_id = context.binding;
        let session_id = context.session;
        let valid_ms = unique(&tlvs, tlv_type::VALID_FOR, 4).and_then(|t| t.as_u32()).unwrap_or(0);
        let lease_ok = (1..=60_000).contains(&valid_ms)
            && self.command_bound(f.src, context, (index, sub))
            && self.command_owner(now, f.src, token, (index, sub));
        if !lease_ok {
            self.reject_command(now, f, ErrCode::Lease, "CMD 缺少有效 owner_token", out);
            return;
        }
        let contract = self.sessions[&f.src].contract.as_ref().unwrap();
        let width = idcell_core::encode_value(contract.dtype, contract.scale_exp, 0.0).len();
        let arg = unique(&tlvs, tlv_type::VALUE, width)
            .filter(|t| (t.idx, t.sub) == (index, sub))
            .and_then(|t| idcell_core::decode_value(contract.dtype, contract.scale_exp, &t.value));
        let Some(arg) = arg.filter(|v| v.is_finite()) else {
            self.reject_command(now, f, ErrCode::Unsafe, "命令参数与契约不符", out);
            return;
        };
        if unique(&tlvs, tlv_type::INDEX, 2).map(|t| (t.idx, t.sub)) != Some((index, sub))
            || unique(&tlvs, tlv_type::SCHEMA_REF, 2).and_then(|t| t.as_u16()) != Some(contract.schema_ref)
        {
            self.reject_command(now, f, ErrCode::Ctx, "命令点或结构引用不匹配", out);
            return;
        }
        if cap.range.0 < cap.range.1 && !(cap.range.0..=cap.range.1).contains(&arg) {
            self.reject_command(now, f, ErrCode::Range, "命令参数越界", out);
            return;
        }
        if intent.trim().is_empty() {
            self.reject_command(now, f, ErrCode::Perm, "CMD 缺少意图结构", out);
            return;
        }
        // 同一命令可以换 TXN 重试。执行期间重发 ACK，完成后只回放 DONE。
        let key = (f.src, binding_id, session_id, cmd_id);
        let pending = self.pending_cmds.iter().position(|c| {
            (c.peer, c.binding_id, c.session_id, c.command_id) == key
        });
        let completed = self.completed_cmds.get(&key);
        let original = pending.map(|i| &self.pending_cmds[i].request)
            .or_else(|| completed.map(|(request, _)| request));
        if original.is_some_and(|request| *request != f.payload) {
            self.reject_command(now, f, ErrCode::IdConflict, "同一命令编号的内容不同", out);
            return;
        }
        if let Some((_, result)) = completed {
            out.push(self.frame(now, ftype::DONE, f.src, f.txn, result.clone()));
            return;
        }
        // 不驱逐当前会话的结果，否则旧命令可能被当作新动作执行。
        self.completed_cmds.retain(|&(peer, _, session, _), _| peer != f.src || session == session_id);
        if pending.is_none() && self.completed_cmds.len() + self.pending_cmds.len() >= 32 {
            self.reject_command(now, f, ErrCode::Lease, "命令缓存已满", out);
            return;
        }
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        context.write(&mut w, cmd_id, index, sub);
        out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
        if let Some(i) = pending {
            self.pending_cmds[i].txn = f.txn;
            return;
        }
        self.counters.commands_rx += 1;
        self.pending_cmds.push(PendingCmd {
            peer: f.src,
            txn: f.txn,
            command_id: cmd_id,
            index,
            sub,
            token, arg, context, binding_id, session_id, request: f.payload.clone(),
            due_ms: now.saturating_add(u64::from(exec_ms)),
            deadline_ms: now.saturating_add(u64::from(valid_ms)),
            fail,
            reason: intent,
        });
        out.push(self.trace(
            "cmd_accept",
            f.src,
            format!("命令 {cmd_id} 已受理，预计 {exec_ms} ms 后完成"),
        ));
    }

    fn command_bound(&self, peer: Did, context: CommandContext, point: (u16, u8)) -> bool {
        self.sessions.get(&peer).filter(|s| s.stage == Stage::Active)
            .and_then(|s| s.contract.as_ref()).is_some_and(|c| {
                CommandContext::from(c) == context && (c.index, c.sub) == point
            })
    }

    fn command_owner(&self, now: u64, peer: Did, token: u32, point: (u16, u8)) -> bool {
        self.owner.as_ref().is_some_and(|o| {
            o.peer == peer && (o.index, o.sub) == point && token != 0
                && o.token == token && o.expires_ms > now
        })
    }

    pub(super) fn on_command_receipt(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else { return };
        let Some(cmd_id) = command_id(&tlvs) else { return };
        let key = (f.src, cmd_id);
        let Some(c) = self.sent_cmds.get(&key) else { return };
        let result = if f.frame_type == ftype::ERROR {
            // C 参考实现的 ERROR 用 ERR_BODY 表示错误名。
            let Some(name) = get_str(&tlvs, tlv_type::ERR_BODY) else { return };
            let Some(code) = (1..=ErrCode::State as u8).find(|v| ErrCode::from_u8(*v).name() == name)
                else { return };
            code
        } else {
            let Some(code) = unique(&tlvs, tlv_type::RESULT, 1).and_then(|t| t.as_u8()) else { return };
            code
        };
        let Some(point) = unique(&tlvs, tlv_type::INDEX, 2) else { return };
        if f.txn != c.txn || now >= c.expires_ms || (point.idx, point.sub) != c.point
            || point.as_u16() != Some(c.point.0)
            || CommandContext::read(&tlvs) != Some(c.context)
            || !self.command_bound(f.src, c.context, c.point)
            || result > ErrCode::State as u8
            || (f.frame_type != ftype::ERROR && result_code(&tlvs) as u8 != result)
        {
            return;
        }
        if f.frame_type == ftype::ACK {
            if c.acked || result != 0 { return; }
            self.sent_cmds.get_mut(&key).unwrap().acked = true;
            self.counters.cmd_acks += 1;
            out.push(self.trace("cmd_ack", f.src, format!("命令 {cmd_id} 已受理")));
            return;
        }
        let reason = get_str(&tlvs, err_field::REASON).unwrap_or_default();
        if result != 0 && reason.trim().is_empty() { return; }
        if f.frame_type == ftype::ERROR {
            if c.acked || result == 0 { return; }
            self.sent_cmds.remove(&key);
            let name = ErrCode::from_u8(result).name();
            out.push(self.trace("cmd_rejected", f.src, format!("命令 {cmd_id} 被拒 {name} {reason}")));
            return;
        }
        self.sent_cmds.remove(&key);
        self.counters.done_rx += 1;
        self.counters.done_errors += u64::from(result != 0);
        let code = ErrCode::from_u8(result);
        out.push(self.trace("cmd_done", f.src, format!("命令 {cmd_id} 完成：{} {}", code.name(), reason)));
    }

    pub(super) fn check_commands(&mut self, now: u64, out: &mut Vec<Action>) {
        let expired: Vec<_> = self.sent_cmds.iter()
            .filter(|(_, c)| now >= c.expires_ms).map(|(k, _)| *k).collect();
        for (peer, id) in expired {
            self.sent_cmds.remove(&(peer, id));
            out.push(self.trace("cmd_timeout", peer, format!("命令 {id} 未收到终态")));
        }
        for c in std::mem::take(&mut self.pending_cmds) {
            let point = (c.index, c.sub);
            if !self.command_bound(c.peer, c.context, point) {
                out.push(self.trace("cmd_cancel", c.peer, format!("命令 {} 原会话已失效", c.command_id)));
                continue;
            }
            let (code, reason) = if now >= c.deadline_ms || !self.command_owner(now, c.peer, c.token, point) {
                (ErrCode::Lease, "命令有效期或租约已失效".to_owned())
            } else if now < c.due_ms {
                self.pending_cmds.push(c);
                continue;
            } else if c.fail {
                (ErrCode::Unsafe, format!("执行失败：{}", c.reason))
            } else {
                (ErrCode::Ok, String::new())
            };
            let mut w = TlvWriter::new();
            w.put_u8(c.index, c.sub, tlv_type::RESULT, code as u8);
            c.context.write(&mut w, c.command_id, c.index, c.sub);
            if code != ErrCode::Ok {
                w.field_u8(err_field::CODE, code as u8);
                w.field_str(err_field::REASON, &reason);
            }
            let result = w.finish();
            self.completed_cmds.insert((c.peer, c.binding_id, c.session_id, c.command_id),
                (c.request, result.clone()));
            out.push(self.frame(now, ftype::DONE, c.peer, c.txn, result));
            self.counters.done_sent += 1;
            out.push(self.trace("cmd_result", c.peer, format!("命令 {} 执行结果 {}", c.command_id, code.name())));
        }
    }

    /// 提供方受理入网/配网：会话必须 active，组号合法，且 HMAC 证明匹配（SEC-025）。
    pub(super) fn on_provision(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Provider | RunMode::Both) {
            return;
        }
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            self.counters.provision_rejects += 1;
            out.push(self.trace("provision_reject", f.src, "无会话，拒绝入网".to_string()));
            return;
        };
        if sess.stage != Stage::Active {
            self.counters.provision_rejects += 1;
            self.send_error(now, f.src, ErrCode::State, "入网要求会话处于 active", out);
            return;
        }
        let session_id = sess.contract.as_ref().map(|c| c.session_id).unwrap_or(0);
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
        let ok = nonce.len() == 16
            && got.len() == 16
            && auth_proof(
                &self.key,
                &nonce[..16].try_into().unwrap(),
                session_id,
                f.src,
                self.did,
            ) == got[..16];
        if !ok {
            self.counters.provision_rejects += 1;
            self.send_error(now, f.src, ErrCode::Perm, "入网 HMAC 校验失败", out);
            return;
        }
        let gid = get_u16(&tlvs, tlv_type::GROUP_ID).unwrap_or(0);
        if gid == 0 {
            self.counters.provision_rejects += 1;
            self.send_error(now, f.src, ErrCode::Perm, "入网组号非法", out);
            return;
        }
        self.counters.provision_ok += 1;
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::RESULT, ErrCode::Ok as u8);
        w.field_u16(tlv_type::GROUP_ID, gid);
        w.field_u32(tlv_type::GROUP_EPOCH, self.group_epoch);
        out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
        out.push(self.trace(
            "provision_accept",
            f.src,
            format!("允许入网并加入组 {gid}（epoch {}）", self.group_epoch),
        ));
    }
}
