//! 会话重试、心跳、失联和错误处理。

use super::{
    Action, DEFAULT_TTL_MS, Device, HEARTBEAT_MS, LINK_TIMEOUT_MS, Role, Session, Stage, get_u32,
    get_u64, get_u8,
};
use idcell_core::consts::{err_field, ftype, offline_reason, quality, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs};

impl Device {
    pub(super) fn check_retries(&mut self, now: u64, out: &mut Vec<Action>) {
        let peers: Vec<Did> = self.sessions.keys().copied().collect();
        for peer in peers {
            let Some(s) = self.sessions.get(&peer).cloned() else {
                continue;
            };
            if s.stage != Stage::Matched
                && s.stage != Stage::Negotiating
                && s.stage != Stage::Authenticating
                && s.stage != Stage::Binding
                && s.stage != Stage::BindingPrepared
            {
                continue;
            }
            if s.next_retry_ms == 0 || now < s.next_retry_ms {
                continue;
            }
            if s.retries >= 3 {
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.stage = Stage::Failed;
                    sess.error = Some(ErrCode::Unavailable);
                }
                self.counters.binds_fail += 1;
                self.counters.retries += 1;
                out.push(self.trace(
                    "timeout",
                    peer,
                    format!("阶段 {} 超时，重试耗尽 → E_UNAVAILABLE", s.stage.name()),
                ));
                continue;
            }
            self.counters.retries += 1;
            if let Some(sess) = self.sessions.get_mut(&peer) {
                sess.retries += 1;
                sess.next_retry_ms = now + 600;
            }
            out.push(self.trace(
                "retry",
                peer,
                format!("阶段 {} 超时，第 {} 次重试", s.stage.name(), s.retries + 1),
            ));
            // 简化重试：重新从 MATCH 开始，避免在中间态复制半成品契约。
            if s.role == Role::Consumer {
                if let (Some(req), Some(target)) = (s.requirement.clone(), s.target) {
                    out.push(self.match_request(now, peer, target.0, target.1, &req));
                }
            }
        }
    }

    pub(super) fn check_heartbeats(&mut self, now: u64, out: &mut Vec<Action>) {
        let peers: Vec<Did> = self.sessions.keys().copied().collect();
        for peer in peers {
            let Some(s) = self.sessions.get(&peer).cloned() else {
                continue;
            };
            if s.stage == Stage::Active {
                if now.saturating_sub(s.last_rx_ms) > LINK_TIMEOUT_MS {
                    self.counters.session_timeouts += 1;
                    self.mark_session_lost(peer, now, &s, out);
                    out.push(self.trace(
                        "offline",
                        peer,
                        format!("{} ms 未收到对端帧，绑定失效", now.saturating_sub(s.last_rx_ms)),
                    ));
                    continue;
                }
                if now.saturating_sub(s.last_hb_ms) >= HEARTBEAT_MS {
                    let txn = self.next_txn();
                    let mut w = TlvWriter::new();
                    w.field_u32(tlv_type::TTL, s.contract.as_ref().map(|c| c.ttl_ms).unwrap_or(DEFAULT_TTL_MS));
                    w.field_u32(tlv_type::OWNER, s.owner_token);
                    w.field_u64(tlv_type::SESSION_ID, s.contract.as_ref().map(|c| c.session_id).unwrap_or(0));
                    w.field_u8(tlv_type::CHECKIN, 1);
                    out.push(self.frame(now, ftype::HEARTBEAT, peer, txn, w.finish()));
                    if let Some(sess) = self.sessions.get_mut(&peer) {
                        sess.last_hb_ms = now;
                    }
                }
            }
        }
    }

    fn mark_session_lost(&mut self, peer: Did, now: u64, s: &Session, out: &mut Vec<Action>) {
        if s.role == Role::Consumer {
            self.invalidate_source(peer, None, quality::BAD);
            self.evaluate_logic(now, None, out);
            self.discovery_started = false;
            self.discover_attempt = 0;
            self.last_discover_ms = now;
        } else {
            self.release_output(now, peer, "会话丢失", out);
        }
        if let Some(sess) = self.sessions.get_mut(&peer) {
            sess.stage = Stage::Closed;
            sess.error = Some(ErrCode::Unavailable);
        }
    }

    pub(super) fn on_heartbeat(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let token = get_u32(&tlvs, tlv_type::OWNER).unwrap_or(0);
        let ttl = get_u32(&tlvs, tlv_type::TTL).unwrap_or(DEFAULT_TTL_MS);
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.last_rx_ms = now;
            // 注意：last_hb_ms 只表示“本端上次发送心跳”，不能被收到的对端心跳重置，
            // 否则双方互相刷新会让谁都不再发心跳（死锁式静默）。
        }
        if let Some(owner) = self.owner.as_mut() {
            if owner.peer == f.src && owner.token == token && token != 0 {
                owner.expires_ms = now + ttl.max(1000) as u64;
            }
        }
        let _ = out;
    }

    pub(super) fn on_offline(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let tlvs = decode_tlvs(&f.payload).unwrap_or_default();
        let code = get_u8(&tlvs, tlv_type::OFFLINE_REASON).unwrap_or(offline_reason::LINK_DOWN);
        // NFR-042：原因码必须落在可枚举集合内；越界值单独归入 unknown 桶，便于诊断。
        let bucket = if offline_reason::is_valid(code) {
            code as usize
        } else {
            offline_reason::COUNT
        };
        if bucket < self.counters.offline_reason_counts.len() {
            self.counters.offline_reason_counts[bucket] += 1;
        }
        let last_ok = get_u64(&tlvs, tlv_type::LAST_OK_MS)
            .or_else(|| self.sessions.get(&f.src).map(|s| s.last_rx_ms))
            .unwrap_or(now);
        self.last_offline_reason = Some(code);
        self.last_offline_ok_ms = last_ok;
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.stage = Stage::Closed;
            s.error = Some(ErrCode::Unavailable);
        }
        self.invalidate_source(f.src, None, quality::BAD);
        self.evaluate_logic(now, None, out);
        self.release_output(now, f.src, "控制端离线", out);
        // 主动离网同样是一次来源降级，计入 stale_events。
        self.counters.stale_events += 1;
        out.push(self.trace(
            "offline",
            f.src,
            format!(
                "对端声明离线：原因 {}（{}），最后成功交互 {} ms",
                offline_reason::name(code),
                code,
                last_ok
            ),
        ));
    }

    pub(super) fn on_error(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        if tlvs.iter().any(|t| t.typ == tlv_type::COMMAND_ID) {
            self.on_command_receipt(now, f, out);
            return;
        }
        let code = tlvs
            .iter()
            .find(|t| t.typ == err_field::CODE)
            .and_then(|t| t.as_u8())
            .map(ErrCode::from_u8)
            .unwrap_or(ErrCode::State);
        let reason = tlvs
            .iter()
            .find(|t| t.typ == err_field::REASON)
            .and_then(|t| t.as_str())
            .unwrap_or("")
            .to_string();
        // 请求级错误（错误体带被拒项）只影响本次操作，不拆会话；
        // 例如 CONFIG 因 E_PERM 被拒后，既有绑定契约仍应继续有效（FR-065）。
        if tlvs.iter().any(|t| t.typ == err_field::INDEX) {
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.error = Some(code);
            }
            out.push(self.trace(
                "error_rejected",
                f.src,
                format!("请求被拒（{}）：{}", code.name(), reason),
            ));
            return;
        }
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.error = Some(code);
            s.stage = Stage::Failed;
        }
        out.push(self.trace("error", f.src, format!("{}：{}", code.name(), reason)));
        let _ = now;
    }

    pub(super) fn fail_session(&mut self, peer: Did, code: ErrCode, out: &mut Vec<Action>) {
        let mut role = Role::Consumer;
        if let Some(s) = self.sessions.get_mut(&peer) {
            s.stage = Stage::Failed;
            s.error = Some(code);
            role = s.role;
        }
        if role == Role::Consumer {
            self.counters.binds_fail += 1;
        }
        out.push(self.trace("failed", peer, format!("绑定失败：{}", code.name())));
    }

    /// 有序离网：向所有活跃对端主动发 OFFLINE（FR-046），
    /// 让消费侧立即按契约进入失效态，而不是等心跳超时。
    /// NFR-042：OFFLINE 必须携带可枚举原因码与最后一次成功交互时刻。
    pub fn go_offline(&mut self, now: u64, reason_code: u8, reason_text: &str) -> Vec<Action> {
        let mut out = Vec::new();
        let peers: Vec<Did> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.stage == Stage::Active)
            .map(|(p, _)| *p)
            .collect();
        for peer in peers {
            let last_ok = self
                .sessions
                .get(&peer)
                .map(|s| s.last_rx_ms)
                .unwrap_or(now);
            let txn = self.next_txn();
            let mut w = TlvWriter::new();
            w.field_u8(tlv_type::OFFLINE_REASON, reason_code);
            w.field_u64(tlv_type::LAST_OK_MS, last_ok);
            w.field_str(err_field::REASON, reason_text);
            out.push(self.frame(now, ftype::OFFLINE, peer, txn, w.finish()));
            self.counters.offline_sent += 1;
            out.push(self.trace(
                "offline_sent",
                peer,
                format!(
                    "主动声明离线：{}（{}），最后成功交互 {} ms",
                    offline_reason::name(reason_code),
                    reason_text,
                    last_ok
                ),
            ));
        }
        out
    }
}
