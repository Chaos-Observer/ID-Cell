//! 读取、订阅、数据发布、质量降级和历史补发。

use super::{
    Action, CLOCK_INDEX, Contract, Device, HistPoint, ReceivedValue, Role, RunMode,
    Stage, get_u16, get_u32, get_u8,
};
use idcell_core::consts::{FLAG_HISTORY, err_field, ftype, quality, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs, decode_value, encode_value};

impl Device {
    /// 未指明对端时只允许读取来源唯一的点，避免按到达顺序悄悄切换来源。
    pub fn received_from(&self, peer: Option<Did>, index: u16, sub: u8) -> Option<&ReceivedValue> {
        if let Some(peer) = peer {
            return self.recv.get(&(peer, index, sub));
        }
        let mut candidates = self.recv.iter().filter(|((_, i, s), _)| (*i, *s) == (index, sub));
        let (_, value) = candidates.next()?;
        candidates.next().is_none().then_some(value)
    }

    pub(super) fn invalidate_source(&mut self, peer: Did, point: Option<(u16, u8)>, quality: u8) {
        for (&(source, index, sub), value) in &mut self.recv {
            if source == peer && point.map_or(true, |p| p == (index, sub)) {
                value.stale = true;
                value.quality = quality;
            }
        }
    }

    pub(super) fn check_consumer_stale(&mut self, now: u64, out: &mut Vec<Action>) {
        let peers: Vec<Did> = self.sessions.keys().copied().collect();
        for peer in peers {
            let Some(s) = self.sessions.get(&peer).cloned() else {
                continue;
            };
            if s.stage != Stage::Active || !s.checks_freshness() {
                continue;
            }
            let stale_after = s
                .contract
                .as_ref()
                .map(|c| c.stale_ms)
                .filter(|v| *v > 0)
                .unwrap_or(500);
            if s.last_update_ms != 0 && now.saturating_sub(s.last_update_ms) > stale_after as u64 {
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.stale = true;
                }
                for (&(source, _, _), v) in &mut self.recv {
                    if source == peer && now.saturating_sub(v.received_ms) > stale_after as u64 {
                        v.stale = true;
                        v.quality = quality::UNCERTAIN;
                    }
                }
                self.evaluate_logic(now, None, out);
                self.counters.stale_events += 1;
                out.push(self.trace(
                    "stale",
                    peer,
                    format!("{} ms 未更新，超过 T_stale={} ms", now.saturating_sub(s.last_update_ms), stale_after),
                ));
            }
        }
    }

    /// FR-010：点位自身质量优先；自身 GOOD 但任一被依赖点降级时，本点降为 UNCERTAIN。
    pub(super) fn effective_quality(&self, index: u16, sub: u8) -> u8 {
        let own = self
            .points
            .get(&(index, sub))
            .map(|p| p.quality)
            .unwrap_or(quality::GOOD);
        if own != quality::GOOD {
            return own;
        }
        if let Some(cap) = self.cap(index, sub) {
            if cap.deps.iter().any(|d| {
                self.points
                    .get(&(*d, 0))
                    .map(|p| p.quality != quality::GOOD)
                    .unwrap_or(false)
            }) {
                return quality::UNCERTAIN;
            }
        }
        own
    }

    /// 统计「依赖失效」状态跃迁，供场景断言（FR-010）。
    pub(super) fn refresh_dep_state(&mut self) {
        let keys: Vec<(u16, u8)> = self
            .caps
            .iter()
            .filter(|c| !c.deps.is_empty())
            .map(|c| (c.index, c.sub))
            .collect();
        for k in keys {
            let own_good = self
                .points
                .get(&k)
                .map(|p| p.quality == quality::GOOD)
                .unwrap_or(false);
            let degraded = own_good && self.effective_quality(k.0, k.1) != quality::GOOD;
            if degraded {
                if self.dep_bad.insert(k) {
                    self.counters.dep_degraded += 1;
                }
            } else {
                self.dep_bad.remove(&k);
            }
        }
    }

    /// FR-042：提供方在来源降级（质量位非 GOOD）时主动发一次 STALE，
    /// 恢复 GOOD 后复位，下一次降级再发。消费方据此立即降低该点信任权重。
    pub(super) fn check_provider_stale(&mut self, now: u64, out: &mut Vec<Action>) {
        let peers: Vec<Did> = self.sessions.keys().copied().collect();
        for peer in peers {
            let Some(s) = self.sessions.get(&peer).cloned() else {
                continue;
            };
            if s.stage != Stage::Active || s.role != Role::Provider || !s.subscribed {
                continue;
            }
            let Some(c) = s.contract.clone() else {
                continue;
            };
            let q = self.effective_quality(c.index, c.sub);
            let degraded = q != quality::GOOD;
            if degraded && !s.stale_announced {
                let txn = self.next_txn();
                let mut w = TlvWriter::new();
                w.put_u16(c.index, c.sub, tlv_type::INDEX, c.index);
                w.field_u8(tlv_type::QUALITY, q);
                w.field_str(tlv_type::STALE, "来源降级，降低该点信任权重");
                out.push(self.frame(now, ftype::STALE, peer, txn, w.finish()));
                self.counters.stale_sent += 1;
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.stale_announced = true;
                }
                out.push(self.trace(
                    "stale_sent",
                    peer,
                    format!("{}/{} 质量位降级为 {}，主动发 STALE", c.index, c.sub, q),
                ));
            } else if !degraded && s.stale_announced {
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.stale_announced = false;
                }
            }
        }
    }

    /// 重连后一次最多补发多少条历史事件（FR-071）。
    pub const HISTORY_REPLAY_MAX: usize = 8;

    /// 把一条历史采样编码成带原始来源的 EVENT（FR-071）。
    /// `marked=false` 用于负例注入：携带历史元数据但缺少 history 标志，消费方必须拒绝。
    fn push_history_event(
        &mut self,
        now: u64,
        peer: Did,
        contract: &Contract,
        point: &HistPoint,
        seq: u16,
        origin: (u64, u64),
        marked: bool,
        out: &mut Vec<Action>,
    ) {
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        let raw = encode_value(contract.dtype, contract.scale_exp, point.value);
        let _ = w.raw_put(contract.index, contract.sub, tlv_type::VALUE, &raw);
        w.field_u8(tlv_type::QUALITY, point.quality);
        if let Some(cap) = self.cap(contract.index, contract.sub) {
            w.field_u8(tlv_type::PROV, cap.provenance);
        }
        w.field_u64(tlv_type::SCHEMA_ID, contract.session_id);
        let _ = w.raw_put(0, 0, tlv_type::HISTORY_SRC, &self.did.0);
        w.put_u16(0, 0, tlv_type::HISTORY_SEQ, seq);
        w.field_u64(tlv_type::HISTORY_SESSION, origin.0);
        w.field_u64(tlv_type::HISTORY_EPOCH, origin.1);
        let flags = if marked { FLAG_HISTORY } else { 0 };
        out.push(self.frame_flags(now, ftype::EVENT, peer, txn, w.finish(), flags));
    }

    /// 重连后补发断链期历史：显式 FLAG_HISTORY + 原 source/seq/会话/授权纪元（FR-071）。
    fn flush_history(&mut self, now: u64, peer: Did, out: &mut Vec<Action>) {
        let Some(sess) = self.sessions.get(&peer).cloned() else {
            return;
        };
        if !sess.resumed || sess.history_replayed {
            return;
        }
        let Some(contract) = sess.contract.clone() else {
            return;
        };
        let origin = (sess.history_origin_session, sess.history_origin_epoch);
        let points: Vec<HistPoint> = self
            .hist
            .get(&(contract.index, contract.sub))
            .map(|dq| dq.iter().rev().take(Self::HISTORY_REPLAY_MAX).rev().cloned().collect())
            .unwrap_or_default();
        let base = self.seq;
        for (i, p) in points.iter().enumerate() {
            self.push_history_event(
                now,
                peer,
                &contract,
                p,
                base.wrapping_add(i as u16),
                origin,
                true,
                out,
            );
        }
        self.counters.history_replayed += points.len() as u64;
        if let Some(s) = self.sessions.get_mut(&peer) {
            s.history_replayed = true;
        }
        if !points.is_empty() {
            out.push(self.trace(
                "history_replay",
                peer,
                format!(
                    "重连补发断链期历史 {} 条（FLAG_HISTORY，原会话 0x{:016X}）",
                    points.len(),
                    origin.0
                ),
            ));
        }
    }

    /// 负例注入：把最近一条历史采样以“未标 history”的形式补发，消费方必须拒绝（FR-071）。
    pub fn emit_unmarked_history(&mut self, now: u64, peer: Did) -> Vec<Action> {
        let mut out = Vec::new();
        let Some(sess) = self.sessions.get(&peer).cloned() else {
            return out;
        };
        let Some(contract) = sess.contract.clone() else {
            return out;
        };
        let Some(p) = self
            .hist
            .get(&(contract.index, contract.sub))
            .and_then(|dq| dq.back().cloned())
        else {
            return out;
        };
        let seq = self.seq;
        let origin = (sess.history_origin_session, sess.history_origin_epoch);
        self.push_history_event(now, peer, &contract, &p, seq, origin, false, &mut out);
        out.push(self.trace(
            "history_unmarked",
            peer,
            "注入未标 history 的历史补发（应被拒绝）".to_string(),
        ));
        out
    }

    pub(super) fn publish_due(&mut self, now: u64, out: &mut Vec<Action>) {
        if !self.awake || !self.powered {
            return;
        }
        let peers: Vec<Did> = self.sessions.keys().copied().collect();
        for peer in peers {
            let Some(s) = self.sessions.get(&peer).cloned() else {
                continue;
            };
            if s.stage != Stage::Active || !s.subscribed {
                continue;
            }
            let Some(contract) = s.contract.clone() else {
                continue;
            };
            if s.role == Role::Consumer {
                if now >= s.last_pub_ms + contract.t_pub_ms.max(1) as u64 {
                    if let Some(session) = self.sessions.get_mut(&peer) {
                        session.last_pub_ms = now;
                    }
                    out.extend(self.request_read(now, peer, contract.index, contract.sub));
                }
                continue;
            }
            if !self.publishing {
                continue;
            }
            let Some(cap) = self.cap(contract.index, contract.sub).cloned() else {
                continue;
            };
            if cap.kind == idcell_core::consts::kind::COMMAND || !cap.readable() {
                continue;
            }
            let Some(point) = self.points.get(&(contract.index, contract.sub)).cloned() else {
                continue;
            };
            let t_pub = contract.t_pub_ms.max(1) as u64;
            let gap_ok = now >= s.last_pub_ms + t_pub;
            let changed = s.last_pub_ts != Some(point.ts_ms);
            // LEVEL 由读者轮询。EDGE 和 BOTH 只在变化时发送事件。
            let due = match (cap.kind, cap.trigger) {
                (idcell_core::consts::kind::EVENT, _) => changed && gap_ok,
                (_, idcell_core::consts::trigger::EDGE) => changed && gap_ok,
                (_, idcell_core::consts::trigger::BOTH) => changed,
                _ => false,
            };
            if !due {
                // EDGE 未变化：也推进评估时标，避免下一轮 1ms 空转唤醒。
                if gap_ok {
                    if let Some(sess) = self.sessions.get_mut(&peer) {
                        sess.last_pub_ms = now;
                    }
                }
                continue;
            }
            // 发布节奏统一按 T_pub 评估；进入评估窗口后推进时标，避免被抑制时 1ms 空转。
            if gap_ok {
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.last_pub_ms = now;
                }
            }
            // 保持语义 2：按需提供，只响应 READ/QUERY，不主动发布。
            if cap.hold_semantics == 2 {
                self.counters.hold_suppressed += 1;
                continue;
            }
            // 保持语义 1：值必须稳定满一个 T_pub 才允许上报，滤掉抖动。
            if cap.hold_semantics == 1 && now.saturating_sub(point.ts_ms) < t_pub {
                self.counters.hold_suppressed += 1;
                continue;
            }
            let txn = self.next_txn();
            let mut w = TlvWriter::new();
            let raw = encode_value(contract.dtype, contract.scale_exp, point.value);
            let _ = w.raw_put(contract.index, contract.sub, tlv_type::VALUE, &raw);
            w.field_u8(
                tlv_type::QUALITY,
                self.effective_quality(contract.index, contract.sub),
            );
            w.field_u8(tlv_type::PROV, cap.provenance);
            w.field_u64(tlv_type::SCHEMA_ID, contract.session_id);
            out.push(self.frame(now, ftype::EVENT, peer, txn, w.finish()));
            if let Some(sess) = self.sessions.get_mut(&peer) {
                sess.last_pub_ms = now;
                sess.last_pub_ts = Some(point.ts_ms);
            }
        }
    }

    pub(super) fn on_read(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        if tlvs.iter().any(|t| t.typ == tlv_type::VALUE) {
            self.on_event(now, f, out);
            return;
        }
        if !matches!(self.mode, RunMode::Provider | RunMode::Both) {
            return;
        }
        let Some(t) = tlvs.iter().find(|t| t.typ == tlv_type::INDEX) else {
            return;
        };
        let (index, sub) = (t.as_u16().unwrap_or(0), t.sub);
        // FR-107/FR-108：保留时钟服务点 0xFE00 只读返回 15 B CLOCK 记录。
        if index == CLOCK_INDEX {
            if !self.time_probe {
                self.send_error(now, f.src, ErrCode::NoDev, "未声明 time-probe profile", out);
                return;
            }
            let counter = now
                .saturating_mul(1_000_000)
                .checked_div(self.clock_tick_ns as u64)
                .unwrap_or(0);
            let mut rec = Vec::with_capacity(15);
            rec.extend_from_slice(&counter.to_be_bytes());
            rec.extend_from_slice(&self.clock_tick_ns.to_be_bytes());
            rec.extend_from_slice(&self.clock_epoch.to_be_bytes());
            rec.push(quality::GOOD);
            let mut w = TlvWriter::new();
            w.put_u16(CLOCK_INDEX, 0, tlv_type::INDEX, CLOCK_INDEX);
            w.field_u8(tlv_type::RESULT, ErrCode::Ok as u8);
            let _ = w.raw_put(CLOCK_INDEX, 0, tlv_type::VALUE, &rec);
            out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
            self.counters.clock_responses += 1;
            out.push(self.trace(
                "clock_read",
                f.src,
                format!(
                    "返回 CLOCK 记录 counter={counter} tick={} ns epoch={}",
                    self.clock_tick_ns, self.clock_epoch
                ),
            ));
            return;
        }
        let Some(s) = self.sessions.get(&f.src) else { return };
        let Some(contract) = s.contract.as_ref() else { return };
        if s.stage != Stage::Active || s.role != Role::Provider
            || (contract.index, contract.sub) != (index, sub) || !self.publishing {
            return;
        }
        if self.unavailable_derived(now, (index, sub)) {
            return;
        }
        let (dtype, scale) = (contract.dtype, contract.scale_exp);
        let cap = match self.cap(index, sub) {
            Some(c) if c.kind == idcell_core::consts::kind::STATE && c.readable() => c.clone(),
            _ => {
                self.send_error(now, f.src, ErrCode::NoDev, "能力点不存在或不可读", out);
                return;
            }
        };

        // 事件驱动下没有固定 tick：读之前就地采样，保证 READ 返回当前时刻的模型值
        if self.sims.contains_key(&(index, sub)) {
            self.update_simulated_points(now);
        }
        let Some(point) = self.points.get(&(index, sub)) else {
            self.send_error(now, f.src, ErrCode::NoDev, "能力点尚无采样", out);
            return;
        };
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        let raw = encode_value(dtype, scale, point.value);
        let _ = w.raw_put(index, sub, tlv_type::VALUE, &raw);
        w.field_u8(tlv_type::QUALITY, self.effective_quality(index, sub));
        w.field_u8(tlv_type::PROV, cap.provenance);
        out.push(self.frame(now, ftype::READ, f.src, f.txn, w.finish()));
    }

    pub(super) fn on_subscribe(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let index = get_u16(&tlvs, tlv_type::INDEX).unwrap_or(0);
        let sub = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::INDEX)
            .map(|t| t.sub)
            .unwrap_or(0);
        let want = get_u32(&tlvs, tlv_type::TPUB).unwrap_or(0);
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            self.send_error(now, f.src, ErrCode::State, "未绑定即订阅", out);
            return;
        };
        if sess.stage != Stage::Active {
            self.send_error(now, f.src, ErrCode::State, "订阅要求 ACTIVE 绑定", out);
            return;
        }
        // FR-036/NFR-014：默认 load_cap=8，硬上限 64；超限拒绝新订阅，不挤掉既有订阅。
        let load = self
            .cap(index, sub)
            .map(|c| if c.load_cap == 0 { 8 } else { c.load_cap.min(64) })
            .unwrap_or(8) as usize;
        let current = self
            .sessions
            .values()
            .filter(|s| {
                s.peer != f.src
                    && s.subscribed
                    && s.stage == Stage::Active
                    && s.contract
                        .as_ref()
                        .map(|c| c.index == index && c.sub == sub)
                        .unwrap_or(false)
            })
            .count();
        if current >= load {
            self.counters.sub_rejects += 1;
            let reason = format!("订阅数已达 load_cap={load}，拒绝新订阅");
            // 带被拒项（err_field::INDEX）的请求级错误：只拒绝本次订阅，不拆既有会话。
            let txn = self.next_txn();
            let mut w = TlvWriter::new();
            w.field_u8(err_field::CODE, ErrCode::Range as u8);
            w.field_u16(err_field::INDEX, index);
            w.field_str(err_field::REASON, &reason);
            w.field_u8(err_field::RETRY, 0);
            out.push(self.frame(now, ftype::ERROR, f.src, txn, w.finish()));
            out.push(self.trace("subscribe_reject", f.src, reason));
            return;
        }
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.subscribed = true;
            if let Some(c) = s.contract.as_mut() {
                if want > 0 {
                    c.t_pub_ms = c.t_pub_ms.max(want);
                }
            }
            s.last_pub_ms = 0;
            s.last_pub_ts = None;
        }
        // FR-071：重连后的历史补发在订阅恢复后立即进行，先于实时发布。
        self.flush_history(now, f.src, out);
        let t_pub = self
            .sessions
            .get(&f.src)
            .and_then(|s| s.contract.as_ref())
            .map(|c| c.t_pub_ms)
            .unwrap_or(0);
        let mut w = TlvWriter::new();
        w.put_u8(index, sub, tlv_type::RESULT, ErrCode::Ok as u8);
        w.field_u32(tlv_type::TPUB, t_pub);
        out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
    }

    pub(super) fn on_event(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let Some(value_tlv) = tlvs.iter().find(|t| t.typ == tlv_type::VALUE) else {
            return;
        };
        let q = super::received_quality(&tlvs);
        let prov = get_u8(&tlvs, tlv_type::PROV).unwrap_or(0);
        let (index, sub) = (value_tlv.idx, value_tlv.sub);
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            return;
        };
        let Some(contract) = sess.contract.clone() else {
            return;
        };
        if sess.stage != Stage::Active || sess.role != Role::Consumer
            || (index, sub) != (contract.index, contract.sub) {
            return;
        }
        let Some(value) = decode_value(contract.dtype, contract.scale_exp, &value_tlv.value) else {
            return;
        };
        // FR-071：历史补发必须显式带 history 标志 + 原 source/seq/会话/授权纪元；
        // 未标 history 却携带历史元数据的“伪装补发”一律拒绝。
        let is_history = f.flags & FLAG_HISTORY != 0;
        let has_meta = tlvs.iter().any(|t| {
            matches!(
                t.typ,
                tlv_type::HISTORY_SRC
                    | tlv_type::HISTORY_SEQ
                    | tlv_type::HISTORY_SESSION
                    | tlv_type::HISTORY_EPOCH
            )
        });
        if has_meta && !is_history {
            self.counters.history_rejects += 1;
            out.push(self.trace(
                "history_reject",
                f.src,
                "补发事件缺少 history 标志 → 拒绝".to_string(),
            ));
            return;
        }
        if is_history {
            let src_ok = tlvs
                .iter()
                .any(|t| t.typ == tlv_type::HISTORY_SRC && t.value.as_slice() == f.src.0.as_slice());
            let seq_ok = tlvs.iter().any(|t| t.typ == tlv_type::HISTORY_SEQ);
            let sess_ok = tlvs.iter().any(|t| t.typ == tlv_type::HISTORY_SESSION);
            let epoch_ok = tlvs.iter().any(|t| t.typ == tlv_type::HISTORY_EPOCH);
            if !(src_ok && seq_ok && sess_ok && epoch_ok) {
                self.counters.history_rejects += 1;
                out.push(self.trace(
                    "history_reject",
                    f.src,
                    "历史补发缺少原 source/seq/会话/纪元 → 拒绝".to_string(),
                ));
                return;
            }
            // 历史事件只进入历史消费路径：不更新实时值、不触发控制逻辑（FR-071）。
            if self.hist_cap > 0 {
                let cap = self.hist_cap as usize;
                let dq = self.hist.entry((index, sub)).or_default();
                if dq.len() >= cap {
                    dq.pop_front();
                }
                dq.push_back(HistPoint {
                    t_ms: now,
                    value,
                    quality: q,
                });
            }
            self.counters.history_rx += 1;
            if let Some(s) = self.sessions.get_mut(&f.src) {
                s.last_rx_ms = now;
            }
            return;
        }
        self.recv.insert(
            (f.src, index, sub),
            ReceivedValue {
                value,
                quality: q,
                prov,
                received_ms: now,
                stale: false,
            },
        );
        if f.frame_type == ftype::READ {
            self.counters.reads_rx += 1;
        } else {
            self.counters.events_rx += 1;
        }
        if let Some(s) = self.sessions.get_mut(&f.src) {
            s.last_update_ms = now;
            s.last_rx_ms = now;
            s.stale = false;
            s.error = None;
        }
        self.evaluate_logic(now, Some(f.src), out);
    }

    pub(super) fn on_stale(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let _ = now;
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let key = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::INDEX)
            .map(|t| (t.as_u16().unwrap_or(0), t.sub));
        let q = get_u8(&tlvs, tlv_type::QUALITY).unwrap_or(quality::UNCERTAIN);
        self.invalidate_source(f.src, key, q);
        self.evaluate_logic(now, None, out);
        self.counters.stale_events += 1;
        out.push(self.trace(
            "stale_notice",
            f.src,
            match key {
                Some((i, s)) => format!("对端声明 {i}/{s} 来源降级，降低该点信任权重"),
                None => "对端声明来源降级，降低该点信任权重".to_string(),
            },
        ));
    }

    pub fn request_read(&mut self, now: u64, peer: Did, index: u16, sub: u8) -> Vec<Action> {
        let mut w = TlvWriter::new();
        w.put_u16(index, sub, tlv_type::INDEX, index);
        let txn = self.next_txn();
        vec![self.frame(now, ftype::READ, peer, txn, w.finish())]
    }

    /// 发起单跳时钟测量：复用 READ 读取 0xFE00，记录发起时刻 t0（FR-109）。
    pub fn request_clock_probe(&mut self, now: u64, peer: Did) -> Vec<Action> {
        if let Some(s) = self.sessions.get_mut(&peer) {
            s.clock_t0_ms = now;
        }
        self.counters.clock_probes += 1;
        let mut w = TlvWriter::new();
        w.put_u16(CLOCK_INDEX, 0, tlv_type::INDEX, CLOCK_INDEX);
        let txn = self.next_txn();
        vec![self.frame(now, ftype::READ, peer, txn, w.finish())]
    }

    /// 运行中退订某个点（仅通知提供方停止推送，不影响绑定）。
    pub fn request_unsubscribe(&mut self, now: u64, peer: Did, index: u16, sub: u8) -> Vec<Action> {
        let mut w = TlvWriter::new();
        w.put_u16(index, sub, tlv_type::INDEX, index);
        let txn = self.next_txn();
        if let Some(s) = self.sessions.get_mut(&peer) {
            if s.contract.as_ref().map(|c| (c.index, c.sub)) == Some((index, sub)) {
                s.subscribed = false;
            }
        }
        vec![
            self.frame(now, ftype::UNSUB, peer, txn, w.finish()),
            self.trace("unsubscribe", peer, format!("退订 {index}/{sub}")),
        ]
    }
}
