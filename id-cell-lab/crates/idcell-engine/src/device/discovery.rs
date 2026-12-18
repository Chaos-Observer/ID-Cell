//! 发现退避、公共描述缓存和分片重组。

use super::{
    Action, DESC_FRAG_BYTES, DESC_FRAG_TIMEOUT_MS, DESC_MAX_BYTES, DESC_MAX_CAPS, DescCache,
    Device, FragBuffer, Role, RunMode, Session, Stage, get_u32, get_u64, get_u8,
};
use idcell_core::consts::{DISCOVER_PROBE, ROLE_CAPABILITY, ROLE_REQUIREMENT, ftype, tlv_type};
use idcell_core::desc::constraint_misses;
use idcell_core::{Capability, Did, ErrCode, Frame, TlvWriter, crc16, decode_tlvs};

impl Device {
    /// 尚有需求没有对应的活跃消费会话时继续发现：
    /// 只有一条需求命中就停止宣告，会让「一半需求已满足」的设备永远找不到另一半（FR-096）。
    pub(super) fn has_unmet_requirement(&self) -> bool {
        let active = self
            .sessions
            .values()
            .filter(|s| {
                s.role == Role::Consumer && s.stage != Stage::Failed && s.stage != Stage::Closed
            })
            .count();
        active < self.reqs.len() || self.rules.iter().any(|rule| {
            rule.source_peers.iter().any(|peer| {
                !self.sessions.get(peer).is_some_and(|s| {
                    s.role == Role::Consumer && !matches!(s.stage, Stage::Failed | Stage::Closed)
                })
            })
        })
    }

    /// FR-096：截断指数退避 1s→2s→4s→8s，叠加 0–250 ms 抖动，上界 8.25 s。
    pub(super) fn discover_interval(&self) -> u64 {
        if self.discover_attempt == 0 {
            return 0;
        }
        let base = (1_000u64 << self.discover_attempt.saturating_sub(1).min(3)).min(8_000);
        let jitter = (self.did.to_u64().wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ (self.discover_attempt as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9))
            % 251;
        base + jitter
    }

    pub(super) fn maybe_discover(&mut self, now: u64, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Consumer | RunMode::Both) || self.reqs.is_empty() {
            return;
        }
        if now < self.start_ms {
            return;
        }
        if !self.has_unmet_requirement() {
            self.discover_attempt = 0;
            return;
        }
        if !self.discovery_started {
            // FR-096：首次宣告前先等一段由 DID 派生的随机抖动，避免同时上线撞车。
            if now < self.start_ms + self.discover_jitter_ms {
                return;
            }
        } else if now < self.last_discover_ms + self.discover_interval() {
            return;
        }
        self.discovery_started = true;
        self.discover_attempt = self.discover_attempt.saturating_add(1);
        self.counters.discover_backoff_max_ms = self
            .counters
            .discover_backoff_max_ms
            .max(self.discover_interval());
        if self.discover_attempt > 1 {
            self.counters.discover_retries += 1;
        }
        self.last_discover_ms = now;
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::MESSAGE, DISCOVER_PROBE);
        w.field_u8(tlv_type::ROLE, ROLE_REQUIREMENT);
        w.field_u32(tlv_type::QUERY_ID, txn as u32);
        w.field_u32(tlv_type::HOP_LIMIT, 4);
        // 断链重连：向曾经绑定的提供者定向探询，并携带旧 binding_id/desc_version，
        // 让双方复用公共描述缓存、跳过重复拉取（FR-028）。旧 session_id 只作校验。
        // 仍有候选从未建立会话时，不能让旧设备的定向重连占用所有发现机会。
        // 在原退避节奏内交替定向重连与广播，旧设备永久离线时也能发现替代者。
        let needs_broadcast = self.discover_attempt % 2 == 0 || self.rules.iter().any(|rule| {
            rule.source_peers.iter().any(|peer| !self.sessions.contains_key(peer))
        });
        let resume = self.sessions.iter().find_map(|(peer, s)| {
            if needs_broadcast { return None; }
            if s.role != Role::Consumer
                || !matches!(s.stage, Stage::Closed | Stage::Failed)
            {
                return None;
            }
            let c = s.contract.as_ref()?;
            if c.binding_id == 0 || c.session_id == 0 {
                return None;
            }
            let cache = self.desc_cache.get(peer)?;
            if self.cap(c.index, c.sub).is_none()
                && !cache.caps.iter().any(|x| x.index == c.index && x.sub == c.sub)
            {
                return None;
            }
            Some((*peer, c.binding_id, c.session_id, cache.desc_version, cache.desc_crc))
        });
        if let Some((peer, binding_id, session_id, ver, crc)) = resume {
            w.field_u32(tlv_type::OLD_BINDING, binding_id);
            w.field_u64(tlv_type::OLD_SESSION, session_id);
            w.field_u32(tlv_type::DESC_VER, ver);
            w.field_u32(tlv_type::DESC_CRC, crc);
            out.push(self.frame(now, ftype::DISCOVER, peer, txn, w.finish()));
            out.push(self.trace(
                "discover_resume",
                peer,
                format!("携带旧绑定 0x{binding_id:08X}/desc v{ver} 定向重连，请求复用描述缓存"),
            ));
            return;
        }
        out.push(self.frame(now, ftype::DISCOVER, Did::broadcast(), txn, w.finish()));
        out.push(self.trace("discover", Did::broadcast(), "发送 DISCOVER（广播）"));
    }

    pub(super) fn on_discover(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Provider | RunMode::Both) || self.caps.is_empty() {
            return;
        }
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => {
                out.push(self.trace("tlv_error", f.src, "DISCOVER 载荷 TLV 截断"));
                return;
            }
        };
        let role = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::ROLE)
            .and_then(|t| t.as_u8())
            .unwrap_or(ROLE_REQUIREMENT);
        if role != ROLE_REQUIREMENT {
            return;
        }
        // 重复发现请求：同一来源同一 txn 在 1s 内只回一次。
        if let Some((last_txn, last_ms)) = self.discover_seen.get(&f.src) {
            if *last_txn == f.txn && now.saturating_sub(*last_ms) < 1000 {
                return;
            }
        }
        self.discover_seen.insert(f.src, (f.txn, now));

        let txn = self.next_txn();
        // 重连复用：旧 binding_id + 旧 session_id + 相同 desc_version 才允许跳过描述拉取。
        let old_binding = get_u32(&tlvs, tlv_type::OLD_BINDING);
        let old_session = get_u64(&tlvs, tlv_type::OLD_SESSION);
        let want_ver = get_u32(&tlvs, tlv_type::DESC_VER);
        let resume = match (old_binding, old_session, want_ver) {
            (Some(bid), Some(sid), Some(ver)) => {
                ver == self.desc_version
                    && self.bindings.iter().any(|((peer, _, _), b)| {
                        *peer == f.src && b.binding_id == bid && b.session_id == sid
                    })
            }
            _ => false,
        };
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::ROLE, ROLE_CAPABILITY);
        w.field_u32(tlv_type::DESC_VER, self.desc_version);
        w.field_u32(tlv_type::DESC_CRC, self.desc_crc);
        w.field_str(tlv_type::SUMMARY, &self.name);
        if resume {
            // 公共视图未变：不重复发送 CAP_DESC，消费者直接复用缓存。
            w.field_u8(tlv_type::RESUMED, 1);
        } else {
            // FR-008：公共视图超过单帧容量时必须分片，并携带片号/总片数与整体校验；
            // SEC-044：超过 8 KB / 256 点上限时必须明确报错，不得截断后继续。
            let mut stream = TlvWriter::new();
            for cap in &self.caps {
                let _ = stream.raw_put(cap.index, cap.sub, tlv_type::CAP_DESC, &cap.encode_public());
            }
            let desc_bytes = stream.finish();
            if desc_bytes.len() > DESC_MAX_BYTES || self.caps.len() > DESC_MAX_CAPS {
                self.counters.desc_oversize += 1;
                out.push(self.trace(
                    "desc_oversize",
                    f.src,
                    format!(
                        "公共描述 {} B / {} 点，超过 8 KB / 256 点上限，拒绝提供不完整视图",
                        desc_bytes.len(),
                        self.caps.len()
                    ),
                ));
                self.send_error(
                    now,
                    f.src,
                    ErrCode::NoDev,
                    "描述符超过上限，拒绝提供不完整视图",
                    out,
                );
                return;
            }
            if desc_bytes.len() <= DESC_FRAG_BYTES {
                // 单帧可容纳：沿用逐能力点 TLV 视图。
                for cap in &self.caps {
                    let _ = w.raw_put(cap.index, cap.sub, tlv_type::CAP_DESC, &cap.encode_public());
                }
            } else {
                let chunks: Vec<&[u8]> = desc_bytes.chunks(DESC_FRAG_BYTES).collect();
                let total = chunks.len();
                for (i, chunk) in chunks.iter().enumerate() {
                    let mut fw = TlvWriter::new();
                    fw.field_u8(tlv_type::ROLE, ROLE_CAPABILITY);
                    fw.field_u32(tlv_type::DESC_VER, self.desc_version);
                    fw.field_u32(tlv_type::DESC_CRC, self.desc_crc);
                    fw.field_str(tlv_type::SUMMARY, &self.name);
                    fw.field_u8(tlv_type::DESC_FRAG_IDX, i as u8);
                    fw.field_u8(tlv_type::DESC_FRAG_TOTAL, total as u8);
                    let _ = fw.raw_put(0, 0, tlv_type::CAP_DESC, chunk);
                    out.push(self.frame(now, ftype::HELLO, f.src, txn, fw.finish()));
                }
                self.counters.desc_frag_tx += total as u64;
                out.push(self.trace(
                    "hello_frag",
                    f.src,
                    format!(
                        "公共描述 {} B 超过单帧容量，按 {} 片下发（整体 CRC 0x{:08X}）",
                        desc_bytes.len(),
                        total,
                        self.desc_crc
                    ),
                ));
                return;
            }
        }
        out.push(self.frame(now, ftype::HELLO, f.src, txn, w.finish()));
        out.push(self.trace(
            "hello",
            f.src,
            if resume {
                format!("响应重连探询，命中描述缓存 v{}（desc_crc=0x{:08X}）", self.desc_version, self.desc_crc)
            } else {
                format!("回应 DISCOVER，公布 {} 个能力点", self.caps.len())
            },
        ));
    }

    /// 收集描述符分片并按整体摘要校验（FR-008/SEC-026）。
    /// 返回 `None` 表示尚未取全或校验失败——两种情况下都禁止进入 MATCH。
    #[allow(clippy::too_many_arguments)]
    fn accept_desc_fragment(
        &mut self,
        tlvs: &[idcell_core::Tlv],
        peer: Did,
        total: usize,
        desc_ver: u32,
        desc_crc: u32,
        now: u64,
        out: &mut Vec<Action>,
    ) -> Option<Vec<Capability>> {
        let idx = get_u8(tlvs, tlv_type::DESC_FRAG_IDX).unwrap_or(0) as usize;
        let Some(chunk) = tlvs.iter().find(|t| t.typ == tlv_type::CAP_DESC) else {
            self.counters.desc_crc_errors += 1;
            out.push(self.trace("desc_frag_invalid", peer, "分片缺少 CAP_DESC 载荷".to_string()));
            return None;
        };
        // SEC-044：分片数与总字节都必须有上限，避免分片风暴或无限缓冲。
        if total == 0 || total > DESC_MAX_CAPS || idx >= total {
            self.counters.desc_crc_errors += 1;
            out.push(self.trace(
                "desc_frag_invalid",
                peer,
                format!("分片序号非法：{idx}/{total}"),
            ));
            return None;
        }
        if total.saturating_mul(DESC_FRAG_BYTES) > DESC_MAX_BYTES + DESC_FRAG_BYTES {
            self.counters.desc_oversize += 1;
            out.push(self.trace(
                "desc_oversize",
                peer,
                format!("分片总量超过 8 KB 上限（{total} 片），拒绝重组"),
            ));
            return None;
        }
        let need_new = match self.desc_frag.get(&peer) {
            Some(b) => b.desc_version != desc_ver || b.desc_crc != desc_crc || b.total != total,
            None => true,
        };
        if need_new {
            self.desc_frag.insert(
                peer,
                FragBuffer {
                    desc_version: desc_ver,
                    desc_crc,
                    total,
                    chunks: vec![None; total],
                    deadline_ms: now + DESC_FRAG_TIMEOUT_MS,
                },
            );
        }
        let (complete, got) = {
            let Some(buf) = self.desc_frag.get_mut(&peer) else {
                return None;
            };
            buf.deadline_ms = now + DESC_FRAG_TIMEOUT_MS;
            buf.chunks[idx] = Some(chunk.value.clone());
            let got = buf.chunks.iter().filter(|c| c.is_some()).count();
            (got == total, got)
        };
        self.counters.desc_frag_rx += 1;
        if !complete {
            out.push(self.trace(
                "desc_frag_wait",
                peer,
                format!("描述符分片 {got}/{total}，等待剩余分片"),
            ));
            return None;
        }
        let Some(buf) = self.desc_frag.remove(&peer) else {
            return None;
        };
        let mut stream = Vec::new();
        for c in &buf.chunks {
            if let Some(v) = c {
                stream.extend_from_slice(v);
            }
        }
        let Ok(items) = decode_tlvs(&stream) else {
            self.counters.desc_crc_errors += 1;
            out.push(self.trace("desc_crc_error", peer, "分片重组后 TLV 流不可解析".to_string()));
            return None;
        };
        let caps: Vec<Capability> = items
            .iter()
            .filter(|t| t.typ == tlv_type::CAP_DESC)
            .filter_map(|t| {
                Capability::decode(&t.value).ok().map(|mut c| {
                    c.index = t.idx;
                    c.sub = t.sub;
                    c
                })
            })
            .collect();
        let (ver, crc) = descriptor_digest(&caps);
        if ver != buf.desc_version || crc != buf.desc_crc {
            // SEC-026：整体校验失败必须丢弃全部分片，且不得缓存、不得 MATCH。
            self.counters.desc_crc_errors += 1;
            out.push(self.trace(
                "desc_crc_error",
                peer,
                format!(
                    "描述符整体校验失败：算出 0x{crc:08X}，声明 0x{:08X}，已丢弃 {} 片",
                    buf.desc_crc, buf.total
                ),
            ));
            return None;
        }
        self.counters.desc_reassemble_ok += 1;
        out.push(self.trace(
            "desc_reassembled",
            peer,
            format!("描述符 {} 片已重组，{} B / {} 点，整体 CRC 通过", buf.total, stream.len(), caps.len()),
        ));
        Some(caps)
    }

    /// 分片等待超时：丢弃未取全的视图并计数（禁止 MATCH）。
    pub(super) fn check_desc_frag(&mut self, now: u64, out: &mut Vec<Action>) {
        if self.desc_frag.is_empty() {
            return;
        }
        let expired: Vec<Did> = self
            .desc_frag
            .iter()
            .filter(|(_, b)| now >= b.deadline_ms)
            .map(|(d, _)| *d)
            .collect();
        for d in expired {
            if let Some(b) = self.desc_frag.remove(&d) {
                let got = b.chunks.iter().filter(|c| c.is_some()).count();
                self.counters.desc_crc_errors += 1;
                out.push(self.trace(
                    "desc_frag_timeout",
                    d,
                    format!("描述符仅收到 {got}/{} 片，超时丢弃，禁止 MATCH", b.total),
                ));
            }
        }
    }

    pub(super) fn on_hello(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Consumer | RunMode::Both) || self.reqs.is_empty() {
            return;
        }
        let tlvs = match decode_tlvs(&f.payload) {
            Ok(t) => t,
            Err(_) => return,
        };
        let resumed = get_u8(&tlvs, tlv_type::RESUMED) == Some(1);
        let desc_ver = get_u32(&tlvs, tlv_type::DESC_VER);
        let desc_crc = get_u32(&tlvs, tlv_type::DESC_CRC);
        // FR-006：公共视图必须带版本与完整性摘要，否则不得进入 MATCH。
        let (Some(desc_ver), Some(desc_crc)) = (desc_ver, desc_crc) else {
            out.push(self.trace(
                "desc_incomplete",
                f.src,
                "HELLO 缺少 DESC_VER/DESC_CRC，禁止 MATCH".to_string(),
            ));
            return;
        };
        let caps: Vec<Capability> = if resumed {
            let Some(cache) = self.desc_cache.get(&f.src).cloned() else {
                out.push(self.trace("desc_cache_miss", f.src, "对方声称命中缓存但本端无缓存".to_string()));
                return;
            };
            if cache.desc_version != desc_ver || cache.desc_crc != desc_crc {
                out.push(self.trace(
                    "desc_mismatch",
                    f.src,
                    format!("描述缓存不一致：本地 v{} 0x{:08X}，对方 v{} 0x{:08X}", cache.desc_version, cache.desc_crc, desc_ver, desc_crc),
                ));
                return;
            }
            cache.caps
        } else {
            let caps: Vec<Capability> = if let Some(total) = get_u8(&tlvs, tlv_type::DESC_FRAG_TOTAL) {
                // FR-008：分片视图。未取全或整体校验失败时禁止进入 MATCH。
                match self.accept_desc_fragment(&tlvs, f.src, total as usize, desc_ver, desc_crc, now, out) {
                    Some(caps) => caps,
                    None => return,
                }
            } else {
                tlvs.iter()
                    .filter(|t| t.typ == tlv_type::CAP_DESC)
                    .filter_map(|t| {
                        Capability::decode(&t.value).ok().map(|mut c| {
                            // 点标识在 TLV 头里，不在描述符体内——必须回填，否则所有点都退化成默认索引。
                            c.index = t.idx;
                            c.sub = t.sub;
                            c
                        })
                    })
                    .collect()
            };
            if caps.is_empty() {
                return;
            }
            let (ver, crc) = descriptor_digest(&caps);
            if ver != desc_ver || crc != desc_crc {
                out.push(self.trace(
                    "desc_mismatch",
                    f.src,
                    format!("公共描述视图校验失败：算出 0x{crc:08X}，声明 0x{desc_crc:08X}"),
                ));
                return;
            }
            self.desc_cache.insert(
                f.src,
                DescCache {
                    desc_version: ver,
                    desc_crc: crc,
                    caps: caps.clone(),
                },
            );
            caps
        };
        let mut candidates = Vec::new();
        // 限制单次 HELLO 的拒绝日志量，所有点仍参与初筛。权限由提供方复核。
        const REJECTION_LIMIT: usize = 8;
        let mut rejected = 0;
        for (slot, req) in self.reqs.iter().enumerate() {
            for cap in &caps {
                let actual = self.source_objects.get(&(f.src, cap.index, cap.sub));
                let wrong_object = self.required_objects.get(&slot).filter(|o| Some(*o) != actual);
                let misses = constraint_misses(req, cap, false);
                if wrong_object.is_none() && misses.is_empty() {
                    candidates.push((slot, cap.clone()));
                    continue;
                }
                rejected += 1;
                if rejected > REJECTION_LIMIT {
                    continue;
                }
                let mut reasons = Vec::new();
                if let Some(expected) = wrong_object {
                    let current = actual.map(|s| s.as_str()).unwrap_or("本地清单无匹配记录");
                    reasons.push(format!("measured_object 当前 {current}，要求 {expected}"));
                }
                for miss in misses {
                    let current = if miss.current.is_empty() { "未声明" } else { &miss.current };
                    reasons.push(format!("{} 当前 {}，要求 {}", miss.field, current, miss.required));
                }
                out.push(self.trace("match_rejected", f.src, format!(
                    "需求 {slot} 排除 {}/{}，{}", cap.index, cap.sub, reasons.join("；")
                )));
            }
        }
        if rejected > REJECTION_LIMIT {
            out.push(self.trace("match_rejected_more", f.src, format!(
                "另有 {} 组需求与能力点未通过初筛", rejected - REJECTION_LIMIT
            )));
        }
        candidates.sort_by_key(|(slot, c)| (*slot, c.index, c.sub));
        for (slot, c) in &candidates {
            out.push(self.trace("match_candidate", f.src, format!(
                "需求 {} 命中 {}/{} {}，量种 {}，单位 {}，生产周期 {} ms",
                slot, c.index, c.sub, c.label, c.qty, c.unit, c.t_prod_ms
            )));
        }
        let count = candidates.len();
        let Some((slot, cap)) = candidates.into_iter().next() else {
            out.push(self.trace(
                "no_match",
                f.src,
                format!("对端没有通过初筛的能力点，共排除 {rejected} 组，详见 match_rejected"),
            ));
            return;
        };
        if let Some(sess) = self.sessions.get(&f.src) {
            if sess.stage.is_pipeline_done() {
                return;
            }
        }
        let req = self.reqs[slot].clone();
        let txn = self.next_txn();
        let mut sess = Session::new(f.src, Role::Consumer, now);
        sess.stage = Stage::HelloReceived;
        sess.resumed = resumed;
        sess.txn = txn;
        sess.target = Some((cap.index, cap.sub));
        sess.requirement = Some(req.clone());
        sess.peer_caps = caps;
        sess.next_retry_ms = now + 600;
        self.sessions.insert(f.src, sess);
        out.push(self.match_request(now, f.src, cap.index, cap.sub, &req));
        out.push(self.trace(
            "match",
            f.src,
            format!(
                "对端有 {count} 组通过初筛，按需求顺序、点号、子点号升序选中需求 {slot} 的 {}/{}（{}），提交 MATCH 复核",
                cap.index, cap.sub, cap.label
            ),
        ));
    }
}

/// 公共描述视图的版本与完整性摘要：双方 MUST 由同一字节序列算出。
pub(super) fn descriptor_digest(caps: &[Capability]) -> (u32, u32) {
    let mut buf = Vec::new();
    for cap in caps {
        buf.extend_from_slice(&cap.index.to_be_bytes());
        buf.push(cap.sub);
        let enc = cap.encode_public();
        buf.extend_from_slice(&(enc.len() as u32).to_be_bytes());
        buf.extend_from_slice(&enc);
    }
    (1, crc16(&buf) as u32)
}
