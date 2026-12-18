//! 处理查询、收集应答和超时结算。

use super::{
    Action, Device, QUERY_TIMEOUT_MS, QueryReply, QuerySession, RunMode, get_str, get_u32, get_u8,
};
use idcell_core::consts::{ftype, query_mode, tlv_type};
use idcell_core::{
    Capability, Did, Frame, Selector, TlvWriter, decode_tlvs, decode_value, encode_value,
};
use std::collections::BTreeSet;

impl Device {
    /// 查询超时兜底：没有 REPLY_END 时不无限等待。
    pub(super) fn check_queries(&mut self, now: u64, out: &mut Vec<Action>) {
        let ids: Vec<u32> = self
            .queries
            .iter()
            .filter(|(_, q)| !q.done && now >= q.deadline_ms)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(q) = self.queries.get_mut(&id) {
                q.done = true;
                let replies = q.replies.len();
                let selector = q.selector.clone();
                // all 模式按聚合窗口收尾：有应答就是正常结束，完全没有才算超时。
                if replies == 0 {
                    self.counters.query_timeouts += 1;
                    out.push(self.trace(
                        "query_timeout",
                        Did::broadcast(),
                        format!("查询 {id}（{selector}）超时，未收到任何应答"),
                    ));
                } else {
                    out.push(self.trace(
                        "query_done",
                        Did::broadcast(),
                        format!("查询 {id}（{selector}）聚合窗口结束，共 {replies} 条应答"),
                    ));
                }
            }
        }
    }

    /// 提供者侧：按选择器匹配本地能力点，逐点回 REPLY，最后回 REPLY_END。
    pub(super) fn on_query(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        if !matches!(self.mode, RunMode::Provider | RunMode::Both) {
            return;
        }
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let qid = get_u32(&tlvs, tlv_type::QUERY_ID).unwrap_or(0);
        let selector_text = get_str(&tlvs, tlv_type::SELECTOR).unwrap_or_else(|| "*".into());
        let Some(selector) = Selector::parse(&selector_text) else {
            return;
        };
        let hits: Vec<Capability> = self
            .caps
            .iter()
            .filter(|c| c.readable() && selector.matches(c.index, c.sub)
                && !self.unavailable_derived(now, (c.index, c.sub)))
            .cloned()
            .collect();
        if !hits.is_empty() {
            if self.sims.contains_key(&(hits[0].index, hits[0].sub)) {
                self.update_simulated_points(now);
            }
        }
        let total = hits.len() as u32;
        for cap in &hits {
            let Some(point) = self.points.get(&(cap.index, cap.sub)).cloned() else {
                continue;
            };
            let mut w = TlvWriter::new();
            w.field_u32(tlv_type::QUERY_ID, qid);
            w.put_u16(cap.index, cap.sub, tlv_type::INDEX, cap.index);
            let raw = encode_value(cap.dtype, cap.scale_exp, point.value);
            let _ = w.raw_put(cap.index, cap.sub, tlv_type::VALUE, &raw);
            w.field_u8(tlv_type::DTYPE, cap.dtype);
            w.field_u8(tlv_type::SCALE, cap.scale_exp);
            w.field_u8(
                tlv_type::QUALITY,
                self.effective_quality(cap.index, cap.sub),
            );
            w.field_u8(tlv_type::PROV, cap.provenance);
            w.field_str(tlv_type::LABEL, &cap.label);
            w.field_u32(tlv_type::REPLY_COUNT, total);
            out.push(self.frame(now, ftype::REPLY, f.src, f.txn, w.finish()));
        }
        // 无匹配也回 REPLY_END，发起方才能立刻知道“这个提供者没有贡献”，
        // 不必等到超时；REPLY_COUNT=0 明确表达这一点。
        let mut w = TlvWriter::new();
        w.field_u32(tlv_type::QUERY_ID, qid);
        w.field_u32(tlv_type::REPLY_COUNT, total);
        out.push(self.frame(now, ftype::REPLY_END, f.src, f.txn, w.finish()));
        self.counters.queries_answered += 1;
        out.push(self.trace(
            "query_served",
            f.src,
            format!("响应查询 {qid}（{selector_text}），命中 {total} 个点"),
        ));
    }

    /// 发起方侧：按 QUERY_ID 聚合应答。
    pub(super) fn on_reply(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let qid = get_u32(&tlvs, tlv_type::QUERY_ID).unwrap_or(0);
        let Some(t) = tlvs.iter().find(|t| t.typ == tlv_type::INDEX) else {
            return;
        };
        let (index, sub) = (t.as_u16().unwrap_or(0), t.sub);
        let dtype = get_u8(&tlvs, tlv_type::DTYPE).unwrap_or(idcell_core::consts::dtype::F64);
        let scale = get_u8(&tlvs, tlv_type::SCALE).unwrap_or(0);
        let value = tlvs
            .iter()
            .find(|t| t.typ == tlv_type::VALUE)
            .and_then(|t| decode_value(dtype, scale, &t.value))
            .unwrap_or(0.0);
        let label = get_str(&tlvs, tlv_type::LABEL).unwrap_or_default();
        let quality = super::received_quality(&tlvs);
        let total = get_u32(&tlvs, tlv_type::REPLY_COUNT).unwrap_or(0);

        let Some(q) = self.queries.get_mut(&qid) else {
            return;
        };
        if q.done {
            return;
        }
        if q.providers.insert(f.src) {
            q.expected = q.expected.saturating_add(total);
        }
        q.replies.push(QueryReply {
            from: f.src,
            index,
            sub,
            label: label.clone(),
            value,
            quality,
            at_ms: now,
        });
        self.counters.replies_rx += 1;
        let count = q.replies.len();
        if q.mode == query_mode::FIRST {
            q.done = true;
        }
        out.push(self.trace(
            "reply",
            f.src,
            format!("查询 {qid} 收到 {index}/{sub} = {value:.3}（{label}），第 {count} 条"),
        ));
    }

    pub(super) fn on_reply_end(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let qid = get_u32(&tlvs, tlv_type::QUERY_ID).unwrap_or(0);
        let Some(q) = self.queries.get_mut(&qid) else {
            return;
        };
        q.ended += 1;
        // all 模式不知道还有多少提供者，等聚合窗口结束；first 模式立即收尾。
        if q.mode == query_mode::FIRST && !q.done {
            q.done = true;
        }
        let summary = format!(
            "查询 {qid}：{replies} 条应答，{ended} 个提供者回复完毕",
            replies = q.replies.len(),
            ended = q.ended
        );
        out.push(self.trace("reply_end", f.src, summary));
        let _ = now;
    }

    /// 发起查询：广播（或定向）QUERY，由多提供者并行应答。
    pub fn request_query(
        &mut self,
        now: u64,
        to: Did,
        selector: &str,
        mode: u8,
        hop_limit: u32,
    ) -> Vec<Action> {
        let text = Selector::parse(selector)
            .map(|s| s.as_text())
            .unwrap_or_else(|| "*".into());
        let id = self.next_query_id;
        self.next_query_id = self.next_query_id.wrapping_add(1).max(1);
        self.queries.insert(
            id,
            QuerySession {
                id,
                selector: text.clone(),
                mode,
                started_ms: now,
                deadline_ms: now + QUERY_TIMEOUT_MS,
                expected: 0,
                providers: BTreeSet::new(),
                replies: Vec::new(),
                ended: 0,
                done: false,
            },
        );
        self.counters.queries_sent += 1;
        let mut w = TlvWriter::new();
        w.field_u32(tlv_type::QUERY_ID, id);
        w.field_str(tlv_type::SELECTOR, &text);
        w.field_u8(tlv_type::QUERY_MODE, mode);
        w.field_u32(tlv_type::HOP_LIMIT, if hop_limit == 0 { 6 } else { hop_limit });
        w.field_u32(tlv_type::TARGET, 0);
        let txn = self.next_txn();
        vec![
            self.frame(now, ftype::QUERY, to, txn, w.finish()),
            self.trace(
                "query",
                to,
                format!("发起查询 {id}，选择器 {text}，模式 {}", query_mode::name(mode)),
            ),
        ]
    }
}
