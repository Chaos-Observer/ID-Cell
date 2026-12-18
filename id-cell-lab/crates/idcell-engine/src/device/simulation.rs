//! 仿真设备的点位采样、执行器运动、告警与联动规则。
use super::{Action, Device, HistPoint, LogicKind, LogicRule, LogicState, SensorFault};
use idcell_core::consts::quality;
use idcell_core::Did;

impl Device {
    /// 推进执行器：按行程时间/速率从起点逼近目标，未到位前持续更新实际值。
    pub(super) fn update_actuators(&mut self, now: u64) {
        let keys: Vec<(u16, u8)> = self.act_states.keys().copied().collect();
        for key in keys {
            let Some(st) = self.act_states.get(&key).cloned() else {
                continue;
            };
            if now < st.start_ms {
                continue;
            }
            let span = st.end_ms.saturating_sub(st.start_ms).max(1);
            let p = ((now - st.start_ms) as f64 / span as f64).clamp(0.0, 1.0);
            let v = st.from + (st.target - st.from) * p;
            if let Some(pt) = self.points.get_mut(&key) {
                if (pt.value - v).abs() > f64::EPSILON {
                    pt.value = v;
                    pt.ts_ms = now;
                }
            }
            self.record_hist(key, now);
            if p >= 1.0 {
                self.act_states.remove(&key);
            }
        }
    }

    /// 注入采集通道故障：1=卡值 2=失效 3=漂移(单位/秒) 4=跳变(偏移量)。
    pub fn set_sensor_fault(&mut self, now: u64, index: u16, sub: u8, mode: u8, value: f64) {
        self.sensor_faults.insert(
            (index, sub),
            SensorFault {
                mode,
                value,
                at_ms: now,
                last_ms: now,
                acc: 0.0,
            },
        );
        if let Some(p) = self.points.get_mut(&(index, sub)) {
            if mode == 1 || mode == 2 || mode == 3 {
                p.quality = if mode == 2 {
                    quality::BAD
                } else {
                    quality::UNCERTAIN
                };
            }
            p.ts_ms = now;
        }
    }

    /// 清除采集通道故障，恢复质量位并重新叠加正常波形。
    pub fn clear_sensor_fault(&mut self, now: u64, index: u16, sub: u8) {
        if self.sensor_faults.remove(&(index, sub)).is_some() {
            if let Some(p) = self.points.get_mut(&(index, sub)) {
                p.quality = quality::GOOD;
                p.ts_ms = now;
            }
        }
    }

    /// 点位当前报警等级：0=正常 1=低低 2=低 3=高 4=高高。
    pub fn alarm_level(&self, index: u16, sub: u8) -> u8 {
        self.alarm_states
            .get(&(index, sub))
            .map(|s| s.level)
            .unwrap_or(0)
    }

    /// 报警判定：阈值 + 死区 + 持续时间确认。
    pub(super) fn update_alarms(&mut self, now: u64) {
        let defs = self.alarms.clone();
        for a in defs {
            let key = (a.index, a.sub);
            let Some(v) = self.points.get(&key).map(|p| p.value) else {
                continue;
            };
            let st = self.alarm_states.entry(key).or_default();
            let cur = st.level;
            // 升级后的高高报警在高限仍越限期间保持，不随阈值回落抖动。
            let escalated_hold = cur == 4 && st.escalated && v >= a.h;
            let target = if escalated_hold {
                4
            } else if cur == 4 {
                if v >= a.hh - a.deadband {
                    4
                } else if v >= a.h {
                    3
                } else if v <= a.ll {
                    1
                } else if v <= a.l {
                    2
                } else {
                    0
                }
            } else if cur == 3 {
                if v >= a.hh {
                    4
                } else if v >= a.h - a.deadband {
                    3
                } else if v <= a.ll {
                    1
                } else if v <= a.l {
                    2
                } else {
                    0
                }
            } else if cur == 2 {
                if v >= a.hh {
                    4
                } else if v >= a.h {
                    3
                } else if v <= a.ll {
                    1
                } else if v <= a.l + a.deadband {
                    2
                } else {
                    0
                }
            } else if cur == 1 {
                if v >= a.hh {
                    4
                } else if v >= a.h {
                    3
                } else if v <= a.ll + a.deadband {
                    1
                } else if v <= a.l {
                    2
                } else {
                    0
                }
            } else if v >= a.hh {
                4
            } else if v >= a.h {
                3
            } else if v <= a.ll {
                1
            } else if v <= a.l {
                2
            } else {
                0
            };
            if target == cur {
                st.pending = cur;
                st.pending_since = now;
                // 高报警持续越久升级为高高报警（0 表示不升级）。
                if cur == 3
                    && !st.escalated
                    && a.escalate_ms > 0
                    && now.saturating_sub(st.since_ms) >= a.escalate_ms
                {
                    st.level = 4;
                    st.escalated = true;
                    st.since_ms = now;
                    self.counters.alarms_escalated += 1;
                }
                continue;
            }
            if st.pending != target {
                st.pending = target;
                st.pending_since = now;
            }
            if now.saturating_sub(st.pending_since) >= a.delay_ms {
                st.level = target;
                st.escalated = false;
                st.since_ms = now;
                if target == 0 {
                    self.counters.alarms_cleared += 1;
                } else {
                    self.counters.alarms_raised += 1;
                }
            }
        }
    }

    /// 记录点位历史（环形缓存），供趋势回放与统计。
    pub(super) fn record_hist(&mut self, key: (u16, u8), now: u64) {
        if self.hist_cap == 0 {
            return;
        }
        let Some(p) = self.points.get(&key) else {
            return;
        };
        let point = HistPoint {
            t_ms: now,
            value: p.value,
            quality: p.quality,
        };
        let cap = self.hist_cap as usize;
        let dq = self.hist.entry(key).or_default();
        if dq.len() >= cap {
            dq.pop_front();
        }
        dq.push_back(point);
    }

    pub(super) fn update_simulated_points(&mut self, now: u64) {
        // 可写点代表执行器保持值：不叠加波形，但持续刷新时标，避免被误判为过期。
        let writable: Vec<(u16, u8)> = self
            .caps
            .iter()
            .filter(|c| c.writable())
            .map(|c| (c.index, c.sub))
            .collect();
        for key in writable {
            if let Some(p) = self.points.get_mut(&key) {
                p.ts_ms = now;
            }
        }
        let keys: Vec<(u16, u8)> = self.sims.keys().copied().collect();
        for key in keys {
            // 可写点由外部 WRITE 控制；若继续叠加模拟波形，写进去的值会被下一次采样冲掉。
            if self
                .caps
                .iter()
                .any(|c| c.index == key.0 && c.sub == key.1 && c.writable())
            {
                continue;
            }
            let Some(sim) = self.sims.get(&key).cloned() else {
                continue;
            };
            let period = sim.period_ms.max(1) as f64;
            let w = std::f64::consts::TAU * (now as f64 / period) + sim.phase;
            let noise = sim.noise * hash_noise(sim.seed, now);
            let mut v = sim.base + sim.amplitude * w.sin() + noise;
            let mut q = quality::GOOD;
            // 采集通道故障：卡值/失效/漂移/跳变，让质量位与数值一起退化。
            if let Some(f) = self.sensor_faults.get(&key) {
                match f.mode {
                    1 => {
                        // 卡值：停止更新，保持故障发生瞬间的值。
                        q = quality::UNCERTAIN;
                        if let Some(p) = self.points.get_mut(&key) {
                            p.quality = q;
                            p.ts_ms = now;
                        }
                        continue;
                    }
                    2 => {
                        // 失效：保留最后值，质量置 BAD。
                        q = quality::BAD;
                    }
                    3 => {
                        // 漂移：按速率累加偏差。
                        v += f.acc;
                        q = quality::UNCERTAIN;
                    }
                    4 => {
                        // 跳变：叠加固定偏移。
                        v += f.value;
                    }
                    _ => {}
                }
            }
            if let Some(f) = self.sensor_faults.get_mut(&key) {
                if f.mode == 3 {
                    let dt = now.saturating_sub(f.last_ms) as f64 / 1000.0;
                    f.acc += f.value * dt;
                    f.last_ms = now;
                }
            }
            if let Some(p) = self.points.get_mut(&key) {
                if (p.value - v).abs() > f64::EPSILON || p.quality != q {
                    p.value = v;
                    p.ts_ms = now;
                    p.quality = q;
                }
            }
            self.record_hist(key, now);
        }
    }

    pub(crate) fn valid_input(&self, now: u64, peer: Did, index: u16, sub: u8) -> Option<u64> {
        let session = self.sessions.get(&peer)?;
        let contract = session.contract.as_ref()?;
        let value = self.received_from(Some(peer), index, sub)?;
        (session.stage == super::Stage::Active && !session.stale
            && (contract.index, contract.sub) == (index, sub)
            && !value.stale && value.quality == quality::GOOD && value.value.is_finite()
            && now.saturating_sub(value.received_ms) <= contract.stale_ms as u64)
            .then_some(value.received_ms)
    }

    // 仅采用活跃契约下仍在保鲜期内的正常读数。更高优先级来源必须持续恢复，
    // 并在等待期结束后再收到该来源的样本，才允许替换当前可用来源。
    fn select_input(
        &self,
        now: u64,
        rule: &LogicRule,
        state: &mut LogicState,
        out: &mut Vec<Action>,
    ) -> Option<Did> {
        let &(index, sub) = rule.sources.first()?;
        let valid = |peer| {
            let at = self.valid_input(now, peer, index, sub)?;
            let v = self.received_from(Some(peer), index, sub)?;
            rule.accepts_input(v.value).then_some(at)
        };
        let best = rule.source_peers.iter().find_map(|&p| valid(p).map(|t| (p, t)));
        let current = state.selected_peer.filter(|&p| valid(p).is_some());
        if let (Some(active), Some((candidate, received))) = (current, best) {
            // 偏差限制仅保护主动回切。当前来源已失效时立即接管。
            if active != candidate {
                if let Some(limit) = rule.max_return_delta {
                    let old = self.received_from(Some(active), index, sub)?;
                    let new = self.received_from(Some(candidate), index, sub)?;
                    let delta = (new.value - old.value).abs();
                    if delta > limit {
                        if state.return_blocked != Some(candidate) {
                            out.push(self.trace(
                                "source_deviation",
                                candidate,
                                format!("规则「{}」偏差 {delta:.3} 超过 {limit:.3}，继续使用当前来源", rule.name),
                            ));
                        }
                        state.return_blocked = Some(candidate);
                        state.recovering = None;
                        return current;
                    }
                }
            }
            state.return_blocked = None;
            if active != candidate && rule.recover_ms > 0 {
                let since = match state.recovering {
                    Some((peer, since)) if peer == candidate => since,
                    // 当前来源的新读数也可能让偏差重回容差范围，不能回溯计时。
                    _ if rule.max_return_delta.is_some() => now,
                    _ => received,
                };
                if received.saturating_sub(since) < rule.recover_ms {
                    state.recovering = Some((candidate, since));
                    return current;
                }
            }
        }
        state.recovering = None;
        state.return_blocked = None;
        best.map(|(peer, _)| peer)
    }

    // 在本地接收时间轴上检查来源和时效。多个来源同号时拒绝猜测。
    fn dew_point(&self, now: u64, rule: &LogicRule) -> Option<f64> {
        let [temperature, humidity] = rule.sources.as_slice() else { return None };
        let input = |&(index, sub): &(u16, u8), unit: &str| {
            let mut inputs = self.recv.iter().filter(|((_, i, s), _)| (*i, *s) == (index, sub));
            let (&(peer, _, _), value) = inputs.next()?;
            if inputs.next().is_some() { return None; }
            let contract = self.sessions.get(&peer)?.contract.as_ref()?;
            if contract.unit != unit { return None; }
            let at = self.valid_input(now, peer, index, sub)?;
            Some((value.value, at))
        };
        let (temp, t) = input(temperature, "Cel")?;
        let (rh, h) = input(humidity, "%")?;
        if t.abs_diff(h) > 100 || !(-40.0..=60.0).contains(&temp) || rh <= 0.0 || rh > 100.0 {
            return None;
        }
        // Magnus 近似（水面），温度单位为摄氏度。
        let gamma = (rh / 100.0).ln() + 17.62 * temp / (243.12 + temp);
        let dew = 243.12 * gamma / (17.62 - gamma);
        let range = self.cap(rule.output.0, rule.output.1)?.range;
        (range.0..=range.1).contains(&dew).then_some(dew)
    }

    pub(super) fn unavailable_derived(&self, now: u64, key: (u16, u8)) -> bool {
        self.rules.iter().any(|r| matches!(r.kind, LogicKind::DewPoint)
            && r.output == key && self.dew_point(now, r).is_none())
    }

    pub(super) fn evaluate_logic(&mut self, now: u64, event: Option<Did>, out: &mut Vec<Action>) {
        if self.rules.is_empty() {
            return;
        }
        let rules = self.rules.clone();
        for (i, rule) in rules.iter().enumerate() {
            let mut state = self.logic_state[i].clone();
            let mut derived = None;
            if matches!(rule.kind, LogicKind::DewPoint) {
                derived = self.dew_point(now, rule);
                if derived.is_none() {
                    if let Some(point) = self.points.get_mut(&rule.output) {
                        point.quality = quality::BAD;
                    }
                    if state.last_out.take().is_some() {
                        out.push(self.trace("source_lost", self.did, "露点输入不可用，暂停提供"));
                    }
                    self.logic_state[i] = state;
                    continue;
                }
            } else if rule.source_peers.is_empty() {
                if event.is_none() {
                    continue;
                }
            } else {
                if let (Some(peer), Some((lo, hi))) = (event, rule.input_range) {
                    let (index, sub) = rule.sources[0];
                    if rule.source_peers.contains(&peer) && self.valid_input(now, peer, index, sub).is_some() {
                        if let Some(v) = self.received_from(Some(peer), index, sub) {
                            if !rule.accepts_input(v.value) {
                                out.push(self.trace("source_range", peer, format!(
                                    "规则「{}」原始读数 {} 超出 [{lo}, {hi}]", rule.name, v.value
                                )));
                            }
                        }
                    }
                }
                let selected = self.select_input(now, rule, &mut state, out);
                let changed = selected != state.selected_peer;
                if selected.is_none() && rule.target.is_empty() {
                    if changed && self.target_timeouts.contains_key(&rule.output) {
                        self.apply_fail_safe_key(now, rule.output, "全部输入来源失效", out);
                    }
                    if let Some(point) = self.points.get_mut(&rule.output) {
                        point.quality = quality::BAD;
                    }
                }
                if changed {
                    state.selected_peer = selected;
                    state.last_in = None;
                    state.pending = None;
                    if let Some(peer) = selected {
                        out.push(self.trace("source_selected", peer, format!("规则「{}」选用来源 {}", rule.name, peer.to_hex())));
                    } else {
                        out.push(self.trace("source_lost", self.did, format!("规则「{}」无可用来源", rule.name)));
                        state.last_out = None;
                        state.last_sample_ms = None;
                    }
                }
                self.logic_state[i] = state.clone();
                if selected.is_none() || (!changed && event != selected) {
                    continue;
                }
            }
            if rule.min_interval_ms > 0
                && state.last_ms != 0
                && now < state.last_ms + rule.min_interval_ms
            {
                continue;
            }
            let value = match rule.kind {
                LogicKind::DewPoint => derived,
                LogicKind::Rate => {
                    // 变化率（单位/秒）：用上一次输入与时间差计算。
                    let Some(v) = rule.sources.first().and_then(|k| self.point_read(k, state.selected_peer)) else {
                        continue;
                    };
                    let val = match state.last_in {
                        Some(prev) if now > state.last_in_ms => {
                            Some((v - prev) / ((now - state.last_in_ms) as f64 / 1000.0))
                        }
                        _ => None,
                    };
                    state.last_in = Some(v);
                    state.last_in_ms = now;
                    val
                }
                LogicKind::Integral => {
                    // 累积量：按时间对输入积分。
                    let Some(v) = rule.sources.first().and_then(|k| self.point_read(k, state.selected_peer)) else {
                        continue;
                    };
                    if state.last_in.is_some() && now > state.last_in_ms {
                        state.acc += v * ((now - state.last_in_ms) as f64 / 1000.0);
                    }
                    state.last_in = Some(v);
                    state.last_in_ms = now;
                    Some(state.acc)
                }
                _ => self.rule_value(rule, &state),
            };
            let Some(mut value) = value else {
                self.logic_state[i] = state;
                continue;
            };
            // 延时确认：输出需要变化时，条件需持续 on_delay_ms。
            if rule.on_delay_ms > 0 && state.last_out != Some(value) {
                if state.pending != Some(value) {
                    state.pending = Some(value);
                    state.pending_since = now;
                    self.logic_state[i] = state;
                    continue;
                }
                if now.saturating_sub(state.pending_since) < rule.on_delay_ms {
                    self.logic_state[i] = state;
                    continue;
                }
            }
            if let (Some(rate), Some(peer)) = (rule.max_output_rate, state.selected_peer) {
                // 稳态样本也更新时间，不允许长时间恒定后累积一次大跳变。
                // 计时步长至多一个发布周期，断流和调度延迟不计入变化额度。
                let previous = state.last_sample_ms.replace(now);
                if let (Some(last), Some(at)) = (state.last_out, previous) {
                    let period = self.sessions.get(&peer)
                        .and_then(|s| s.contract.as_ref())
                        .map_or(1, |c| c.t_pub_ms.max(1) as u64);
                    let elapsed = now.saturating_sub(at).min(period);
                    let step = rate * (elapsed as f64 / 1000.0);
                    value = value.clamp(last - step, last + step);
                }
            }
            if state
                .last_out
                .map(|v| (v - value).abs() < 1e-9)
                .unwrap_or(false)
            {
                if rule.target.is_empty() && event.is_some() && event == state.selected_peer {
                    self.refresh_target(now, rule.output);
                }
                self.logic_state[i] = state;
                continue;
            }
            state.last_ms = now;
            state.last_out = Some(value);
            state.pending = None;
            self.logic_state[i] = state;
            self.counters.logic_fired += 1;
            let (index, sub) = rule.output;
            if rule.target.is_empty() {
                if let Some(p) = self.points.get_mut(&(index, sub)) {
                    p.value = value;
                    p.ts_ms = now;
                    p.quality = quality::GOOD;
                    self.refresh_target(now, (index, sub));
                }
                out.push(self.trace(
                    "logic",
                    self.did,
                    format!("规则「{}」→ 本地 {index}/{sub} = {value:.3}", rule.name),
                ));
            } else {
                out.push(Action::LogicWrite {
                    target: rule.target.clone(),
                    index,
                    sub,
                    value,
                    intent: format!("规则:{}", rule.name),
                });
            }
        }
    }

    /// 读取点位：输入优先取接收缓存，本地能力点作为兜底（支持规则级联）。
    fn point_read(&self, key: &(u16, u8), peer: Option<Did>) -> Option<f64> {
        if let Some(peer) = peer {
            return self.received_from(Some(peer), key.0, key.1).map(|v| v.value);
        }
        if let Some(v) = self.received_from(None, key.0, key.1) {
            if v.stale {
                return None;
            }
            return (v.quality == quality::GOOD).then_some(v.value);
        }
        if self.recv.keys().any(|&(_, i, s)| (i, s) == *key) {
            return None;
        }
        self.points.get(key).filter(|p| p.quality == quality::GOOD).map(|p| p.value)
    }

    /// 计算阈值/聚合规则的输出值；阈值支持死区，避免在临界点抖动。
    fn rule_value(&self, rule: &LogicRule, state: &LogicState) -> Option<f64> {
        let read = |key: &(u16, u8)| self.point_read(key, state.selected_peer);
        match rule.kind {
            LogicKind::Threshold => {
                let v = read(rule.sources.first()?)?;
                let was_on = state
                    .last_out
                    .map(|o| (o - rule.on_value).abs() < 1e-9)
                    .unwrap_or(false);
                let hit = match rule.op {
                    1 => {
                        if was_on {
                            v > rule.threshold - rule.deadband
                        } else {
                            v > rule.threshold + rule.deadband
                        }
                    }
                    2 => {
                        if was_on {
                            v >= rule.threshold - rule.deadband
                        } else {
                            v >= rule.threshold + rule.deadband
                        }
                    }
                    3 => v < rule.threshold,
                    4 => v <= rule.threshold,
                    5 => (v - rule.threshold).abs() < 1e-9,
                    6 => v >= rule.threshold && v <= rule.threshold2,
                    _ => false,
                };
                Some(if hit { rule.on_value } else { rule.off_value })
            }
            LogicKind::Aggregate => {
                let vals: Vec<f64> = rule.sources.iter().filter_map(read).collect();
                if vals.is_empty() {
                    return None;
                }
                Some(match rule.agg {
                    2 => vals.iter().sum(),
                    3 => vals.iter().cloned().fold(f64::INFINITY, f64::min),
                    4 => vals.iter().cloned().fold(f64::NEG_INFINITY, f64::max),
                    5 => vals.len() as f64,
                    _ => vals.iter().sum::<f64>() / vals.len() as f64,
                })
            }
            LogicKind::Rate | LogicKind::Integral | LogicKind::DewPoint => None,
        }
    }
}

fn hash_noise(seed: u64, t: u64) -> f64 {
    let mut x = seed ^ t.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    ((x >> 11) as f64 / ((1u64 << 53) as f64)) * 2.0 - 1.0
}
