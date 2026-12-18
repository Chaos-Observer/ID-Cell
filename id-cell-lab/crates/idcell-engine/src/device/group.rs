//! 组播声明、组内应答和超时检查。

use super::{Action, Device, GroupRound, get_u32, get_u8};
use idcell_core::consts::{ftype, group_phase, response_mode, tlv_type};
use idcell_core::{Did, ErrCode, Frame, TlvWriter, decode_tlvs};
use std::collections::BTreeSet;

impl Device {
    /// 发起组声明：`mode=REQUIRED` 时必须有 group_epoch 与期望成员，否则拒绝。
    pub fn request_group_declare(
        &mut self,
        now: u64,
        gid: u16,
        expected: Vec<Did>,
        timeout_ms: u32,
        mode: u8,
        epoch: u32,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        if gid == 0 || self.group != gid {
            self.counters.group_rejects += 1;
            out.push(self.trace(
                "group_reject",
                Did::broadcast(),
                format!("组号 {gid} 无效或本机不在该组，拒绝组声明"),
            ));
            return out;
        }
        if mode == response_mode::REQUIRED && (epoch == 0 || expected.is_empty()) {
            self.counters.group_rejects += 1;
            out.push(self.trace(
                "group_reject",
                Did::broadcast(),
                "可靠组播缺少 group_epoch 或成员判据 → 拒绝".to_string(),
            ));
            return out;
        }
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.field_u8(tlv_type::MESSAGE, group_phase::DECLARE);
        let _ = w.raw_put(0, 0, tlv_type::GROUP_ID, &gid.to_be_bytes());
        w.field_u8(tlv_type::RESPONSE_MODE, mode);
        if epoch > 0 {
            w.field_u32(tlv_type::GROUP_EPOCH, epoch);
        }
        if mode == response_mode::REQUIRED {
            w.field_u32(tlv_type::RESPONSE_TIMEOUT, timeout_ms.max(1));
            w.field_u32(tlv_type::EXPECTED_MEMBERS, expected.len() as u32);
            self.group_pending = Some(GroupRound {
                gid,
                txn,
                expected: expected.into_iter().collect(),
                responders: BTreeSet::new(),
                deadline_ms: now + timeout_ms.max(1) as u64,
                epoch,
            });
        }
        out.push(self.frame(now, ftype::GROUP, Did::broadcast(), txn, w.finish()));
        out.push(self.trace(
            "group_declare",
            Did::broadcast(),
            if mode == response_mode::REQUIRED {
                format!("组 {} 可靠组播：等待成员应答，超时 {} ms", gid, timeout_ms.max(1))
            } else {
                format!("组 {} 普通组播：不要求响应", gid)
            },
        ));
        out
    }

    pub(super) fn check_groups(&mut self, now: u64, out: &mut Vec<Action>) {
        let Some(r) = self.group_pending.clone() else {
            return;
        };
        if now < r.deadline_ms {
            return;
        }
        self.group_pending = None;
        self.counters.group_rounds += 1;
        let missing: Vec<Did> = r.expected.difference(&r.responders).copied().collect();
        if missing.is_empty() {
            self.counters.group_ok += 1;
            out.push(self.trace(
                "group_ok",
                Did::broadcast(),
                format!("组 {} 全部 {} 个成员已应答", r.gid, r.expected.len()),
            ));
        } else {
            self.counters.group_missing += 1;
            out.push(self.trace(
                "group_absent",
                Did::broadcast(),
                format!(
                    "组 {} 应答超时，缺席 {}/{}：{}",
                    r.gid,
                    missing.len(),
                    r.expected.len(),
                    missing.iter().map(|d| d.to_hex()).collect::<Vec<_>>().join(",")
                ),
            ));
        }
    }

    pub(super) fn on_group(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let gid = get_u32(&tlvs, tlv_type::GROUP_ID).unwrap_or(f.group as u32) as u16;
        if gid == 0 || self.group != gid {
            return;
        }
        match get_u8(&tlvs, tlv_type::MESSAGE).unwrap_or(0) {
            group_phase::DECLARE => {
                let mode = get_u8(&tlvs, tlv_type::RESPONSE_MODE).unwrap_or(0);
                let epoch = get_u32(&tlvs, tlv_type::GROUP_EPOCH);
                let expected = get_u32(&tlvs, tlv_type::EXPECTED_MEMBERS);
                if mode == response_mode::REQUIRED {
                    if epoch.is_none() || expected.unwrap_or(0) == 0 {
                        self.counters.group_rejects += 1;
                        self.send_error(
                            now,
                            f.src,
                            ErrCode::Conv,
                            "可靠组播声明缺少 group_epoch/成员判据",
                            out,
                        );
                        return;
                    }
                    if epoch != Some(self.group_epoch) {
                        self.counters.group_rejects += 1;
                        self.send_error(
                            now,
                            f.src,
                            ErrCode::State,
                            "group_epoch 与本地成员关系不一致",
                            out,
                        );
                        return;
                    }
                    let mut w = TlvWriter::new();
                    w.field_u8(tlv_type::MESSAGE, group_phase::REPORT);
                    let _ = w.raw_put(0, 0, tlv_type::GROUP_ID, &gid.to_be_bytes());
                    w.field_u32(tlv_type::GROUP_EPOCH, epoch.unwrap_or(0));
                    out.push(self.frame(now, ftype::GROUP, f.src, f.txn, w.finish()));
                    out.push(self.trace(
                        "group_checkin",
                        f.src,
                        format!("加入组 {gid} 的可靠组播应答"),
                    ));
                } else {
                    out.push(self.trace(
                        "group_rx",
                        f.src,
                        format!("收到组 {gid} 普通组播，不回复"),
                    ));
                }
            }
            group_phase::REPORT => {
                let epoch = get_u32(&tlvs, tlv_type::GROUP_EPOCH).unwrap_or(0);
                let mut complete = false;
                if let Some(r) = self.group_pending.as_mut() {
                    if r.gid == gid && r.epoch == epoch {
                        r.responders.insert(f.src);
                        complete = r.expected.iter().all(|d| r.responders.contains(d));
                    }
                }
                if complete {
                    if let Some(r) = self.group_pending.take() {
                        self.counters.group_rounds += 1;
                        self.counters.group_ok += 1;
                        out.push(self.trace(
                            "group_ok",
                            Did::broadcast(),
                            format!("组 {} 全部 {} 个成员已应答", r.gid, r.expected.len()),
                        ));
                    }
                }
            }
            _ => {}
        }
    }
}
