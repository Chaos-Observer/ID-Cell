//! 能力描述符与需求描述的 TLV 序列化（与 `idcell_desc.c` 字段顺序一致）。

use crate::consts::{cap_field, req_field};
use crate::tlv::{decode_tlvs, Tlv, TlvError, TlvWriter};

/// 用途 ID 按字节精确比较，允许应用共享词表中的扩展标识。
pub fn valid_purpose(value: &str) -> bool {
    !value.is_empty() && value.len() <= 48 && value.bytes().all(|b|
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

fn decode_purpose(tlvs: &[Tlv], typ: u8) -> Result<Option<String>, TlvError> {
    let mut found = None;
    for t in tlvs.iter().filter(|t| t.typ == typ) {
        let value = t.as_str().ok_or(TlvError::InvalidValue)?;
        if found.is_some() || t.idx != 0 || t.sub != 0 || !valid_purpose(value) {
            return Err(TlvError::InvalidValue);
        }
        found = Some(value.to_owned());
    }
    Ok(found)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TypePair {
    pub dtype: u8,
    pub scale_exp: u8,
}

impl TypePair {
    pub fn new(dtype: u8, scale_exp: u8) -> Self {
        TypePair { dtype, scale_exp }
    }

    pub fn label(&self) -> String {
        format!("{}×10^-{}", crate::consts::dtype::name(self.dtype), self.scale_exp)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Capability {
    pub index: u16,
    pub sub: u8,
    pub label: String,
    /// 稳定业务语义 ID，不用于显示。
    pub purpose: Option<String>,
    /// 0=state 1=event 2=command
    pub kind: u8,
    /// 1=r 2=w 3=rw
    pub dir: u8,
    pub perm: u8,
    pub qty: u8,
    pub unit: String,
    pub accept_units: Vec<String>,
    /// 0=T0 1=T1 2=T2 3=T3 4=T4
    pub conv_class: u8,
    pub dtype: u8,
    pub scale_exp: u8,
    pub accept_types: Vec<TypePair>,
    pub range: (f64, f64),
    pub precision: f64,
    pub frame_ref: String,
    pub invertible: bool,
    pub t_prod_ms: u32,
    pub stale_ms: u32,
    pub load_cap: u32,
    pub trigger: u8,
    pub hold_semantics: u8,
    pub fail_action: u8,
    pub provenance: u8,
    pub escalate: String,
    pub deps: Vec<u16>,
}

impl Default for Capability {
    fn default() -> Self {
        Capability {
            index: 1,
            sub: 0,
            label: String::new(),
            purpose: None,
            kind: 0,
            dir: 1,
            perm: 0,
            qty: 0,
            unit: String::new(),
            accept_units: Vec::new(),
            conv_class: 1,
            dtype: 8,
            scale_exp: 0,
            accept_types: Vec::new(),
            range: (f64::MIN, f64::MAX),
            precision: 0.0,
            frame_ref: String::new(),
            invertible: false,
            t_prod_ms: 100,
            stale_ms: 1000,
            load_cap: 0,
            trigger: 0,
            hold_semantics: 0,
            fail_action: 0,
            provenance: 0,
            escalate: String::new(),
            deps: Vec::new(),
        }
    }
}

impl Capability {
    pub fn readable(&self) -> bool {
        self.dir & 1 != 0
    }

    pub fn writable(&self) -> bool {
        self.dir & 2 != 0
    }

    pub fn type_pair(&self) -> TypePair {
        TypePair::new(self.dtype, self.scale_exp)
    }

    fn write_public(&self) -> TlvWriter {
        let mut w = TlvWriter::new();
        w.field_str(cap_field::LABEL, &self.label);
        if let Some(purpose) = &self.purpose { w.field_str(cap_field::PURPOSE, purpose); }
        w.field_u8(cap_field::KIND, self.kind);
        w.field_u8(cap_field::DIR, self.dir);
        w.field_u8(cap_field::DIM, self.qty);
        w.field_str(cap_field::UNIT, &self.unit);
        for u in &self.accept_units {
            w.field_str(cap_field::ACCEPT, u);
        }
        w.field_u8(cap_field::CONV, self.conv_class);
        w.field_u8(cap_field::DTYPE, self.dtype);
        w.field_u8(cap_field::SCALE, self.scale_exp);
        for t in &self.accept_types {
            let _ = w.raw_put(0, 0, cap_field::ACCEPT_T, &[t.dtype, t.scale_exp]);
        }
        w.field_u32(cap_field::MINSYNC, self.t_prod_ms);
        w.field_u32(cap_field::STALE, self.stale_ms);
        w.field_u32(cap_field::LOADCAP, self.load_cap);
        w.field_u8(cap_field::TRIGGER, self.trigger);
        w
    }

    /// 公共子集：只含发现/匹配所需字段，严禁范围、授权策略与 schema 集合。
    pub fn encode_public(&self) -> Vec<u8> {
        self.write_public().finish()
    }

    /// 完整描述符（绑定后按需返回）。
    pub fn encode_full(&self) -> Vec<u8> {
        let mut w = TlvWriter::new();
        w.field_str(cap_field::LABEL, &self.label);
        if let Some(purpose) = &self.purpose { w.field_str(cap_field::PURPOSE, purpose); }
        w.field_u8(cap_field::KIND, self.kind);
        w.field_u8(cap_field::DIR, self.dir);
        w.field_u8(cap_field::PERM, self.perm);
        w.field_u8(cap_field::DIM, self.qty);
        w.field_str(cap_field::UNIT, &self.unit);
        for u in &self.accept_units {
            w.field_str(cap_field::ACCEPT, u);
        }
        w.field_u8(cap_field::CONV, self.conv_class);
        w.field_u8(cap_field::DTYPE, self.dtype);
        w.field_u8(cap_field::SCALE, self.scale_exp);
        for t in &self.accept_types {
            let _ = w.raw_put(0, 0, cap_field::ACCEPT_T, &[t.dtype, t.scale_exp]);
        }
        w.field_f64(cap_field::RANGE, self.range.0);
        w.field_f64(cap_field::RANGE, self.range.1);
        w.field_f64(cap_field::PRECISION, self.precision);
        w.field_str(cap_field::FRAME, &self.frame_ref);
        w.field_u8(cap_field::INVERT, u8::from(self.invertible));
        w.field_u32(cap_field::MINSYNC, self.t_prod_ms);
        w.field_u32(cap_field::STALE, self.stale_ms);
        w.field_u32(cap_field::LOADCAP, self.load_cap);
        w.field_u8(cap_field::TRIGGER, self.trigger);
        w.field_u8(cap_field::HOLD, self.hold_semantics);
        w.field_u8(cap_field::FAIL, self.fail_action);
        w.field_u8(cap_field::PROV, self.provenance);
        w.field_str(cap_field::ESCALATE, &self.escalate);
        for d in &self.deps {
            w.field_u16(cap_field::DEPS, *d);
        }
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Capability, TlvError> {
        let tlvs = decode_tlvs(bytes)?;
        let purpose = decode_purpose(&tlvs, cap_field::PURPOSE)?;
        let mut c = Capability {
            purpose,
            accept_units: Vec::new(),
            accept_types: Vec::new(),
            deps: Vec::new(),
            range: (f64::MIN, f64::MAX),
            ..Default::default()
        };
        let mut range_seen = 0;
        for t in &tlvs {
            match t.typ {
                cap_field::LABEL => c.label = t.as_str().unwrap_or("").to_string(),
                cap_field::KIND => c.kind = t.as_u8().unwrap_or(0),
                cap_field::DIR => c.dir = t.as_u8().unwrap_or(1),
                cap_field::PERM => c.perm = t.as_u8().unwrap_or(0),
                cap_field::DIM => c.qty = t.as_u8().unwrap_or(0),
                cap_field::UNIT => c.unit = t.as_str().unwrap_or("").to_string(),
                cap_field::ACCEPT => {
                    if let Some(s) = t.as_str() {
                        c.accept_units.push(s.to_string());
                    }
                }
                cap_field::CONV => c.conv_class = t.as_u8().unwrap_or(1),
                cap_field::DTYPE => c.dtype = t.as_u8().unwrap_or(8),
                cap_field::SCALE => c.scale_exp = t.as_u8().unwrap_or(0),
                cap_field::ACCEPT_T => {
                    if t.value.len() >= 2 {
                        c.accept_types.push(TypePair::new(t.value[0], t.value[1]));
                    }
                }
                cap_field::RANGE => {
                    if let Some(v) = t.as_f64() {
                        if range_seen == 0 {
                            c.range.0 = v;
                        } else {
                            c.range.1 = v;
                        }
                        range_seen += 1;
                    }
                }
                cap_field::PRECISION => c.precision = t.as_f64().unwrap_or(0.0),
                cap_field::FRAME => c.frame_ref = t.as_str().unwrap_or("").to_string(),
                cap_field::INVERT => c.invertible = t.as_u8().unwrap_or(0) != 0,
                cap_field::MINSYNC => c.t_prod_ms = t.as_u32().unwrap_or(100),
                cap_field::STALE => c.stale_ms = t.as_u32().unwrap_or(1000),
                cap_field::LOADCAP => c.load_cap = t.as_u32().unwrap_or(0),
                cap_field::TRIGGER => c.trigger = t.as_u8().unwrap_or(0),
                cap_field::HOLD => c.hold_semantics = t.as_u8().unwrap_or(0),
                cap_field::FAIL => c.fail_action = t.as_u8().unwrap_or(0),
                cap_field::PROV => c.provenance = t.as_u8().unwrap_or(0),
                cap_field::ESCALATE => c.escalate = t.as_str().unwrap_or("").to_string(),
                cap_field::DEPS => {
                    if let Some(v) = t.as_u16() {
                        c.deps.push(v);
                    }
                }
                _ => {}
            }
        }
        Ok(c)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Requirement {
    pub label: String,
    /// 可选精确匹配的业务语义 ID。
    pub purpose: Option<String>,
    pub qty: u8,
    pub unit: String,
    pub accept_units: Vec<String>,
    pub accept_types: Vec<TypePair>,
    pub perm: u8,
    pub index: Option<u16>,
    pub want_ms: u32,
    pub stale_ms: u32,
    pub range: (f64, f64),
    pub kind: u8,
}

impl Default for Requirement {
    fn default() -> Self {
        Requirement {
            label: String::new(),
            purpose: None,
            qty: 0,
            unit: String::new(),
            accept_units: Vec::new(),
            accept_types: Vec::new(),
            perm: 0,
            index: None,
            want_ms: 50,
            stale_ms: 500,
            range: (f64::MIN, f64::MAX),
            kind: 0,
        }
    }
}

impl Requirement {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = TlvWriter::new();
        w.field_str(req_field::LABEL, &self.label);
        if let Some(purpose) = &self.purpose { w.field_str(req_field::PURPOSE, purpose); }
        w.field_u8(req_field::DIM, self.qty);
        w.field_str(req_field::UNIT, &self.unit);
        for u in &self.accept_units {
            w.field_str(req_field::ACCEPT, u);
        }
        for t in &self.accept_types {
            let _ = w.raw_put(0, 0, req_field::ACCEPT_T, &[t.dtype, t.scale_exp]);
        }
        w.field_u8(req_field::PERM, self.perm);
        w.field_u16(req_field::INDEX, self.index.unwrap_or(crate::consts::INDEX_ANY));
        w.field_u32(req_field::WANT, self.want_ms);
        w.field_u32(req_field::STALE, self.stale_ms);
        w.field_f64(req_field::RANGE, self.range.0);
        w.field_f64(req_field::RANGE, self.range.1);
        w.field_u8(req_field::KIND, self.kind);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Requirement, TlvError> {
        let tlvs: Vec<Tlv> = decode_tlvs(bytes)?;
        let purpose = decode_purpose(&tlvs, req_field::PURPOSE)?;
        let mut r = Requirement {
            purpose,
            accept_units: Vec::new(),
            accept_types: Vec::new(),
            range: (f64::MIN, f64::MAX),
            ..Default::default()
        };
        let mut range_seen = 0;
        for t in &tlvs {
            match t.typ {
                req_field::LABEL => r.label = t.as_str().unwrap_or("").to_string(),
                req_field::DIM => r.qty = t.as_u8().unwrap_or(0),
                req_field::UNIT => r.unit = t.as_str().unwrap_or("").to_string(),
                req_field::ACCEPT => {
                    if let Some(s) = t.as_str() {
                        r.accept_units.push(s.to_string());
                    }
                }
                req_field::ACCEPT_T => {
                    if t.value.len() >= 2 {
                        r.accept_types.push(TypePair::new(t.value[0], t.value[1]));
                    }
                }
                req_field::PERM => r.perm = t.as_u8().unwrap_or(0),
                req_field::INDEX => {
                    let idx = t.as_u16().unwrap_or(crate::consts::INDEX_ANY);
                    r.index = if idx == crate::consts::INDEX_ANY {
                        None
                    } else {
                        Some(idx)
                    };
                }
                req_field::WANT => r.want_ms = t.as_u32().unwrap_or(50),
                req_field::STALE => r.stale_ms = t.as_u32().unwrap_or(500),
                req_field::RANGE => {
                    if let Some(v) = t.as_f64() {
                        if range_seen == 0 {
                            r.range.0 = v;
                        } else {
                            r.range.1 = v;
                        }
                        range_seen += 1;
                    }
                }
                req_field::KIND => r.kind = t.as_u8().unwrap_or(0),
                _ => {}
            }
        }
        Ok(r)
    }
}

/// 匹配判定：指定点号/量种/单位/读写方向/权限/量程/值类型全部满足才算候选。
pub fn matches(requirement: &Requirement, cap: &Capability) -> Result<(), crate::errors::ErrCode> {
    matches_impl(requirement, cap, true)
}

/// 公共描述视图匹配：公共视图不含 perm，权限位由提供方在 MATCH/NEGOTIATE 复核，
/// 消费方不得据此自行判定权限（否则 P2/P3 需求会永远无法匹配）。
pub fn matches_public(
    requirement: &Requirement,
    cap: &Capability,
) -> Result<(), crate::errors::ErrCode> {
    matches_impl(requirement, cap, false)
}

fn matches_impl(
    requirement: &Requirement,
    cap: &Capability,
    check_perm: bool,
) -> Result<(), crate::errors::ErrCode> {
    constraint_misses(requirement, cap, check_perm)
        .first()
        .map(|m| Err(m.code))
        .unwrap_or(Ok(()))
}

/// 一条未满足的硬约束（FR-012/FR-013）：字段、当前值、所需值与对应错误码。
#[derive(Debug, Clone, PartialEq)]
pub struct ConstraintMiss {
    pub field: &'static str,
    pub current: String,
    pub required: String,
    pub code: crate::errors::ErrCode,
}

/// 逐条列出全部未满足的硬约束，供 E_NOMATCH 错误体使用。
///
/// 与 `matches` 的判定顺序保持一致，但不短路在首个错误（FR-013 要求逐条列出）。
pub fn constraint_misses(
    requirement: &Requirement,
    cap: &Capability,
    check_perm: bool,
) -> Vec<ConstraintMiss> {
    use crate::errors::ErrCode;
    let mut out = Vec::new();
    if let Some(index) = requirement.index {
        if index != crate::consts::INDEX_ANY && index != cap.index {
            out.push(ConstraintMiss {
                field: "index",
                current: cap.index.to_string(),
                required: index.to_string(),
                code: ErrCode::NoMatch,
            });
        }
    }
    if let Some(required) = &requirement.purpose {
        if cap.purpose.as_ref() != Some(required) {
            out.push(ConstraintMiss { field: "purpose", current: cap.purpose.clone().unwrap_or_default(), required: required.clone(), code: ErrCode::NoMatch });
        }
    }
    if requirement.qty != cap.qty {
        out.push(ConstraintMiss {
            field: "qty",
            current: crate::consts::qty::name(cap.qty).to_string(),
            required: crate::consts::qty::name(requirement.qty).to_string(),
            code: ErrCode::NoMatch,
        });
    }
    if requirement.kind != cap.kind {
        out.push(ConstraintMiss {
            field: "kind",
            current: cap.kind.to_string(),
            required: requirement.kind.to_string(),
            code: ErrCode::NoMatch,
        });
    }
    let command = requirement.kind == crate::consts::kind::COMMAND;
    if (command && !cap.writable()) || (!command && !cap.readable()) {
        out.push(ConstraintMiss {
            field: "dir",
            current: format!("{}", cap.dir),
            required: if command { "writable" } else { "readable" }.into(),
            code: ErrCode::NoMatch,
        });
    }
    if check_perm && requirement.perm > cap.perm {
        out.push(ConstraintMiss {
            field: "perm",
            current: format!("P{}", cap.perm),
            required: format!("P{}", requirement.perm),
            code: ErrCode::Perm,
        });
    }
    let unit_ok = cap.unit == requirement.unit
        || cap.accept_units.iter().any(|u| u == &requirement.unit)
        || requirement.accept_units.iter().any(|u| u == &cap.unit);
    if !unit_ok {
        out.push(ConstraintMiss {
            field: "unit",
            current: cap.unit.clone(),
            required: requirement.unit.clone(),
            code: ErrCode::Unit,
        });
    }
    if requirement.range.0 > requirement.range.1 {
        out.push(ConstraintMiss {
            field: "range",
            current: format!("[{}, {}]", requirement.range.0, requirement.range.1),
            required: "下界不得大于上界".into(),
            code: ErrCode::Range,
        });
    } else {
        let covers = cap.range.0 <= requirement.range.0 && cap.range.1 >= requirement.range.1;
        if !covers {
            out.push(ConstraintMiss {
                field: "range",
                current: format!("[{}, {}]", cap.range.0, cap.range.1),
                required: format!("[{}, {}]", requirement.range.0, requirement.range.1),
                code: ErrCode::Range,
            });
        }
    }
    if !requirement.accept_types.is_empty()
        && !requirement
            .accept_types
            .iter()
            .any(|t| t.dtype == cap.dtype && t.scale_exp <= cap.scale_exp)
    {
        out.push(ConstraintMiss {
            field: "dtype",
            current: format!(
                "{}/scale{}",
                crate::consts::dtype::name(cap.dtype),
                cap.scale_exp
            ),
            required: "accept_types 内的一种".into(),
            code: ErrCode::Conv,
        });
    }
    out
}

/// 查询选择器：按能力点索引与子索引筛选，支持通配与区间。
///
/// 文本形式（与 Zenoh 的 key selector 同思路，但收敛到点模型）：
///   `*`        —— 全部点
///   `3`        —— 索引 3 的任意子索引
///   `1-5`      —— 索引 [1,5] 的任意子索引
///   `3/2`      —— 索引 3、子索引 2
///   `1-5/0`    —— 索引 [1,5]、子索引 0
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selector {
    pub lo: u16,
    pub hi: u16,
    pub sub: Option<u8>,
}

impl Selector {
    pub fn all() -> Selector {
        Selector {
            lo: 0,
            hi: u16::MAX,
            sub: None,
        }
    }

    pub fn parse(text: &str) -> Option<Selector> {
        let s = text.trim();
        if s.is_empty() || s == "*" {
            return Some(Selector::all());
        }
        let (range, sub) = match s.split_once('/') {
            Some((r, sb)) => (r.trim(), Some(sb.trim().parse::<u8>().ok()?)),
            None => (s, None),
        };
        let (lo, hi) = match range.split_once('-') {
            Some((a, b)) => (
                a.trim().parse::<u16>().ok()?,
                b.trim().parse::<u16>().ok()?,
            ),
            None => {
                let v = range.trim().parse::<u16>().ok()?;
                (v, v)
            }
        };
        Some(Selector {
            lo: lo.min(hi),
            hi: lo.max(hi),
            sub,
        })
    }

    pub fn matches(&self, index: u16, sub: u8) -> bool {
        index >= self.lo && index <= self.hi && self.sub.map_or(true, |s| s == sub)
    }

    pub fn as_text(&self) -> String {
        let range = if self.lo == self.hi {
            self.lo.to_string()
        } else {
            format!("{}-{}", self.lo, self.hi)
        };
        match self.sub {
            Some(s) => format!("{range}/{s}"),
            None => {
                if self.lo == 0 && self.hi == u16::MAX {
                    "*".to_string()
                } else {
                    range
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_variants() {
        let all = Selector::parse("*").unwrap();
        assert!(all.matches(0, 0) && all.matches(999, 255));

        let one = Selector::parse("3").unwrap();
        assert!(one.matches(3, 0) && one.matches(3, 7));
        assert!(!one.matches(2, 0));

        let range = Selector::parse("1-5").unwrap();
        assert!(range.matches(1, 0) && range.matches(5, 9));
        assert!(!range.matches(6, 0));

        let point = Selector::parse("3/2").unwrap();
        assert!(point.matches(3, 2));
        assert!(!point.matches(3, 0));

        assert_eq!(Selector::parse("2-4/1").unwrap().as_text(), "2-4/1");
        assert!(Selector::parse("abc").is_none());
    }

    #[test]
    fn capability_roundtrip() {
        let cap = Capability {
            index: 3,
            label: "夹持力".into(),
            qty: 9,
            unit: "N".into(),
            range: (-200.0, 200.0),
            dtype: 4,
            scale_exp: 3,
            accept_types: vec![TypePair::new(4, 3)],
            ..Default::default()
        };
        let back = Capability::decode(&cap.encode_full()).unwrap();
        assert_eq!(back.label, cap.label);
        assert_eq!(back.qty, 9);
        assert_eq!(back.range, (-200.0, 200.0));
        assert_eq!(back.type_pair(), TypePair::new(4, 3));
        let public = Capability::decode(&cap.encode_public()).unwrap();
        assert_eq!(public.range, (f64::MIN, f64::MAX));
        assert_eq!(public.perm, 0);
    }

    /// FR-013：多个硬约束同时不满足时，必须逐条列出，而不是只报第一个。
    #[test]
    fn constraint_misses_lists_all() {
        let cap = Capability {
            index: 1,
            label: "温度".into(),
            qty: 5, // temperature
            unit: "C".into(),
            range: (0.0, 100.0),
            perm: 0,
            ..Default::default()
        };
        let req = Requirement {
            qty: 11, // pressure：量种不符
            unit: "kPa".into(),
            range: (-50.0, 200.0), // 量程未被覆盖
            ..Default::default()
        };
        let misses = constraint_misses(&req, &cap, true);
        assert_eq!(misses.len(), 3);
        assert_eq!(misses[0].field, "qty");
        assert_eq!(misses[0].current, "temperature");
        assert_eq!(misses[0].required, "pressure");
        assert_eq!(misses[1].field, "unit");
        assert_eq!(misses[1].current, "C");
        assert_eq!(misses[1].required, "kPa");
        assert_eq!(misses[2].field, "range");
        assert_eq!(misses[2].current, "[0, 100]");
        assert_eq!(misses[2].required, "[-50, 200]");
    }

    #[test]
    fn index_constraint_survives_descriptor_roundtrip() {
        let cap = Capability::default();
        for index in [None, Some(crate::consts::INDEX_ANY), Some(cap.index), Some(0)] {
            let req = Requirement { index, ..Default::default() };
            let decoded = Requirement::decode(&req.encode()).unwrap();
            for r in [&req, &decoded] {
                if index == Some(0) {
                    let misses = constraint_misses(r, &cap, true);
                    assert_eq!(misses.len(), 1);
                    assert_eq!(misses[0].field, "index");
                    assert_eq!(misses[0].current, "1");
                    assert_eq!(misses[0].required, "0");
                    assert_eq!(matches_public(r, &cap), Err(crate::ErrCode::NoMatch));
                } else {
                    assert!(matches_public(r, &cap).is_ok());
                    assert!(matches(r, &cap).is_ok());
                }
            }
        }
    }

    #[test]
    fn requirement_roundtrip() {
        let req = Requirement {
            label: "力".into(),
            qty: 9,
            unit: "N".into(),
            index: Some(3),
            want_ms: 20,
            stale_ms: 100,
            range: (-50.0, 50.0),
            ..Default::default()
        };
        let back = Requirement::decode(&req.encode()).unwrap();
        assert_eq!(back.index, Some(3));
        assert_eq!(back.want_ms, 20);
        assert_eq!(back.range, (-50.0, 50.0));
    }
    #[test]
    fn purpose_roundtrips_and_is_a_hard_constraint_in_both_views() {
        let mut cap = Capability { purpose: Some("dew_point".into()), ..Default::default() };
        let req = Requirement { purpose: Some("dew_point".into()), ..Default::default() };
        let req = Requirement::decode(&req.encode()).unwrap();
        for encode in [Capability::encode_public, Capability::encode_full] {
            let decoded = Capability::decode(&encode(&cap)).unwrap();
            assert_eq!(decoded.purpose, cap.purpose);
            assert!(matches_public(&req, &decoded).is_ok());
            assert!(matches(&req, &decoded).is_ok());
        }
        for purpose in [None, Some("air_temperature".into()), Some("setpoint".into())] {
            cap.purpose = purpose;
            for public in [true, false] {
                let misses = constraint_misses(&req, &cap, public);
                assert_eq!(misses.len(), 1);
                assert_eq!(misses[0].field, "purpose");
            }
            assert!(matches(&Requirement::default(), &cap).is_ok());
        }
    }

    #[test]
    fn malformed_or_repeated_purpose_is_rejected_in_both_descriptors() {
        for typ in [cap_field::PURPOSE, req_field::PURPOSE] {
            let rejected = |items: Vec<Tlv>| {
                let bytes = crate::tlv::encode_tlvs(&items);
                let bad = if typ == cap_field::PURPOSE {
                    Capability::decode(&bytes).is_err()
                } else { Requirement::decode(&bytes).is_err() };
                assert!(bad);
            };
            for value in [vec![], b"dew point".to_vec(), b"DewPoint".to_vec(),
                          vec![b'a'; 49], vec![255], b"dew_point\0".to_vec()] {
                rejected(vec![Tlv::new(0, 0, typ, value)]);
            }
            let field = Tlv::new(0, 0, typ, b"dew_point".to_vec());
            rejected(vec![field.clone(), field]);
            rejected(vec![Tlv::new(1, 0, typ, b"dew_point".to_vec())]);
        }
        assert!(valid_purpose("vendor.custom_value-2"));
    }

}
