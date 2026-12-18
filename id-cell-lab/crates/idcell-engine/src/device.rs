//! 虚拟设备：能力/需求、六段管道状态机、运行期租约/心跳/发布/抢占。

mod auth;
mod binding;
mod commands;
mod control;
mod data;
mod discovery;
mod group;
mod matching;
mod negotiation;
mod query;
mod session;
mod simulation;

use discovery::descriptor_digest;
use crate::audit::{AuditEntry, audit_op};
use idcell_core::consts::{
    FLAG_COMPRESS, FLAG_ENCRYPT, FLAG_NEEDACK, err_field, ftype, quality, tlv_type,
};
use idcell_core::{
    Capability, Did, ErrCode, Frame, Requirement, TlvWriter, decode_tlvs, decode_value,
    hmac_sha256,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// 点位历史采样（应用层趋势）。
#[derive(Debug, Clone)]
pub struct HistPoint {
    pub t_ms: u64,
    pub value: f64,
    pub quality: u8,
}

pub const HEARTBEAT_MS: u64 = 1000;
pub const LINK_TIMEOUT_MS: u64 = 3000;
pub const DEFAULT_TTL_MS: u32 = 3000;
pub const DEFAULT_ARB: u32 = 1;
/// 查询未收到 REPLY_END 时的兜底超时。
pub const QUERY_TIMEOUT_MS: u64 = 800;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Consumer,
    Provider,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Consumer => "consumer",
            Role::Provider => "provider",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Idle,
    HelloReceived,
    Matched,
    Negotiating,
    Authenticating,
    Authed,
    Binding,
    BindingPrepared,
    Active,
    Stale,
    Failed,
    Closed,
}

impl Stage {
    pub fn name(self) -> &'static str {
        match self {
            Stage::Idle => "idle",
            Stage::HelloReceived => "hello",
            Stage::Matched => "matched",
            Stage::Negotiating => "negotiating",
            Stage::Authenticating => "authenticating",
            Stage::Authed => "authed",
            Stage::Binding => "binding",
            Stage::BindingPrepared => "binding_prepared",
            Stage::Active => "active",
            Stage::Stale => "stale",
            Stage::Failed => "failed",
            Stage::Closed => "closed",
        }
    }

    pub fn is_pipeline_done(self) -> bool {
        matches!(self, Stage::Active | Stage::Stale)
    }
}

#[derive(Debug, Clone)]
pub struct PointSim {
    pub base: f64,
    pub amplitude: f64,
    pub period_ms: u64,
    pub noise: f64,
    pub phase: f64,
    pub seed: u64,
}

/// 控制器行为类型：在通用设备模型（接口链路 + 协议 + 点位）之上叠加的应用层。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogicKind {
    /// 阈值联动：输入点与阈值比较，成立写 on 值，否则写 off 值。
    Threshold,
    /// 聚合计算：对若干输入点求 avg/sum/min/max/count，写入输出点。
    Aggregate,
    /// 温度与相对湿度共同决定的露点。
    DewPoint,
    /// 变化率：单位时间内的变化量（单位/秒）。
    Rate,
    /// 累积量：对输入按时间积分。
    Integral,
}

/// 一条设备行为规则。既支持“算完写本地能力点”，也支持“直接控制远端执行器”。
#[derive(Debug, Clone)]
pub struct LogicRule {
    pub name: String,
    pub kind: LogicKind,
    /// 参与判断/计算的接收点 (index, sub)。
    pub sources: Vec<(u16, u8)>,
    /// 单个输入点的允许来源，前面的设备优先。空列表沿用唯一来源匹配。
    pub source_peers: Vec<Did>,
    pub input_range: Option<(f64, f64)>,
    pub recover_ms: u64,
    /// 备用仍然可用时，允许回切的最大输入偏差。
    pub max_return_delta: Option<f64>,
    /// 连续量输出每秒允许变化的最大绝对值。
    pub max_output_rate: Option<f64>,
    /// 1 > 2 >= 3 < 4 <= 5 == 6 between
    pub op: u8,
    pub threshold: f64,
    pub threshold2: f64,
    pub on_value: f64,
    pub off_value: f64,
    /// 1 avg 2 sum 3 min 4 max 5 count
    pub agg: u8,
    /// 输出目标设备名；为空表示写本设备能力点。
    pub target: String,
    pub output: (u16, u8),
    /// 触发后的最短静默，防止抖振（0 表示不限制）。
    pub min_interval_ms: u64,
    /// 阈值死区：回到阈值以内该幅度才复位。
    pub deadband: f64,
    /// 条件持续多久才动作（ms）。
    pub on_delay_ms: u64,
}

impl LogicRule {
    pub(crate) fn accepts_input(&self, value: f64) -> bool {
        self.input_range.map_or(true, |(lo, hi)| (lo..=hi).contains(&value))
    }
}

#[derive(Debug, Clone, Default)]
pub struct LogicState {
    pub selected_peer: Option<Did>,
    pub recovering: Option<(Did, u64)>,
    pub return_blocked: Option<Did>,
    pub last_sample_ms: Option<u64>,
    pub last_ms: u64,
    pub last_out: Option<f64>,
    /// 变化率/积分用的上一次输入与时刻。
    pub last_in: Option<f64>,
    pub last_in_ms: u64,
    /// 积分累积量。
    pub acc: f64,
    /// 延时确认：候选输出与起始时刻。
    pub pending: Option<f64>,
    pub pending_since: u64,
}

impl Default for PointSim {
    fn default() -> Self {
        PointSim {
            base: 0.0,
            amplitude: 0.0,
            period_ms: 1000,
            noise: 0.0,
            phase: 0.0,
            seed: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PointState {
    pub value: f64,
    pub ts_ms: u64,
    pub quality: u8,
}

#[derive(Debug, Clone)]
pub struct ReceivedValue {
    pub value: f64,
    pub quality: u8,
    pub prov: u8,
    pub received_ms: u64,
    pub stale: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Contract {
    pub binding_id: u32,
    pub session_id: u64,
    pub grant_epoch: u64,
    pub authority_id: u64,
    pub authority_epoch: u64,
    pub member_epoch: u64,
    pub schema_ref: u16,
    pub owner_token: u32,
    pub ttl_ms: u32,
    pub t_pub_ms: u32,
    pub arb: u32,
    pub index: u16,
    pub sub: u8,
    pub perm: u8,
    pub unit: String,
    pub dtype: u8,
    pub scale_exp: u8,
    pub stale_ms: u32,
    /// 协商出的单帧可承载点数（FR-090：单帧可用载荷 ÷ 单点编码长度）。
    pub frame_points: u32,
    /// 参与判定的链路 MTU；0 表示未声明（不限制）。
    pub mtu_bytes: u16,
}

#[derive(Debug, Clone, Default)]
pub struct BindingCache {
    pub binding_id: u32,
    pub desc_version: u32,
    pub desc_crc: u32,
    /// 上一次成功绑定的 session_id；重连时作为 OLD_SESSION 校验，绝不直接复用。
    pub session_id: u64,
    /// 上一次的授权纪元；重连只用于校验，新会话必须使用新纪元。
    pub grant_epoch: u64,
    pub index: u16,
    pub sub: u8,
}

/// 消费者缓存的公共描述视图（FR-006/FR-028）。
#[derive(Debug, Clone)]
pub struct DescCache {
    pub desc_version: u32,
    pub desc_crc: u32,
    pub caps: Vec<Capability>,
}

/// 描述符分片重组缓冲（FR-008/SEC-026）。
#[derive(Debug, Clone)]
pub struct FragBuffer {
    pub desc_version: u32,
    pub desc_crc: u32,
    pub total: usize,
    pub chunks: Vec<Option<Vec<u8>>>,
    pub deadline_ms: u64,
}

/// 单个分片载荷上限：留足 TLV/帧头余量，确保不超过 MAX_FRAME。
pub const DESC_FRAG_BYTES: usize = 512;
/// SEC-044：描述符整体上限 8 KB。
pub const DESC_MAX_BYTES: usize = 8192;
/// SEC-044：能力点条目上限 256。
pub const DESC_MAX_CAPS: usize = 256;
/// 分片重组等待上限；超时丢弃未取全的视图，禁止进入 MATCH。
pub const DESC_FRAG_TIMEOUT_MS: u64 = 1500;

#[derive(Debug, Clone)]
pub struct Lease {
    pub peer: Did,
    pub token: u32,
    pub expires_ms: u64,
    pub index: u16,
    pub sub: u8,
}

/// 协议保留的只读时钟计数服务点（FR-107）。
pub const CLOCK_INDEX: u16 = 0xFE00;

#[derive(Debug, Clone)]
pub struct Session {
    pub peer: Did,
    pub role: Role,
    pub stage: Stage,
    pub txn: u16,
    pub target: Option<(u16, u8)>,
    pub requirement: Option<Requirement>,
    pub peer_caps: Vec<Capability>,
    pub contract: Option<Contract>,
    pub owner_token: u32,
    pub last_rx_ms: u64,
    pub last_hb_ms: u64,
    pub last_pub_ms: u64,
    pub last_pub_ts: Option<u64>,
    pub last_update_ms: u64,
    pub retries: u32,
    pub next_retry_ms: u64,
    pub subscribed: bool,
    pub stale: bool,
    /// 提供方视角：本轮降级是否已主动发过 STALE（FR-042），恢复 GOOD 后复位。
    pub stale_announced: bool,
    pub error: Option<ErrCode>,
    pub nonce: [u8; 16],
    pub bind_phase: u8,
    /// 本次会话是否复用了公共描述缓存（FR-028）。
    pub resumed: bool,
    /// 时钟测量发起时刻（ms），用于算 RTT（FR-109）。
    pub clock_t0_ms: u64,
    /// 读数补偿偏移 θ（ns），仅消费侧使用（FR-110/FR-111）。
    pub clock_offset_ns: i64,
    /// 已建立映射的 epoch；0 表示尚未建立（FR-111）。
    pub clock_epoch: u16,
    /// 偏移不确定度上界（ns）（NFR-062）。
    pub clock_unc_ns: u64,
    /// 提供方视角：重连后是否已补发断链期历史事件（FR-071）。
    pub history_replayed: bool,
    /// 历史补发要携带的原会话号（重连前的 session_id，FR-071）。
    pub history_origin_session: u64,
    /// 历史补发要携带的原授权纪元（重连前的 grant_epoch，FR-071）。
    pub history_origin_epoch: u64,
}

impl Session {
    /// 仅状态点维护当前值的保鲜期限，事件静默和命令空闲都不代表数据失效。
    fn checks_freshness(&self) -> bool {
        self.role == Role::Consumer && !self.stale
            && self.requirement.as_ref().is_some_and(|r| r.kind == idcell_core::consts::kind::STATE)
    }

    pub fn new(peer: Did, role: Role, now: u64) -> Self {
        Session {
            peer,
            role,
            stage: Stage::Idle,
            txn: 0,
            target: None,
            requirement: None,
            peer_caps: Vec::new(),
            contract: None,
            owner_token: 0,
            last_rx_ms: now,
            last_hb_ms: now,
            last_pub_ms: 0,
            last_pub_ts: None,
            last_update_ms: 0,
            retries: 0,
            next_retry_ms: 0,
            subscribed: false,
            stale: false,
            stale_announced: false,
            error: None,
            nonce: [0; 16],
            bind_phase: 0,
            resumed: false,
            clock_t0_ms: 0,
            clock_offset_ns: 0,
            clock_epoch: 0,
            clock_unc_ns: 0,
            history_replayed: false,
            history_origin_session: 0,
            history_origin_epoch: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DeviceCounters {
    pub tx: u64,
    pub rx: u64,
    pub binds_ok: u64,
    pub binds_fail: u64,
    pub retries: u64,
    pub stale_events: u64,
    /// 提供方主动发出的 STALE 帧数（FR-042）。
    pub stale_sent: u64,
    /// 因 nonce 重复被判为重放而拒绝的 AUTH 次数（SEC-008）。
    pub auth_replays: u64,
    /// 发起的时钟读数测量次数（FR-109）。
    pub clock_probes: u64,
    /// 完成/应答的时钟读数次数（FR-108）。
    pub clock_responses: u64,
    /// 因跨 epoch 拒绝读数补偿的次数（FR-111）。
    pub clock_epoch_rejects: u64,
    /// 未确认的发现宣告重试次数（FR-096）。
    pub discover_retries: u64,
    /// 观测到的最大宣告退避间隔（ms），用于验证退避有界（FR-096）。
    pub discover_backoff_max_ms: u64,
    /// 因被依赖点失效而进入降级态的能力点数（FR-010）。
    pub dep_degraded: u64,
    pub session_timeouts: u64,
    /// 主动声明离线时发出的 OFFLINE 帧数（FR-046）。
    pub offline_sent: u64,
    /// 收到的 OFFLINE 按原因码归类计数（NFR-042）。
    pub offline_reason_counts: [u64; 8],
    pub writes_ok: u64,
    pub writes_rejected: u64,
    /// MATCH 拒绝时逐条写出的未满足约束数（FR-013）。
    pub match_miss_records: u64,
    /// 订阅数达到 load_cap 被拒的次数（FR-036/NFR-014）。
    pub sub_rejects: u64,
    pub events_rx: u64,
    pub reads_rx: u64,
    pub asleep_drops: u64,
    /// 发起的查询数
    pub queries_sent: u64,
    /// 收到的 REPLY 条数
    pub replies_rx: u64,
    /// 作为提供者应答的查询数
    pub queries_answered: u64,
    /// 查询超时次数
    pub query_timeouts: u64,
    /// 未实现帧类型/未支持标志被拒绝的次数
    pub proto_rejects: u64,
    /// 断链重连时复用绑定与描述缓存的次数（FR-028）。
    pub resumes_ok: u64,
    /// 行为规则命中次数
    pub logic_fired: u64,
    /// 可靠组播轮次（完成或超时）
    pub group_rounds: u64,
    /// 全部期望成员按时应答
    pub group_ok: u64,
    /// 有成员缺席
    pub group_missing: u64,
    /// 组声明/组播被拒（缺 group_epoch/成员判据、纪元不匹配）
    pub group_rejects: u64,
    /// CONFIG 成功应用
    pub config_ok: u64,
    /// CONFIG 因权限不足被拒（E_PERM）
    pub config_rejects: u64,
    /// 已发出的 RENEGOTIATE 通知（提供方侧）
    pub reneg_sent: u64,
    /// 已接受并生效的 RENEGOTIATE（消费方侧，SEC-025 HMAC 校验通过）
    pub reneg_ok: u64,
    /// 已下发的 CMD（消费方）
    pub cmds_sent: u64,
    /// 已受理的 CMD（提供方，已回 ACK）
    pub commands_rx: u64,
    /// 收到的命令受理 ACK（消费方，FR-039 第一段）
    pub cmd_acks: u64,
    /// 已发出的 DONE（提供方，FR-039 第三段）
    pub done_sent: u64,
    /// 收到的 DONE（消费方）
    pub done_rx: u64,
    /// DONE 报告执行失败的次数（FR-039：失败必须在 DONE 中给出原因）
    pub done_errors: u64,
    /// CMD 被拒次数（不可执行/无有效租约/缺意图）
    pub cmd_rejects: u64,
    /// 已发出的描述符分片（提供方）
    pub desc_frag_tx: u64,
    /// 已收到的描述符分片（消费方）
    pub desc_frag_rx: u64,
    /// 描述符分片重组并通过整体校验的次数
    pub desc_reassemble_ok: u64,
    /// 描述符整体校验失败/分片非法（SEC-026）
    pub desc_crc_errors: u64,
    /// 描述符超出 8KB/256 点上限被明确拒绝（SEC-044）
    pub desc_oversize: u64,
    /// 已发出的链路级 ACK（NFR-026）
    pub link_ack_tx: u64,
    /// 因链路重传导致的重复帧被去重丢弃的次数
    pub dup_drops: u64,
    /// 已发起的入网/配网请求（消费方）
    pub provision_sent: u64,
    /// 执行器动作次数（含中途改目标）
    pub actuator_moves: u64,
    /// 设备状态机迁移次数
    pub state_changes: u64,
    /// 报警产生 / 复位次数
    pub alarms_raised: u64,
    pub alarms_cleared: u64,
    /// 高报警持续越限后升级为高高报警的次数
    pub alarms_escalated: u64,
    /// 入网完成次数（提供方受理 / 消费方应用各计一次）
    pub provision_ok: u64,
    /// 入网被拒（会话未 active、HMAC 失败、组号非法）
    pub provision_rejects: u64,
    /// WRITE 携带来源单位并完成应用层换算（conv_class + accept_units）。
    pub writes_converted: u64,
    /// WRITE 单位不可换算被拒（量种不符/未知单位/未声明）。
    pub writes_unit_rejected: u64,
    /// 通信失效后执行失效安全动作的次数（fail_action）。
    pub fail_safe_actions: u64,
    /// 因保持/触发语义（稳定保持、按需、未变化）抑制的发布次数。
    pub hold_suppressed: u64,
    /// 已补发的断链期历史事件数（提供方，FR-071）。
    pub history_replayed: u64,
    /// 已接受的历史补发事件数（消费方，只进历史路径，FR-071）。
    pub history_rx: u64,
    /// 未标 history 标志却携带历史元数据而被拒绝的事件数（FR-071）。
    pub history_rejects: u64,
}

/// 单条查询应答（发起方聚合用）。
#[derive(Debug, Clone)]
pub struct QueryReply {
    pub from: Did,
    pub index: u16,
    pub sub: u8,
    pub label: String,
    pub value: f64,
    pub quality: u8,
    pub at_ms: u64,
}

/// 一次查询会话：发出 QUERY 后聚合多提供者的 REPLY。
#[derive(Debug, Clone)]
pub struct QuerySession {
    pub id: u32,
    pub selector: String,
    pub mode: u8,
    pub started_ms: u64,
    pub deadline_ms: u64,
    /// 已知的期望回复总数（各提供者 REPLY_COUNT 之和）。
    pub expected: u32,
    /// 已贡献过应答的提供者集合，用于累加 expected。
    pub providers: BTreeSet<Did>,
    pub replies: Vec<QueryReply>,
    /// 已收到 REPLY_END 的提供者数。
    pub ended: u32,
    pub done: bool,
}

/// 一轮可靠组播：预期成员、已应答成员与截止时刻（FR-070）。
#[derive(Debug, Clone)]
pub struct GroupRound {
    pub gid: u16,
    pub txn: u16,
    pub expected: BTreeSet<Did>,
    pub responders: BTreeSet<Did>,
    pub deadline_ms: u64,
    pub epoch: u32,
}

/// 已受理但尚未完成的命令（FR-039：ACK 表示受理，DONE 表示执行完成）。
#[derive(Debug, Clone)]
pub struct PendingCmd {
    pub peer: Did,
    pub txn: u16,
    pub command_id: u64,
    pub arg: f64,
    pub(crate) context: commands::CommandContext,
    pub index: u16,
    pub sub: u8,
    pub due_ms: u64,
    pub deadline_ms: u64,
    pub token: u32,
    pub binding_id: u32,
    pub session_id: u64,
    pub request: Vec<u8>,
    pub fail: bool,
    pub reason: String,
}

/// 执行器物理模型：写入不是瞬时到位，而是按行程时间或变化速率逼近目标。
#[derive(Debug, Clone)]
pub struct Actuator {
    /// 全行程时间（ms），rate=0 时使用。
    pub travel_ms: u32,
    /// 变化速率（单位/秒），>0 时优先于 travel_ms。
    pub rate: f64,
    /// 最小保持接通时间（ms），防止频繁启停；0 表示不限制。
    pub min_on_ms: u64,
    /// 最小保持断开时间（ms）。
    pub min_off_ms: u64,
    /// 上电初始位置；None 表示沿用点位初值。
    pub initial: Option<f64>,
}

impl Default for Actuator {
    fn default() -> Self {
        Actuator {
            travel_ms: 0,
            rate: 0.0,
            min_on_ms: 0,
            min_off_ms: 0,
            initial: None,
        }
    }
}

/// 设备运行状态机：启动自检 → 就绪 → 运行；链路/电源异常时降级或故障。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    Boot,
    Ready,
    Run,
    Degraded,
    Fault,
}

impl DeviceState {
    pub fn name(self) -> &'static str {
        match self {
            DeviceState::Boot => "boot",
            DeviceState::Ready => "ready",
            DeviceState::Run => "run",
            DeviceState::Degraded => "degraded",
            DeviceState::Fault => "fault",
        }
    }
}

/// 执行器的运行时进度。
#[derive(Debug, Clone)]
pub struct ActState {
    pub target: f64,
    pub from: f64,
    pub start_ms: u64,
    pub end_ms: u64,
    /// 最近一次通断切换完成的时刻（用于最小保持时间）。
    pub last_switch_ms: u64,
}

/// 采集通道故障注入：卡值、失效、漂移、跳变。
#[derive(Debug, Clone)]
pub struct SensorFault {
    /// 1=卡值 2=失效 3=漂移 4=跳变
    pub mode: u8,
    /// 漂移速率（单位/秒）或跳变偏移量。
    pub value: f64,
    pub at_ms: u64,
    pub last_ms: u64,
    /// 漂移累计量。
    pub acc: f64,
}

/// 点位报警定义：高高/高/低/低低 + 死区 + 判定延时。
#[derive(Debug, Clone)]
pub struct AlarmDef {
    pub index: u16,
    pub sub: u8,
    pub hh: f64,
    pub h: f64,
    pub l: f64,
    pub ll: f64,
    /// 死区：回到阈值以内该幅度才复位，避免抖动。
    pub deadband: f64,
    /// 条件持续多久才确认报警（ms）。
    pub delay_ms: u64,
    /// 高报警持续该时长后升级为高高报警（0 表示不升级）。
    pub escalate_ms: u64,
}

impl Default for AlarmDef {
    fn default() -> Self {
        AlarmDef {
            index: 1,
            sub: 0,
            hh: f64::INFINITY,
            h: f64::INFINITY,
            l: f64::NEG_INFINITY,
            ll: f64::NEG_INFINITY,
            deadband: 0.0,
            delay_ms: 0,
            escalate_ms: 0,
        }
    }
}

/// 报警等级：0=正常 1=低低 2=低 3=高 4=高高。
#[derive(Debug, Clone, Default)]
pub struct AlarmState {
    pub level: u8,
    /// 候选等级与起始时刻（延时判定用）。
    pub pending: u8,
    pub pending_since: u64,
    pub since_ms: u64,
    /// 本次高报警是否已升级为高高，避免重复计数。
    pub escalated: bool,
}

#[derive(Debug, Clone)]
pub struct DeviceSpec {
    pub name: String,
    pub did: Did,
    pub caps: Vec<Capability>,
    pub reqs: Vec<Requirement>,
    /// 设备收到有效 WRITE 后允许维持目标的最长时长，未配置的点不计时。
    pub target_timeouts: BTreeMap<(u16, u8), u32>,
    /// 安装配置按需求序号约束候选设备，未指定时沿用普通描述符匹配。
    pub required_objects: BTreeMap<usize, String>,
    pub source_objects: BTreeMap<(Did, u16, u8), String>,
    pub key: Vec<u8>,
    pub group: u16,
    pub start_ms: u64,
    /// 启动自检时长（ms）：在此期间设备不发现、不发布、不应答。
    pub boot_ms: u32,
    pub sims: BTreeMap<(u16, u8), PointSim>,
    pub link_min_ms: u32,
    /// 链路画像声明的单帧字节上限；0 表示未声明（FR-090）。
    pub link_mtu: u16,
    pub preempt: bool,
    /// 允许作为网关转发其它设备的帧（多跳中继）。
    pub relay: bool,
    /// 协议档：0=STD（默认），1=RT（实时）。写入帧头 PROF 字段。
    pub prof: u8,
    /// 共享总线主站：轮询窗口内只有主站能主动发起，从站需被点名后应答。
    pub bus_master: bool,
    /// 共享总线发送优先级（0 最高，默认 16）：参与 CAN 仲裁。
    pub bus_priority: u8,
    /// 应用层行为规则（计算 / 数据使用）。
    pub rules: Vec<LogicRule>,
    /// 执行器物理模型：按能力点索引。
    pub actuators: BTreeMap<(u16, u8), Actuator>,
    /// 点位报警定义。
    pub alarms: Vec<AlarmDef>,
    /// 点位历史缓存深度（每条点位保留的采样数）。
    pub hist_cap: u32,
    /// 声明 time-probe profile：提供只读时钟服务点 0xFE00（FR-107）。
    pub time_probe: bool,
    /// 时钟计数节拍（ns），由设备声明；默认 1 ms（FR-108）。
    pub clock_tick_ns: u32,
}

impl DeviceSpec {
    pub fn new(name: &str, did: Did) -> Self {
        DeviceSpec {
            name: name.to_string(),
            did,
            caps: Vec::new(),
            reqs: Vec::new(),
            target_timeouts: BTreeMap::new(),
            required_objects: BTreeMap::new(),
            source_objects: BTreeMap::new(),
            key: b"idcell-lab-key".to_vec(),
            group: 0,
            start_ms: 0,
            boot_ms: 0,
            sims: BTreeMap::new(),
            link_min_ms: 1,
            link_mtu: 0,
            preempt: false,
            relay: false,
            prof: 0,
            bus_master: false,
            bus_priority: 16,
            rules: Vec::new(),
            actuators: BTreeMap::new(),
            alarms: Vec::new(),
            hist_cap: 240,
            time_probe: false,
            clock_tick_ns: 1_000_000,
        }
    }
}

#[derive(Debug, Clone)]
pub enum Action {
    Send { to: Did, frame: Frame },
    Trace {
        kind: &'static str,
        peer: Did,
        detail: String,
    },
    /// 规则命中后向远端设备下发写入（由 World 解析目标名并复用 WRITE 流程）。
    LogicWrite {
        target: String,
        index: u16,
        sub: u8,
        value: f64,
        intent: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunMode {
    Consumer,
    Provider,
    Both,
}

pub struct Device {
    pub id: usize,
    pub name: String,
    pub did: Did,
    pub group: u16,
    pub key: Vec<u8>,
    pub caps: Vec<Capability>,
    pub reqs: Vec<Requirement>,
    /// 设备收到有效 WRITE 后允许维持目标的最长时长，未配置的点不计时。
    pub target_timeouts: BTreeMap<(u16, u8), u32>,
    /// 安装配置按需求序号约束候选设备，未指定时沿用普通描述符匹配。
    pub required_objects: BTreeMap<usize, String>,
    pub source_objects: BTreeMap<(Did, u16, u8), String>,
    pub link_min_ms: u32,
    /// 链路画像声明的单帧字节上限；0 表示未声明（FR-090）。
    pub link_mtu: u16,
    pub start_ms: u64,
    pub awake: bool,
    pub rx_on: bool,
    pub presence: u8,
    pub publishing: bool,
    /// 设备电源：断电后停止一切收发、发布与定时行为，重新上电后恢复。
    pub powered: bool,
    pub seq: u16,
    pub txn: u16,
    pub counters: DeviceCounters,
    pub points: BTreeMap<(u16, u8), PointState>,
    pub sims: BTreeMap<(u16, u8), PointSim>,
    pub sessions: BTreeMap<Did, Session>,
    pub recv: BTreeMap<(Did, u16, u8), ReceivedValue>,
    pub owner: Option<Lease>,
    pub next_token: u32,
    pub discovery_started: bool,
    pub last_discover_ms: u64,
    /// 首次宣告前的随机抖动（ms），由 DID 派生（FR-096）。
    pub discover_jitter_ms: u64,
    /// 连续未确认的宣告次数，用于截断指数退避（FR-096）。
    pub discover_attempt: u32,
    /// 当前处于「依赖失效」状态的点位（FR-010），用于只在状态跃迁时计数。
    pub dep_bad: BTreeSet<(u16, u8)>,
    pub pending_preempt: Option<Did>,
    pub discover_seen: BTreeMap<Did, (u16, u64)>,
    pub mode: RunMode,
    pub preempt: bool,
    /// 网关中继能力（World 路由用它决定是否允许作为中间跳）。
    pub relay: bool,
    /// 协议档：0=STD，1=RT；写到出站帧头的 PROF 字节。
    pub prof: u8,
    /// 共享总线主站标记（World 的轮询仲裁使用）。
    pub bus_master: bool,
    /// 共享总线发送优先级（0 最高）。
    pub bus_priority: u8,
    /// 运行状态机与自检时长。
    pub state: DeviceState,
    pub state_since: u64,
    pub boot_ms: u32,
    /// 执行器模型与当前运动状态。
    pub actuators: BTreeMap<(u16, u8), Actuator>,
    pub act_states: BTreeMap<(u16, u8), ActState>,
    pub(crate) target_deadlines: BTreeMap<(u16, u8), u64>,
    /// 采集通道故障注入。
    pub sensor_faults: BTreeMap<(u16, u8), SensorFault>,
    /// 报警定义与当前等级。
    pub alarms: Vec<AlarmDef>,
    pub alarm_states: BTreeMap<(u16, u8), AlarmState>,
    /// 点位历史环形缓存。
    pub hist: BTreeMap<(u16, u8), VecDeque<HistPoint>>,
    pub hist_cap: u32,
    /// 见 `DeviceSpec::time_probe`（FR-107）。
    pub time_probe: bool,
    /// 时钟计数节拍（ns），默认 1 ms（FR-108）。
    pub clock_tick_ns: u32,
    /// 计数纪元：上电/计数初始化时递增（FR-108）。
    pub clock_epoch: u16,
    /// 已用鉴权 nonce → 到期时刻。
    /// 应用层行为规则与运行状态（规则触发节流 / 上次输出）。
    pub rules: Vec<LogicRule>,
    pub logic_state: Vec<LogicState>,
    /// 本端发起的查询会话（以 QUERY_ID 为键）。
    pub queries: BTreeMap<u32, QuerySession>,
    pub next_query_id: u32,
    /// 公共描述视图版本与摘要（FR-006），HELLO/AUTH/NEGOTIATE 中保持一致。
    pub desc_version: u32,
    pub desc_crc: u32,
    /// 稳定绑定缓存：同一 peer/能力点在描述未变时复用 binding_id（FR-028）。
    pub bindings: BTreeMap<(Did, u16, u8), BindingCache>,
    /// 消费者缓存的公共描述视图，重连时跳过重复拉取（FR-028）。
    pub desc_cache: BTreeMap<Did, DescCache>,
    /// 描述符分片重组缓冲（FR-008）。
    pub desc_frag: BTreeMap<Did, FragBuffer>,
    /// 授权纪元计数器：每次绑定都递增，旧纪元不得恢复。
    pub grant_epoch: u64,
    /// 当前可靠组播轮次（None 表示没有等待成员的组声明）。
    pub group_pending: Option<GroupRound>,
    /// 本机成员关系纪元；组声明中的 group_epoch 必须与之一致。
    pub group_epoch: u32,
    /// 已受理、等待执行完成的命令（提供方侧）。
    pub pending_cmds: Vec<PendingCmd>,
    sent_cmds: BTreeMap<(Did, u64), commands::SentCmd>,
    completed_cmds: BTreeMap<(Did, u32, u64, u64), (Vec<u8>, Vec<u8>)>,
    /// 命令编号计数器（COMMAND_ID）。
    pub next_cmd_id: u64,
    /// 已消费的鉴权 nonce → 到期时刻；重放同一 nonce 直接拒绝（SEC-008）。
    pub used_nonces: BTreeMap<[u8; 16], u64>,
    /// 控制面重复帧去重表：`(对端, TXN, 类型, 分片号)` → 首次处理时刻。
    /// 分片号参与键：同一 TXN 的多片 HELLO 是不同帧，不能被去重。
    pub dup_seen: BTreeMap<(Did, u16, u8, u8), u64>,
    /// 上一次处理该请求时的应答帧；重复请求只重放应答，不重复改变状态。
    pub dup_reply: BTreeMap<(Did, u16, u8, u8), Vec<(Did, Frame)>>,
    /// 最近一次收到的离线原因码（NFR-042）；None 表示从未收到 OFFLINE。
    pub last_offline_reason: Option<u8>,
    /// 最近一次 OFFLINE 携带的“最后一次成功交互时刻”（ms）（NFR-042）。
    pub last_offline_ok_ms: u64,
    /// 安全审计环形记录（SEC-049）。
    pub audit: Vec<AuditEntry>,
    pub audit_cap: usize,
    /// 模拟审计写入失败：只计数、不阻断业务（SEC-051）。
    pub audit_write_fail: bool,
    pub audit_failures: u64,
}

impl Device {
    pub fn new(id: usize, spec: DeviceSpec, mode: RunMode) -> Self {
        let (desc_version, desc_crc) = descriptor_digest(&spec.caps);
        let mut points = BTreeMap::new();
        for cap in &spec.caps {
            // 可写点也要有点位状态，否则 WRITE 无处落地；初值取模拟量在 t=0 的值。
            let initial = spec
                .sims
                .get(&(cap.index, cap.sub))
                .map(|s| s.base + s.amplitude * s.phase.sin())
                .unwrap_or(0.0);
            points.insert(
                (cap.index, cap.sub),
                PointState {
                    value: initial,
                    ts_ms: 0,
                    quality: quality::GOOD,
                },
            );
        }
        // 有优先来源的派生点在首次取得合格读数之前不可用。
        for rule in &spec.rules {
            if (!rule.source_peers.is_empty() || matches!(rule.kind, LogicKind::DewPoint))
                && rule.target.is_empty() {
                if let Some(p) = points.get_mut(&rule.output) {
                    p.quality = quality::BAD;
                }
            }
        }
        // 执行器声明的初始位置覆盖点位初值（如阀门上电停在全关/全开）。
        for (key, act) in &spec.actuators {
            if let Some(v) = act.initial {
                if let Some(p) = points.get_mut(key) {
                    p.value = v;
                }
            }
        }
        Device {
            id,
            name: spec.name,
            did: spec.did,
            group: spec.group,
            key: spec.key,
            caps: spec.caps,
            reqs: spec.reqs,
            target_timeouts: spec.target_timeouts,
            target_deadlines: BTreeMap::new(),
            required_objects: spec.required_objects,
            source_objects: spec.source_objects,
            link_min_ms: spec.link_min_ms,
            link_mtu: spec.link_mtu,
            start_ms: spec.start_ms,
            awake: true,
            rx_on: true,
            presence: 0,
            publishing: true,
            powered: true,
            seq: 0,
            txn: 0,
            counters: DeviceCounters::default(),
            points,
            sims: spec.sims,
            sessions: BTreeMap::new(),
            recv: BTreeMap::new(),
            owner: None,
            next_token: 0x4A11_0001,
            discovery_started: false,
            last_discover_ms: 0,
            discover_jitter_ms: spec
                .did
                .to_u64()
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .rotate_right(17)
                % 400,
            discover_attempt: 0,
            dep_bad: BTreeSet::new(),
            pending_preempt: None,
            discover_seen: BTreeMap::new(),
            mode,
            preempt: spec.preempt,
            relay: spec.relay,
            prof: spec.prof,
            bus_master: spec.bus_master,
            bus_priority: spec.bus_priority,
            state: DeviceState::Ready,
            state_since: 0,
            boot_ms: spec.boot_ms,
            actuators: spec.actuators,
            act_states: BTreeMap::new(),
            sensor_faults: BTreeMap::new(),
            alarms: spec.alarms,
            alarm_states: BTreeMap::new(),
            hist: BTreeMap::new(),
            hist_cap: spec.hist_cap,
            time_probe: spec.time_probe,
            clock_tick_ns: spec.clock_tick_ns.max(1),
            clock_epoch: 1,
            logic_state: vec![LogicState::default(); spec.rules.len()],
            rules: spec.rules,
            queries: BTreeMap::new(),
            next_query_id: 1,
            desc_version,
            desc_crc,
            bindings: BTreeMap::new(),
            desc_cache: BTreeMap::new(),
            desc_frag: BTreeMap::new(),
            grant_epoch: 1,
            group_pending: None,
            group_epoch: 1,
            pending_cmds: Vec::new(),
            sent_cmds: BTreeMap::new(),
            completed_cmds: BTreeMap::new(),
            next_cmd_id: 1,
            used_nonces: BTreeMap::new(),
            dup_seen: BTreeMap::new(),
            dup_reply: BTreeMap::new(),
            last_offline_reason: None,
            last_offline_ok_ms: 0,
            audit: Vec::new(),
            audit_cap: 4096,
            audit_write_fail: false,
            audit_failures: 0,
        }
    }

    // WRITE 与 CMD 使用同一编号空间。零保留给无效请求。
    fn next_command_id(&mut self) -> u64 {
        let id = self.next_cmd_id.max(1);
        self.next_cmd_id = id.wrapping_add(1).max(1);
        id
    }

    fn next_txn(&mut self) -> u16 {
        self.txn = self.txn.wrapping_add(1);
        if self.txn == 0 {
            self.txn = 1;
        }
        self.txn
    }

    fn frame(&mut self, now: u64, ft: u8, to: Did, txn: u16, payload: Vec<u8>) -> Action {
        self.frame_flags(now, ft, to, txn, payload, 0)
    }

    fn frame_flags(
        &mut self,
        now: u64,
        ft: u8,
        to: Did,
        txn: u16,
        payload: Vec<u8>,
        flags: u8,
    ) -> Action {
        self.seq = self.seq.wrapping_add(1);
        self.counters.tx += 1;
        let frame = Frame::new(ft)
            .seq(self.seq)
            .txn(txn)
            .route(self.did, to)
            .group(self.group)
            .at_us(now.saturating_mul(1000))
            .with_payload(payload);
        let mut frame = frame;
        frame.flags = flags;
        // 控制面帧一律要求链路确认，供 NFR-026 的有界重传使用；业务数据面不强制。
        if matches!(
            ft,
            ftype::HELLO | ftype::MATCH | ftype::NEGOTIATE | ftype::AUTH | ftype::BIND
        ) {
            frame.flags |= FLAG_NEEDACK;
        }
        frame.prof = self.prof;
        Action::Send { to, frame }
    }

    fn trace(&self, kind: &'static str, peer: Did, detail: impl Into<String>) -> Action {
        Action::Trace {
            kind,
            peer,
            detail: detail.into(),
        }
    }

    pub fn cap(&self, index: u16, sub: u8) -> Option<&Capability> {
        self.caps.iter().find(|c| c.index == index && c.sub == sub)
    }

    pub fn session(&self, peer: Did) -> Option<&Session> {
        self.sessions.get(&peer)
    }

    pub fn active_sessions(&self) -> impl Iterator<Item = &Session> {
        self.sessions.values().filter(|s| s.stage == Stage::Active)
    }

    pub fn point_snapshot(&self) -> Vec<(u16, u8, String, f64, u8, u64)> {
        self.points
            .iter()
            .map(|((idx, sub), p)| {
                let label = self
                    .cap(*idx, *sub)
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                (*idx, *sub, label, p.value, p.quality, p.ts_ms)
            })
            .collect()
    }

    // ------------------------------------------------------------ 周期驱动

    pub fn tick(&mut self, now: u64) -> Vec<Action> {
        let mut out = Vec::new();
        if !self.powered {
            return out;
        }
        // 启动自检期间不发现、不发布、不应答（仍保留点位初值）。
        if now < self.start_ms.saturating_add(self.boot_ms as u64) {
            self.state = DeviceState::Boot;
            self.state_since = now;
            return out;
        }
        self.check_target_deadlines(now, &mut out);
        self.update_actuators(now);
        self.update_simulated_points(now);
        self.update_alarms(now);
        self.update_state(now);
        if self.awake && self.rx_on {
            self.maybe_discover(now, &mut out);
        }
        self.check_retries(now, &mut out);
        self.check_heartbeats(now, &mut out);
        self.check_leases(now, &mut out);
        self.refresh_dep_state();
        self.check_consumer_stale(now, &mut out);
        self.check_provider_stale(now, &mut out);
        self.check_queries(now, &mut out);
        self.check_desc_frag(now, &mut out);
        self.check_groups(now, &mut out);
        self.check_commands(now, &mut out);
        self.publish_due(now, &mut out);
        out
    }

    /// 事件驱动的下一次唤醒时刻（毫秒绝对时间）。
    ///
    /// 返回 `None` 表示设备当前没有任何内部定时任务（休眠、或无会话且无需发现），
    /// 世界不会为它排事件队列，从而避免固定 tick 的空转扫描。
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut push = |t: u64| {
            // 已经过期的定时器立刻生效，但至少推进 1ms，避免同刻自激
            let t = t.max(now + 1);
            if best.map_or(true, |b| t < b) {
                best = Some(t);
            }
        };

        if !self.powered {
            return None;
        }
        if let Some(deadline) = self.target_deadlines.values().min() {
            push(*deadline);
        }
        if !self.awake {
            return best;
        }
        let boot_at = self.start_ms.saturating_add(self.boot_ms as u64);
        if now < boot_at {
            push(boot_at);
        }

        // 发现：没有存活消费者会话时按 1s 重发
        let consumer_mode = matches!(self.mode, RunMode::Consumer | RunMode::Both);
        if consumer_mode && !self.reqs.is_empty() && self.rx_on {
            if self.has_unmet_requirement() {
                if self.discovery_started {
                    push(self.last_discover_ms + self.discover_interval());
                } else {
                    push(self.start_ms + self.discover_jitter_ms);
                }
            }
        }

        for s in self.sessions.values() {
            match s.stage {
                Stage::Matched
                | Stage::Negotiating
                | Stage::Authenticating
                | Stage::Binding
                | Stage::BindingPrepared => {
                    if s.next_retry_ms != 0 {
                        push(s.next_retry_ms);
                    }
                }
                Stage::Active => {
                    push(s.last_rx_ms + LINK_TIMEOUT_MS + 1);
                    push(s.last_hb_ms + HEARTBEAT_MS);
                    if s.subscribed && (s.role == Role::Consumer || self.publishing) {
                        if let Some(c) = s.contract.as_ref() {
                            push(s.last_pub_ms + c.t_pub_ms.max(1) as u64);
                        }
                    }
                    if s.checks_freshness() {
                        let stale_after = s
                            .contract
                            .as_ref()
                            .map(|c| c.stale_ms)
                            .filter(|v| *v > 0)
                            .unwrap_or(500) as u64;
                        if s.last_update_ms != 0 {
                            push(s.last_update_ms + stale_after + 1);
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some(o) = self.owner.as_ref() {
            push(o.expires_ms);
        }
        for a in self.act_states.values() {
            push(a.end_ms);
            if a.start_ms > now {
                push(a.start_ms);
            }
        }
        for q in self.queries.values() {
            if !q.done {
                push(q.deadline_ms);
            }
        }
        if let Some(g) = self.group_pending.as_ref() {
            push(g.deadline_ms);
        }
        if let Some(t) = self.pending_cmds.iter().map(|c| c.due_ms.min(c.deadline_ms))
            .chain(self.sent_cmds.values().map(|c| c.expires_ms)).min() {
            push(t);
        }
        if let Some(t) = self.desc_frag.values().map(|b| b.deadline_ms).min() {
            push(t);
        }
        best
    }

    /// 运行状态机：电源/自检/链路状态决定 Boot/Ready/Run/Degraded/Fault。
    fn update_state(&mut self, now: u64) {
        let active = self
            .sessions
            .values()
            .any(|s| s.stage == Stage::Active && s.error.is_none());
        let degraded = self
            .sessions
            .values()
            .any(|s| s.error.is_some() || s.stage == Stage::Stale);
        let next = if !self.powered {
            DeviceState::Fault
        } else if now < self.start_ms.saturating_add(self.boot_ms as u64) {
            DeviceState::Boot
        } else if !self.awake || !self.rx_on || degraded {
            DeviceState::Degraded
        } else if active {
            DeviceState::Run
        } else {
            DeviceState::Ready
        };
        if next != self.state {
            self.state = next;
            self.state_since = now;
            self.counters.state_changes += 1;
        }
    }

    /// 外部事件（断电/休眠/接收关闭）后刷新状态机，保证面板立即反映。
    pub fn refresh_state(&mut self, now: u64) {
        self.update_state(now);
    }

    // ------------------------------------------------------------ 接收

    pub fn on_frame(&mut self, now: u64, f: Frame) -> Vec<Action> {
        self.on_link_frame(now, f, crate::link::LinkLimits::default())
    }

    pub(crate) fn on_link_frame(
        &mut self, now: u64, f: Frame, limits: crate::link::LinkLimits,
    ) -> Vec<Action> {
        self.on_frame_inner(now, f, true, limits)
    }

    /// 攻击者重放：跳过链路去重，直接进入协议处理，由 nonce 表判定（SEC-008）。
    pub fn on_frame_replay(&mut self, now: u64, f: Frame) -> Vec<Action> {
        self.on_frame_inner(now, f, false, crate::link::LinkLimits::default())
    }

    fn on_frame_inner(
        &mut self, now: u64, f: Frame, dedup: bool, limits: crate::link::LinkLimits,
    ) -> Vec<Action> {
        let mut out = Vec::new();
        self.counters.rx += 1;
        if !self.powered {
            self.counters.asleep_drops += 1;
            out.push(self.trace(
                "power_off",
                f.src,
                format!("未上电，丢弃 {}", ftype::name(f.frame_type)),
            ));
            return out;
        }

        if !self.awake || !self.rx_on {
            self.counters.asleep_drops += 1;
            out.push(self.trace(
                "asleep",
                f.src,
                format!("休眠/接收关闭，丢弃 {}", ftype::name(f.frame_type)),
            ));
            return out;
        }
        let peer = f.src;
        if let Some(sess) = self.sessions.get_mut(&peer) {
            sess.last_rx_ms = now;
        }
        // 未协商的加密/压缩不能静默按明文处理，显式拒绝。
        let unsupported = f.flags & (FLAG_ENCRYPT | FLAG_COMPRESS);
        if unsupported != 0 {
            self.counters.proto_rejects += 1;
            self.send_error(
                now,
                peer,
                ErrCode::Unsafe,
                "未协商的加密/压缩标志",
                &mut out,
            );
            out.push(self.trace(
                "proto_reject",
                peer,
                format!("拒绝未支持标志 0x{:02X}", unsupported),
            ));
            return out;
        }
        // 链路级确认（NFR-026）：带 NEEDACK 的数据帧由接收方先回链路 ACK，与业务类型解耦。
        if f.flags & FLAG_NEEDACK != 0 && f.frame_type != ftype::ACK {
            let mut w = TlvWriter::new();
            w.field_u8(tlv_type::LINK_ACK, 1);
            out.push(self.frame(now, ftype::ACK, f.src, f.txn, w.finish()));
            self.counters.link_ack_tx += 1;
        }
        // 链路重传会带来重复帧：控制面同一 (对端, TXN, 类型) 只处理一次，
        // 重复请求仅重放上次应答，既不回退状态也不重复计数。
        let mut dup_key = None;
        if dedup && f.flags & FLAG_NEEDACK != 0 && f.frame_type != ftype::CMD {
            let frag = decode_tlvs(&f.payload)
                .ok()
                .and_then(|t| get_u8(&t, tlv_type::DESC_FRAG_IDX))
                .unwrap_or(0);
            let key = (peer, f.txn, f.frame_type, frag);
            if let Some(t) = self.dup_seen.get(&key) {
                if now.saturating_sub(*t) <= 3000 {
                    self.counters.dup_drops += 1;
                    if let Some(replies) = self.dup_reply.get(&key).cloned() {
                        for (to, frame) in replies {
                            out.push(Action::Send { to, frame });
                        }
                    }
                    return out;
                }
            }
            self.dup_seen.insert(key, now);
            dup_key = Some(key);
            if self.dup_seen.len() > 512 {
                let cutoff = now.saturating_sub(5000);
                self.dup_seen.retain(|_, t| *t >= cutoff);
            }
        }
        let before = out.len();
        match f.frame_type {
            ftype::DISCOVER => self.on_discover(now, &f, &mut out),
            ftype::HELLO => self.on_hello(now, &f, &mut out),
            ftype::MATCH => self.on_match(now, &f, &mut out),
            ftype::NEGOTIATE => self.on_negotiate(now, &f, limits, &mut out),
            ftype::AUTH => self.on_auth(now, &f, &mut out),
            ftype::BIND => self.on_bind(now, &f, &mut out),
            ftype::READ => self.on_read(now, &f, &mut out),
            ftype::WRITE => self.on_write(now, &f, &mut out),
            ftype::SUBSCRIBE => self.on_subscribe(now, &f, &mut out),
            ftype::UNSUB => {
                if let Some(sess) = self.sessions.get_mut(&peer) {
                    sess.subscribed = false;
                }
            }
            ftype::EVENT => self.on_event(now, &f, &mut out),
            ftype::GROUP => self.on_group(now, &f, &mut out),
            ftype::CONFIG => self.on_config(now, &f, &mut out),
            ftype::CMD => self.on_cmd(now, &f, &mut out),
            ftype::DONE => self.on_command_receipt(now, &f, &mut out),
            ftype::PROVISION => self.on_provision(now, &f, &mut out),
            ftype::RENEGOTIATE => {
                // 带 AUTH 标志的是 CONFIG 生效后由提供方发起的受保护重协商（SEC-025）；
                // 其余是消费方发起的 T_pub 重协商，沿用原协商处理路径。
                if f.flags & idcell_core::consts::FLAG_AUTH != 0 {
                    self.on_renegotiate(now, &f, &mut out)
                } else {
                    self.on_negotiate(now, &f, limits, &mut out)
                }
            }
            ftype::QUERY => self.on_query(now, &f, &mut out),
            ftype::REPLY => self.on_reply(now, &f, &mut out),
            ftype::REPLY_END => self.on_reply_end(now, &f, &mut out),
            ftype::ACK => self.on_ack(now, &f, &mut out),
            ftype::HEARTBEAT => self.on_heartbeat(now, &f, &mut out),
            ftype::LEASE => self.on_lease(now, &f, &mut out),
            ftype::PREEMPT => self.on_preempt(now, &f, &mut out),
            ftype::STALE => self.on_stale(now, &f, &mut out),
            ftype::OFFLINE => self.on_offline(now, &f, &mut out),
            ftype::ERROR => self.on_error(now, &f, &mut out),
            _ => {
                // 已知但暂未实现或未知类型：返回结构化错误，避免被静默忽略。
                self.counters.proto_rejects += 1;
                self.send_error(
                    now,
                    peer,
                    ErrCode::Unavailable,
                    &format!(
                        "未实现的帧类型 {} (0x{:02X})",
                        ftype::name(f.frame_type),
                        f.frame_type
                    ),
                    &mut out,
                );
                out.push(self.trace(
                    "proto_reject",
                    peer,
                    format!("拒绝未实现帧类型 0x{:02X}", f.frame_type),
                ));
            }
        }
        // 缓存本请求的应答，供重复请求原样重放（幂等，不改变状态）。
        if let Some(key) = dup_key {
            let replies: Vec<(Did, Frame)> = out[before..]
                .iter()
                .filter_map(|a| match a {
                    Action::Send { to, frame } => Some((*to, frame.clone())),
                    _ => None,
                })
                .collect();
            self.dup_reply.insert(key, replies);
        }
        out
    }

    fn on_ack(&mut self, now: u64, f: &Frame, out: &mut Vec<Action>) {
        let Ok(tlvs) = decode_tlvs(&f.payload) else {
            return;
        };
        let code = result_code(&tlvs);
        if tlvs.iter().any(|t| t.typ == tlv_type::COMMAND_ID) {
            self.on_command_receipt(now, f, out);
            return;
        }
        if let Some(gid) = get_u16(&tlvs, tlv_type::GROUP_ID) {
            if code == ErrCode::Ok {
                self.group = gid;
                self.counters.provision_ok += 1;
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.last_rx_ms = now;
                }
                out.push(self.trace(
                    "provision_ok",
                    f.src,
                    format!("入网完成，已加入组 {gid}"),
                ));
            }
        }
        let Some(sess) = self.sessions.get(&f.src).cloned() else {
            return;
        };
        // FR-109/FR-110：单跳测量用发起端单侧时钟算 RTT 与偏移 θ。
        if code == ErrCode::Ok && get_u16(&tlvs, tlv_type::INDEX) == Some(CLOCK_INDEX) {
            let Some(v) = tlvs.iter().find(|t| t.typ == tlv_type::VALUE) else {
                return;
            };
            if v.value.len() != 15 || sess.role != Role::Consumer {
                return;
            }
            let counter = u64::from_be_bytes(v.value[0..8].try_into().unwrap());
            let tick_ns = u32::from_be_bytes(v.value[8..12].try_into().unwrap());
            let epoch = u16::from_be_bytes(v.value[12..14].try_into().unwrap());
            let q = v.value[14];
            let t0_ns = sess.clock_t0_ms.saturating_mul(1_000_000) as i128;
            let t1_ns = now.saturating_mul(1_000_000) as i128;
            let rtt_ns = (t1_ns - t0_ns).max(0);
            let theta = (counter as i128) * (tick_ns as i128) - (t0_ns + rtt_ns / 2);
            // FR-111：跨 epoch 的计数不得参与补偿。
            if sess.clock_epoch != 0 && sess.clock_epoch != epoch {
                self.counters.clock_epoch_rejects += 1;
                out.push(self.trace(
                    "clock_epoch_reject",
                    f.src,
                    format!(
                        "epoch {epoch} 与已建立映射 {} 不一致，拒绝补偿",
                        sess.clock_epoch
                    ),
                ));
            } else {
                let unc_ns = (tick_ns as u64).max(1_000_000);
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.clock_epoch = epoch;
                    s.clock_offset_ns =
                        theta.clamp(i64::MIN as i128, i64::MAX as i128) as i64;
                    s.clock_unc_ns = unc_ns;
                }
                self.counters.clock_responses += 1;
                out.push(self.trace(
                    "clock_probe",
                    f.src,
                    format!(
                        "counter={counter} tick={tick_ns} ns epoch={epoch} q={q} RTT={} ms θ={theta} ns ±{unc_ns} ns",
                        rtt_ns / 1_000_000
                    ),
                ));
            }
            return;
        }
        if code != ErrCode::Ok {
            if sess.role == Role::Consumer {
                self.counters.writes_rejected += 1;
                if let Some(s) = self.sessions.get_mut(&f.src) {
                    s.error = Some(code);
                }
                out.push(self.trace("ack_error", f.src, format!("请求被拒：{}", code.name())));
            }
            return;
        }
        if let Some(value_tlv) = tlvs.iter().find(|t| t.typ == tlv_type::VALUE) {
            let Some(contract) = sess.contract.clone() else {
                return;
            };
            if let Some(value) = decode_value(contract.dtype, contract.scale_exp, &value_tlv.value) {
                self.recv.insert(
                    (f.src, value_tlv.idx, value_tlv.sub),
                    ReceivedValue {
                        value,
                        quality: received_quality(&tlvs),
                        prov: get_u8(&tlvs, tlv_type::PROV).unwrap_or(0),
                        received_ms: now,
                        stale: false,
                    },
                );
            }
        }
        if let Some(t) = tlvs.iter().find(|t| t.typ == tlv_type::TPUB) {
            let t_pub = t.as_u32().unwrap_or(0);
            if let Some(s) = self.sessions.get_mut(&f.src) {
                if let Some(c) = s.contract.as_mut() {
                    c.t_pub_ms = t_pub;
                    if s.role == Role::Consumer && s.txn == f.txn {
                        s.subscribed = s.peer_caps.iter().any(|cap| {
                            (cap.index, cap.sub) == (c.index, c.sub)
                                && cap.kind == idcell_core::consts::kind::STATE
                                && cap.readable() && cap.trigger != idcell_core::consts::trigger::EDGE
                        });
                    }
                }
            }
        }
        let _ = out;
    }

    fn send_error(&mut self, now: u64, peer: Did, code: ErrCode, reason: &str, out: &mut Vec<Action>) {
        let txn = self.next_txn();
        let mut w = TlvWriter::new();
        w.field_u8(err_field::CODE, code as u8);
        w.field_str(err_field::REASON, reason);
        w.field_u8(err_field::RETRY, u8::from(code.retryable()));
        out.push(self.frame(now, ftype::ERROR, peer, txn, w.finish()));
        out.push(self.trace("error", peer, format!("{}：{}", code.name(), reason)));
    }

    /// 写入一条审计记录；审计失败只计数、不阻断已授权业务（SEC-051）。
    fn audit(
        &mut self,
        now: u64,
        actor: Did,
        operation: u8,
        index: u16,
        sub: u8,
        req_perm: u8,
        granted_perm: u8,
        result: ErrCode,
    ) {
        let entry = AuditEntry {
            t_ms: now.max(1),
            wall_ms: now,
            actor,
            peer: self.did,
            via: Vec::new(),
            operation,
            index,
            sub,
            req_perm,
            granted_perm,
            result: result as u8,
        };
        if self.audit_write_fail {
            self.audit_failures += 1;
            return;
        }
        if self.audit_cap == 0 {
            return;
        }
        if self.audit.len() >= self.audit_cap {
            self.audit.remove(0);
        }
        self.audit.push(entry);
    }

    /// 模拟审计写入失败（SEC-051）：只影响审计落盘，业务照常。
    pub fn set_audit_fail(&mut self, fail: bool) {
        self.audit_write_fail = fail;
    }

    /// 帧级鉴权失败（AUTH 帧 Tag 校验不通过）留审计（SEC-049）。
    pub fn audit_auth_fail(&mut self, now: u64, actor: Did) {
        self.counters.binds_fail += 1;
        self.audit(now, actor, audit_op::AUTH_FAIL, 0, 0, 0, 0, ErrCode::Perm);
    }

    /// 代理链路跳审计：每一跳都留痕，记录原始来源与中间节点（SEC-050）。
    pub fn audit_forward(&mut self, now: u64, actor: Did, dst: Did, via: Did) {
        if self.audit_write_fail {
            self.audit_failures += 1;
            return;
        }
        if self.audit_cap == 0 {
            return;
        }
        if self.audit.len() >= self.audit_cap {
            self.audit.remove(0);
        }
        self.audit.push(AuditEntry {
            t_ms: now.max(1),
            wall_ms: now,
            actor,
            peer: dst,
            via: vec![via],
            operation: audit_op::FORWARD,
            index: 0,
            sub: 0,
            req_perm: 0,
            granted_perm: 0,
            result: ErrCode::Ok as u8,
        });
    }

    /// 本机凭证轮换：换发新密钥并留审计（SEC-049）。
    pub fn rotate_credential(&mut self, now: u64) -> Vec<Action> {
        self.key = hmac_sha256(&self.key, b"idcell-cred-rotate").to_vec();
        self.audit(now, self.did, audit_op::CRED_ROTATE, 0, 0, 0, 0, ErrCode::Ok);
        vec![self.trace("cred_rotate", self.did, "本机凭证已轮换".to_string())]
    }

    /// 本机凭证撤销：作废旧密钥并关闭既有会话，留审计（SEC-049）。
    pub fn revoke_credential(&mut self, now: u64) -> Vec<Action> {
        self.key = hmac_sha256(&self.key, b"idcell-cred-revoke").to_vec();
        for s in self.sessions.values_mut() {
            if s.stage == Stage::Active {
                s.stage = Stage::Closed;
            }
        }
        self.audit(now, self.did, audit_op::CRED_REVOKE, 0, 0, 0, 0, ErrCode::Ok);
        vec![self.trace(
            "cred_revoke",
            self.did,
            "本机凭证已撤销，旧会话关闭".to_string(),
        )]
    }

    pub fn set_asleep(&mut self, asleep: bool) {
        self.awake = !asleep;
        self.presence = if asleep { 1 } else { 0 };
    }

    pub fn set_rx_on(&mut self, on: bool) {
        self.rx_on = on;
    }

    /// 电源开关：断电后不再参与任何收发与定时行为。
    pub fn set_power(&mut self, on: bool) {
        // FR-108：重启（上电）即递增计数纪元，旧 epoch 的样本不得再参与补偿。
        if on && !self.powered {
            self.clock_epoch = self.clock_epoch.wrapping_add(1).max(1);
        }
        self.powered = on;
        if !on {
            self.presence = 1;
        } else if self.awake {
            self.presence = 0;
        }
    }
}

// ---------------------------------------------------------------- 辅助

fn result_code(tlvs: &[idcell_core::Tlv]) -> ErrCode {
    if let Some(code) = tlvs
        .iter()
        .find(|t| t.typ == err_field::CODE)
        .and_then(|t| t.as_u8())
    {
        return ErrCode::from_u8(code);
    }
    match tlvs.iter().find(|t| t.typ == tlv_type::RESULT).and_then(|t| t.as_u8()) {
        Some(0) | None => ErrCode::Ok,
        Some(code) => ErrCode::from_u8(code),
    }
}

fn received_quality(tlvs: &[idcell_core::Tlv]) -> u8 {
    let mut codes = tlvs.iter().filter(|t| t.typ == tlv_type::QUALITY);
    match (codes.next(), codes.next()) {
        (Some(t), None) if t.value.len() == 1 && t.value[0] <= quality::BAD => t.value[0],
        _ => quality::UNCERTAIN,
    }
}

fn get_u8(tlvs: &[idcell_core::Tlv], typ: u8) -> Option<u8> {
    tlvs.iter().find(|t| t.typ == typ).and_then(|t| t.as_u8())
}

fn get_u16(tlvs: &[idcell_core::Tlv], typ: u8) -> Option<u16> {
    tlvs.iter().find(|t| t.typ == typ).and_then(|t| t.as_u16())
}

fn get_u32(tlvs: &[idcell_core::Tlv], typ: u8) -> Option<u32> {
    tlvs.iter().find(|t| t.typ == typ).and_then(|t| t.as_u32())
}

fn get_u64(tlvs: &[idcell_core::Tlv], typ: u8) -> Option<u64> {
    tlvs.iter().find(|t| t.typ == typ).and_then(|t| t.as_u64())
}

fn get_str(tlvs: &[idcell_core::Tlv], typ: u8) -> Option<String> {
    tlvs.iter()
        .find(|t| t.typ == typ)
        .and_then(|t| t.as_str())
        .map(|s| s.to_string())
}
