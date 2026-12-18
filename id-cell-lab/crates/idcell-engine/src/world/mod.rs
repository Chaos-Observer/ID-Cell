//! 世界编排：按职责拆分为核心状态、调度、路由、总线、介质、指标与快照。

mod bus;
mod medium;
mod metrics;
mod route;
mod sched;
mod snapshot;
mod world;

pub use medium::MediumView;
pub use metrics::Metrics;
pub use snapshot::{
    AlarmView, DeviceView, FrameView, HistView, LinkView, QueryReplyView, QueryView, SessionView,
    Snapshot, SourceView, ValueView,
};
pub use world::{World, WorldConfig, LINK_ACK_TIMEOUT_MS, LINK_MAX_RETX};
