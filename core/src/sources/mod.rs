//! 具体聊天平台数据源实现（按模块与 Cargo feature 隔离）。

pub mod fake;
pub mod push_inbox;
#[cfg(feature = "source-wechat")]
pub mod wechat;

pub use fake::FakeSource;
pub use push_inbox::{PushInboxConfig, PushInboxSource};
