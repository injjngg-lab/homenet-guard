//! 修复相关：分步教程（`guides`）与一键修复（`actions` 计划、`apply` 执行与回滚、`local` 本机设置、路由器写操作）。

pub mod actions;
pub mod apply;
pub mod guides;
pub mod local;
pub mod router_fix;

pub use actions::{annotate, plan, DnsTarget, FixAction, FixKind, Requirement};
pub use apply::{
    apply, list_backups, rollback, ApplyResult, Confirmations, FixError, FixInputs, FixOptions,
    ItemResult, ItemStatus, RollbackResult,
};
