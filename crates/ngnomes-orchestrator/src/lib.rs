//! # ngnomes-orchestrator
//!
//! Runs a scan: resolves the in-scope source inventory, then executes registered [`Layer`]s in order, each under its
//! configured time budget, recording a [`ScanRun`] audit record in the store
//! after every step.
//!
//! The crate owns the async runtime concerns that `ngnomes-core` deliberately
//! leaves out: tokio tasks, bounded fan-out ([`AgentPool`]), and timeouts.
//!
//! [`ScanRun`]: ngnomes_core::domain::ScanRun

pub mod events;
pub mod inventory;
pub mod layer;
pub mod llm;
pub mod pool;
pub mod runner;

pub use events::{BroadcastSink, StoreSink, TracingProvider, TracingSandbox};
pub use inventory::InventoryLayer;
pub use layer::{Layer, LayerContext, LayerReport};
pub use llm::LedgeredLlm;
pub use pool::AgentPool;
pub use runner::{Event, Observer, Orchestrator};
