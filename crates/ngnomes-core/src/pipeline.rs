//! Pipeline and agent-pool abstractions.
//!
//! The six nGnomes layers are each modelled as a [`Stage`]. Within a layer,
//! work is fanned out across a pool of [`Agent`]s that may publish broadly
//! useful findings to a [`SharedLab`] for peers at the same layer.
//!
//! Core keeps these abstractions synchronous and runtime-free. The
//! orchestration crate wraps them with the async executor and parallelism.

use std::collections::HashMap;

use crate::error::Result;
use crate::scope::ScanScope;

/// Context threaded through every stage and agent for a single scan.
#[derive(Debug, Clone)]
pub struct PipelineContext {
    /// The authorized scope of this scan.
    pub scope: ScanScope,
    /// Optional free-text nudges the operator supplied.
    pub operator_hints: Option<String>,
}

impl PipelineContext {
    pub fn new(scope: ScanScope) -> Self {
        Self {
            scope,
            operator_hints: None,
        }
    }

    pub fn with_hints(mut self, hints: impl Into<String>) -> Self {
        self.operator_hints = Some(hints.into());
        self
    }
}

/// One layer of the pipeline. Consumes the previous layer's output, produces
/// the next layer's input.
pub trait Stage {
    type Input;
    type Output;

    /// Stable name, used in diagnostics and the audit record.
    fn name(&self) -> &str;

    /// Execute the stage. Implementations must assume `ctx.scope` has already
    /// been verified runnable by the orchestrator.
    fn run(&self, ctx: &PipelineContext, input: Self::Input) -> Result<Self::Output>;
}

/// A single worker within a layer's agent pool.
pub trait Agent {
    type Task;
    type Finding;

    fn run(&self, ctx: &PipelineContext, task: Self::Task) -> Result<Self::Finding>;
}

/// A shared, category-keyed scratch space for agents at the same layer to
/// publish findings they believe are broadly useful (the "lab").
#[derive(Debug, Default)]
pub struct SharedLab {
    entries: HashMap<String, Vec<serde_json::Value>>,
}

impl SharedLab {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish a serializable finding under a category.
    pub fn publish<T: serde::Serialize>(&mut self, category: &str, finding: &T) -> Result<()> {
        let v = serde_json::to_value(finding)?;
        self.entries.entry(category.to_string()).or_default().push(v);
        Ok(())
    }

    /// Read everything published under a category.
    pub fn get(&self, category: &str) -> &[serde_json::Value] {
        self.entries.get(category).map(|v| v.as_slice()).unwrap_or(&[])
    }

    pub fn categories(&self) -> impl Iterator<Item = &String> {
        self.entries.keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_lab_round_trips() {
        let mut lab = SharedLab::new();
        lab.publish("allocator-quirks", &"jemalloc tcache note").unwrap();
        lab.publish("allocator-quirks", &"arena boundary note").unwrap();
        assert_eq!(lab.get("allocator-quirks").len(), 2);
        assert_eq!(lab.get("nonexistent").len(), 0);
    }
}
