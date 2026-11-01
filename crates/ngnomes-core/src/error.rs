//! Error and result types shared across the pipeline.

use thiserror::Error;

/// The crate-wide error type.
#[derive(Debug, Error)]
pub enum Error {
    /// A scan was requested against a target the operator has not asserted
    /// authorization for. The pipeline treats this as a hard stop.
    #[error("scan scope is not authorized: {0}")]
    Unauthorized(String),

    /// A pipeline stage failed. Carries the stage name for diagnostics.
    #[error("pipeline stage `{stage}` failed: {source}")]
    Stage {
        stage: String,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    /// A pipeline stage exceeded its configured time budget.
    #[error("pipeline stage `{stage}` exceeded its time budget of {budget_secs}s")]
    Timeout { stage: String, budget_secs: u64 },

    /// An LLM provider call failed (network, auth, malformed response).
    #[error("llm provider error: {0}")]
    Provider(String),

    /// Configuration could not be loaded or is invalid.
    #[error("configuration error: {0}")]
    Config(String),

    /// (De)serialization of a domain object failed.
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    /// Filesystem access failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Catch-all for cases not yet modelled with a dedicated variant.
    #[error("{0}")]
    Other(String),
}

/// Convenience alias used throughout nGnomes.
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Build a [`Error::Stage`] from a stage name and any error.
    pub fn stage<E>(stage: impl Into<String>, source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Error::Stage {
            stage: stage.into(),
            source: Box::new(source),
        }
    }
}
