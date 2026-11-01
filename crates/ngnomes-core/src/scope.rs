//! Scan scope and the target-authorization gate.
//!
//! Authorization is a *structural* part of nGnomes, not a disclaimer. A scan
//! cannot be constructed into a runnable state without an operator assertion
//! that they are permitted to test the target, and the orchestrator calls
//! [`TargetAuthorization::verify`] before any analysis stage runs.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::error::{Error, Result};

/// Whether the whole project is analyzed or a caller-selected subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanKind {
    /// Analyze everything reachable from the project root.
    Full,
    /// Analyze a subset — either a subtree path or a named subsystem that a
    /// Layer 2 agent identified (e.g. "memory-manager", "tls").
    Targeted {
        /// Subtree paths, relative to the project root, to include.
        paths: Vec<PathBuf>,
        /// Optional named subsystem the selection corresponds to.
        subsystem: Option<String>,
    },
}

/// The operator's assertion that they are permitted to test a target.
///
/// nGnomes does not — and cannot — verify permission on the operator's behalf.
/// What it can do is refuse to run until the operator has explicitly taken
/// responsibility for that assertion, and record the basis for auditability.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetAuthorization {
    /// Who is running the scan (for the audit record / disclosure report).
    pub operator: String,
    /// The operator has asserted they are authorized to test this target.
    pub authorized: bool,
    /// Free-text basis for the assertion ("my own project", "engagement
    /// #1234", "maintainer invited security review", ...).
    pub basis: String,
    /// The operator intends to follow coordinated disclosure for anything
    /// found. Surfaced in the report layer.
    pub coordinated_disclosure: bool,
}

impl TargetAuthorization {
    /// Returns `Ok(())` only if the operator has asserted authorization.
    pub fn verify(&self) -> Result<()> {
        if !self.authorized {
            return Err(Error::Unauthorized(
                "operator has not asserted authorization to test this target"
                    .to_string(),
            ));
        }
        if self.basis.trim().is_empty() {
            return Err(Error::Unauthorized(
                "authorization basis must be recorded".to_string(),
            ));
        }
        Ok(())
    }
}

/// The fully-resolved scope of a single scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanScope {
    /// Absolute path to the project root being analyzed.
    pub root: PathBuf,
    /// Full or targeted.
    pub kind: ScanKind,
    /// The operator's authorization assertion.
    pub authorization: TargetAuthorization,
}

impl ScanScope {
    /// Verify the scope is runnable. Call before any stage executes.
    pub fn ensure_runnable(&self) -> Result<()> {
        self.authorization.verify()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth(ok: bool, basis: &str) -> TargetAuthorization {
        TargetAuthorization {
            operator: "cam".into(),
            authorized: ok,
            basis: basis.into(),
            coordinated_disclosure: true,
        }
    }

    #[test]
    fn unauthorized_scope_is_rejected() {
        let scope = ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            authorization: auth(false, "my own project"),
        };
        assert!(scope.ensure_runnable().is_err());
    }

    #[test]
    fn authorization_requires_a_recorded_basis() {
        let scope = ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            authorization: auth(true, "   "),
        };
        assert!(scope.ensure_runnable().is_err());
    }

    #[test]
    fn authorized_scope_with_basis_runs() {
        let scope = ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            authorization: auth(true, "my own project"),
        };
        assert!(scope.ensure_runnable().is_ok());
    }
}
