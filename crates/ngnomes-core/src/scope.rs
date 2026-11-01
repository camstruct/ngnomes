//! Scan scope: what is analyzed and who is running the scan.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Whether the whole project is analyzed or a caller-selected subset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanKind {
    /// Analyze everything reachable from the project root.
    Full,
    /// Analyze a subset: either subtree paths or a named subsystem that a
    /// Layer 2 agent identified (e.g. "memory-manager", "tls").
    Targeted {
        /// Subtree paths, relative to the project root, to include.
        paths: Vec<PathBuf>,
        /// Optional named subsystem the selection corresponds to.
        subsystem: Option<String>,
    },
}

/// The fully-resolved scope of a single scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanScope {
    /// Absolute path to the project root being analyzed.
    pub root: PathBuf,
    /// Full or targeted.
    pub kind: ScanKind,
    /// Who is running the scan, for the audit record and report credits.
    #[serde(default, alias = "authorization", deserialize_with = "operator_compat")]
    pub operator: String,
}

/// Older scan records nested the operator inside an `authorization` object.
fn operator_compat<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Compat {
        Plain(String),
        Nested { operator: String },
    }
    Ok(match Compat::deserialize(d)? {
        Compat::Plain(s) => s,
        Compat::Nested { operator } => operator,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_round_trips_and_reads_older_records() {
        let scope = ScanScope { root: PathBuf::from("/tmp/proj"), kind: ScanKind::Full, operator: "cam".into() };
        let json = serde_json::to_string(&scope).unwrap();
        let back: ScanScope = serde_json::from_str(&json).unwrap();
        assert_eq!(back.operator, "cam");
        let old = r#"{"root":"/tmp/proj","kind":"Full","authorization":{"operator":"old","authorized":true,"basis":"b","coordinated_disclosure":true}}"#;
        let back: ScanScope = serde_json::from_str(old).unwrap();
        assert_eq!(back.operator, "old");
    }
}
