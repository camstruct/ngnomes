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

/// Extensions of C and C++ sources.
pub const SOURCE_EXTENSIONS: &[&str] = &["c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "inl", "ipp", "tcc"];
/// The ones a header has.
pub const HEADER_EXTENSIONS: &[&str] = &["h", "hh", "hpp", "hxx", "h++", "inl"];

/// The extension a file is read by as C or C++, lowercased: its own, or,
/// for a header template the build fills in (`name.h.in`, `name.hin`),
/// the header's it becomes. A project that generates its main public
/// header keeps the declarations of its interface, and many of its types,
/// only in the template. `None` for anything else.
pub fn source_extension(path: &std::path::Path) -> Option<String> {
    let name = path.file_name()?.to_str()?.to_ascii_lowercase();
    let ext = |n: &str| n.rsplit_once('.').map(|(_, e)| e.to_string());
    let own = ext(&name)?;
    if own == "hin" {
        return Some("h".into());
    }
    if own == "in" {
        let inner = ext(name.strip_suffix(".in")?)?;
        return HEADER_EXTENSIONS.contains(&inner.as_str()).then_some(inner);
    }
    SOURCE_EXTENSIONS.contains(&own.as_str()).then_some(own)
}

/// Whether a file is read as a C or C++ header.
pub fn is_header(path: &std::path::Path) -> bool {
    source_extension(path).map(|e| HEADER_EXTENSIONS.contains(&e.as_str())).unwrap_or(false)
}

#[cfg(test)]
mod source_tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn a_header_template_is_read_as_the_header_it_becomes() {
        let ext = |p: &str| source_extension(Path::new(p));
        assert_eq!((ext("lib/a.c"), ext("include/A.H"), ext("x.hpp")), (Some("c".into()), Some("h".into()), Some("hpp".into())));
        assert_eq!((ext("include/openssl/ssl.h.in"), ext("src/include/krb5/krb5.hin"), ext("inc/api.hpp.in")), (Some("h".into()), Some("h".into()), Some("hpp".into())));
        // A source template, a build file and a plain text are not read as code.
        assert_eq!((ext("lib/gen.c.in"), ext("Makefile.in"), ext("configure.in"), ext("README"), ext("notes.txt")), (None, None, None, None, None));
        assert!(is_header(Path::new("include/openssl/ssl.h.in")) && is_header(Path::new("a.inl")) && !is_header(Path::new("a.c")));
    }
}
