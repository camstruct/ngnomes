//! The structured build proposal the agent validates and submits.

use std::collections::BTreeMap;
use std::path::PathBuf;

use ngnomes_core::domain::{BuildProfile, BuildVariant, ProjectKey, ValidationScope};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VariantProposal {
    pub configure: Vec<String>,
    pub build: Vec<String>,
    pub env: BTreeMap<String, String>,
}

/// What the model hands to `validate_build` / `submit_build`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Proposal {
    /// "cmake", "meson", "autotools", "make", "kbuild", "bazel", …
    pub build_system: String,
    /// Dependency installation, sandbox only (e.g. `apt-get install -y …`).
    pub setup: Vec<String>,
    pub configure: Vec<String>,
    /// Full build.
    pub build: Vec<String>,
    /// Subset-build template with `{target}`.
    pub build_subset: Option<String>,
    /// When set, validation builds only this target through `build_subset`
    /// instead of the full build.
    pub validate_target: Option<String>,
    pub test: Vec<String>,
    pub sanitized: Option<VariantProposal>,
    pub env: BTreeMap<String, String>,
    pub compile_commands: Option<String>,
    pub dependencies: Vec<String>,
    pub notes: String,
}

impl Proposal {
    /// Rebuild a proposal from a previously validated profile (warm start
    /// for a new version of the same project).
    pub fn from_profile(p: &BuildProfile) -> Self {
        Self {
            build_system: p.build_system.clone(),
            setup: p.setup.clone(),
            configure: p.plain.configure.clone(),
            build: p.plain.build.clone(),
            build_subset: p.build_subset.clone(),
            validate_target: match &p.validation {
                ValidationScope::Subset { target } => Some(target.clone()),
                _ => None,
            },
            test: p.test.clone(),
            sanitized: p.sanitized.as_ref().map(|v| VariantProposal { configure: v.configure.clone(), build: v.build.clone(), env: v.env.clone() }),
            env: p.plain.env.clone(),
            compile_commands: p.compile_commands.as_ref().map(|c| c.to_string_lossy().to_string()),
            dependencies: p.dependencies.clone(),
            notes: p.notes.clone(),
        }
    }

    /// The commands validation will execute, in order.
    pub fn validation_steps(&self) -> Result<Vec<String>, String> {
        let mut steps = Vec::new();
        steps.extend(self.setup.iter().cloned());
        steps.extend(self.configure.iter().cloned());
        match (&self.validate_target, &self.build_subset) {
            (Some(target), Some(tpl)) => {
                if !tpl.contains("{target}") {
                    return Err("build_subset must contain the `{target}` placeholder".into());
                }
                steps.push(tpl.replace("{target}", target));
            }
            (Some(_), None) => return Err("validate_target requires build_subset".into()),
            (None, _) => steps.extend(self.build.iter().cloned()),
        }
        if steps.iter().all(|s| s.trim().is_empty()) || steps.is_empty() {
            return Err("proposal has no build steps".into());
        }
        if let Some(empty) = steps.iter().find(|s| s.trim().is_empty()) {
            return Err(format!("empty step in proposal: {empty:?}"));
        }
        Ok(steps)
    }

    pub fn validation_scope(&self) -> ValidationScope {
        match &self.validate_target {
            Some(t) => ValidationScope::Subset { target: t.clone() },
            None => ValidationScope::Full,
        }
    }

    pub fn into_profile(self, key: ProjectKey, base_image: Option<String>) -> BuildProfile {
        let mut p = BuildProfile::empty(key);
        p.build_system = if self.build_system.trim().is_empty() { "unknown".into() } else { self.build_system.clone() };
        p.base_image = base_image;
        p.setup = self.setup;
        p.plain = BuildVariant { configure: self.configure, build: self.build, env: self.env };
        p.build_subset = self.build_subset;
        p.test = self.test;
        p.sanitized = self.sanitized.map(|v| BuildVariant { configure: v.configure, build: v.build, env: v.env });
        p.compile_commands = self.compile_commands.map(PathBuf::from);
        p.dependencies = self.dependencies;
        p.notes = self.notes;
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_steps_prefer_subset_when_a_target_is_set() {
        let p = Proposal {
            setup: vec!["apt-get install -y make".into()],
            configure: vec!["./configure".into()],
            build: vec!["make -j8".into()],
            build_subset: Some("make -j8 {target}".into()),
            validate_target: Some("fs/ext4/".into()),
            ..Proposal::default()
        };
        assert_eq!(p.validation_steps().unwrap(), vec!["apt-get install -y make", "./configure", "make -j8 fs/ext4/"]);
        assert_eq!(p.validation_scope(), ValidationScope::Subset { target: "fs/ext4/".into() });

        let full = Proposal { build: vec!["make".into()], ..Proposal::default() };
        assert_eq!(full.validation_steps().unwrap(), vec!["make"]);
        assert_eq!(full.validation_scope(), ValidationScope::Full);
    }

    #[test]
    fn malformed_proposals_are_rejected() {
        assert!(Proposal::default().validation_steps().is_err());
        let p = Proposal { validate_target: Some("x".into()), build: vec!["make".into()], ..Proposal::default() };
        assert!(p.validation_steps().unwrap_err().contains("requires build_subset"));
        let p = Proposal { validate_target: Some("x".into()), build_subset: Some("make all".into()), ..Proposal::default() };
        assert!(p.validation_steps().unwrap_err().contains("{target}"));
        let p = Proposal { build: vec!["make".into(), "  ".into()], ..Proposal::default() };
        assert!(p.validation_steps().unwrap_err().contains("empty step"));
    }

    #[test]
    fn round_trips_through_a_profile() {
        let p = Proposal {
            build_system: "kbuild".into(),
            setup: vec!["apt-get install -y bc".into()],
            configure: vec!["make defconfig".into()],
            build: vec!["make -j8".into()],
            build_subset: Some("make {target}".into()),
            validate_target: Some("fs/ext4/".into()),
            test: vec!["make kselftest".into()],
            ..Proposal::default()
        };
        let mut prof = p.clone().into_profile(ProjectKey { name: "k".into(), content_hash: "h".into() }, None);
        prof.validation = p.validation_scope();
        assert_eq!(Proposal::from_profile(&prof), p);
    }

    #[test]
    fn converts_into_a_profile() {
        let p = Proposal {
            build_system: "cmake".into(),
            configure: vec!["cmake -S . -B b".into()],
            build: vec!["cmake --build b".into()],
            compile_commands: Some("b/compile_commands.json".into()),
            sanitized: Some(VariantProposal { configure: vec!["cmake -S . -B asan -DCMAKE_C_FLAGS=-fsanitize=address".into()], ..Default::default() }),
            ..Proposal::default()
        };
        let prof = p.into_profile(ProjectKey { name: "x".into(), content_hash: "h".into() }, Some("ubuntu:24.04".into()));
        assert_eq!(prof.build_system, "cmake");
        assert_eq!(prof.plain.configure, vec!["cmake -S . -B b".to_string()]);
        assert_eq!(prof.compile_commands.unwrap(), PathBuf::from("b/compile_commands.json"));
        assert!(prof.sanitized.unwrap().configure[0].contains("fsanitize"));
        assert!(!prof.validated);
    }
}
