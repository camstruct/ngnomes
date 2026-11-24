//! Build-system heuristics: a first, model-free proposal of build steps.
//!
//! These are the conventional incantations for each build system. They are
//! *proposals*; the agent validates them by building and hands failures to
//! the model for revision.

use std::path::Path;

use ngnomes_core::domain::SourceInventory;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BuildSystem {
    CMake,
    Meson,
    Autotools,
    Make,
    Ninja,
    Bazel,
    SCons,
    /// Linux-kernel style Kbuild/Kconfig tree.
    Kbuild,
    Unknown,
}

impl BuildSystem {
    pub fn as_str(&self) -> &'static str {
        match self {
            BuildSystem::CMake => "cmake",
            BuildSystem::Meson => "meson",
            BuildSystem::Autotools => "autotools",
            BuildSystem::Make => "make",
            BuildSystem::Ninja => "ninja",
            BuildSystem::Bazel => "bazel",
            BuildSystem::SCons => "scons",
            BuildSystem::Kbuild => "kbuild",
            BuildSystem::Unknown => "unknown",
        }
    }
}

/// The outcome of detection: which system, and a first set of steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detection {
    pub system: BuildSystem,
    /// Ordered shell steps, run from the project root.
    pub steps: Vec<String>,
    /// Tools the steps assume are installed.
    pub tools: Vec<String>,
}

impl Detection {
    /// Split the conventional steps into (configure, build): everything but
    /// the last step configures/generates; the last step builds.
    pub fn split_steps(&self) -> (Vec<String>, Vec<String>) {
        match self.steps.split_last() {
            Some((last, rest)) => (rest.to_vec(), vec![last.clone()]),
            None => (vec![], vec![]),
        }
    }
}

fn has_top_level(inv: &SourceInventory, name: &str) -> bool {
    inv.build_files.iter().any(|p| p.components().count() == 1 && p.file_name().map(|n| n == name).unwrap_or(false))
}

fn has_any(inv: &SourceInventory, name: &str) -> bool {
    inv.build_files.iter().any(|p| p.file_name().map(|n| n == name).unwrap_or(false))
}

fn jobs() -> usize {
    std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4)
}

/// Detect the build system from the inventory. `build_dir` is the
/// out-of-tree build directory (relative to the root) used by systems that
/// support one.
pub fn detect(inv: &SourceInventory, build_dir: &Path) -> Detection {
    let bd = build_dir.to_string_lossy();
    let j = jobs();
    let (system, steps, tools): (BuildSystem, Vec<String>, Vec<&str>) =
        if has_top_level(inv, "CMakeLists.txt") {
            (
                BuildSystem::CMake,
                vec![
                    format!("cmake -S . -B {bd} -DCMAKE_BUILD_TYPE=Debug -DCMAKE_EXPORT_COMPILE_COMMANDS=ON"),
                    format!("cmake --build {bd} -j{j}"),
                ],
                vec!["cmake", "cc", "c++"],
            )
        } else if has_top_level(inv, "meson.build") {
            (
                BuildSystem::Meson,
                vec![format!("meson setup {bd} --buildtype=debug"), format!("ninja -C {bd} -j{j}")],
                vec!["meson", "ninja", "cc"],
            )
        } else if has_top_level(inv, "configure") {
            (
                BuildSystem::Autotools,
                vec!["./configure".to_string(), format!("make -j{j}")],
                vec!["sh", "make", "cc"],
            )
        } else if has_top_level(inv, "configure.ac") || has_top_level(inv, "configure.in") {
            (
                BuildSystem::Autotools,
                vec!["autoreconf -fi".to_string(), "./configure".to_string(), format!("make -j{j}")],
                vec!["autoreconf", "sh", "make", "cc"],
            )
        } else if has_top_level(inv, "Kbuild") || (has_top_level(inv, "Kconfig") && has_top_level(inv, "Makefile")) {
            (
                BuildSystem::Kbuild,
                vec!["make defconfig".to_string(), format!("make -j{j}")],
                vec!["make", "cc", "flex", "bison"],
            )
        } else if has_top_level(inv, "Makefile") || has_top_level(inv, "makefile") || has_top_level(inv, "GNUmakefile") {
            (BuildSystem::Make, vec![format!("make -j{j}")], vec!["make", "cc"])
        } else if has_top_level(inv, "build.ninja") {
            (BuildSystem::Ninja, vec![format!("ninja -j{j}")], vec!["ninja", "cc"])
        } else if has_top_level(inv, "WORKSPACE") || has_top_level(inv, "MODULE.bazel") || has_any(inv, "BUILD.bazel") {
            (BuildSystem::Bazel, vec!["bazel build //...".to_string()], vec!["bazel"])
        } else if has_top_level(inv, "SConstruct") {
            (BuildSystem::SCons, vec![format!("scons -j{j}")], vec!["scons", "cc"])
        } else if has_any(inv, "CMakeLists.txt") {
            // Nested CMake project (e.g. under src/): still try CMake from root.
            (
                BuildSystem::CMake,
                vec![
                    format!("cmake -S . -B {bd} -DCMAKE_BUILD_TYPE=Debug"),
                    format!("cmake --build {bd} -j{j}"),
                ],
                vec!["cmake", "cc", "c++"],
            )
        } else {
            (BuildSystem::Unknown, vec![], vec![])
        };
    Detection { system, steps, tools: tools.into_iter().map(String::from).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn inv(files: &[&str]) -> SourceInventory {
        SourceInventory {
            sources: vec![],
            build_files: files.iter().map(PathBuf::from).collect(),
            evidence: vec![],
            total_bytes: 0,
            ..Default::default()
        }
    }
    fn bd() -> PathBuf {
        PathBuf::from(".ngnomes/build")
    }

    #[test]
    fn prefers_cmake_then_meson_then_autotools_then_make() {
        assert_eq!(detect(&inv(&["CMakeLists.txt", "Makefile"]), &bd()).system, BuildSystem::CMake);
        assert_eq!(detect(&inv(&["meson.build", "Makefile"]), &bd()).system, BuildSystem::Meson);
        assert_eq!(detect(&inv(&["configure", "Makefile.in"]), &bd()).system, BuildSystem::Autotools);
        let d = detect(&inv(&["configure.ac", "Makefile.am"]), &bd());
        assert_eq!(d.system, BuildSystem::Autotools);
        assert_eq!(d.steps[0], "autoreconf -fi");
        assert_eq!(detect(&inv(&["Makefile"]), &bd()).system, BuildSystem::Make);
        assert_eq!(detect(&inv(&["Kbuild", "Makefile", "Kconfig"]), &bd()).system, BuildSystem::Kbuild);
        assert_eq!(detect(&inv(&["WORKSPACE", "BUILD.bazel"]), &bd()).system, BuildSystem::Bazel);
    }

    #[test]
    fn split_steps_separates_configure_from_build() {
        let d = detect(&inv(&["CMakeLists.txt"]), &bd());
        let (c, b) = d.split_steps();
        assert_eq!(c.len(), 1);
        assert!(b[0].starts_with("cmake --build"));
        assert_eq!(detect(&inv(&[]), &bd()).split_steps(), (vec![], vec![]));
    }

    #[test]
    fn cmake_steps_use_the_out_of_tree_build_dir() {
        let d = detect(&inv(&["CMakeLists.txt"]), &bd());
        assert!(d.steps[0].contains("-B .ngnomes/build"));
        assert!(d.steps[1].starts_with("cmake --build .ngnomes/build"));
        assert!(d.tools.contains(&"cmake".to_string()));
    }

    #[test]
    fn nested_only_cmake_is_still_detected_and_top_level_wins() {
        assert_eq!(detect(&inv(&["src/CMakeLists.txt"]), &bd()).system, BuildSystem::CMake);
        // A nested Makefile does not make it a Make project.
        assert_eq!(detect(&inv(&["src/net/Makefile"]), &bd()).system, BuildSystem::Unknown);
        assert!(detect(&inv(&[]), &bd()).steps.is_empty());
    }
}
