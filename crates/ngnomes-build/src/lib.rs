//! # ngnomes-build — Layer 1, build-environment synthesis
//!
//! Before any analysis, nGnomes must be able to build the target: Layer 4
//! runs reproducers against it and Layer 5 compiles and tests patches.
//!
//! The layer:
//!
//! 1. Derives a [`ProjectKey`](ngnomes_core::domain::ProjectKey) from the
//!    project name and a hash of its build files ([`key`]).
//! 2. Reuses a cached, *validated* profile (and its snapshot image) for that
//!    key if one exists.
//! 3. Otherwise creates a sandbox holding a copy of the project and runs the
//!    **build agent** ([`agent`]): a tool-using exploration loop that reads
//!    build files, CI configs and docs, runs commands in the sandbox, and
//!    proposes a structured [`BuildProfile`](ngnomes_core::domain::BuildProfile)
//!    — which it must *validate by building* before it can submit it. For
//!    large trees it validates a subset build (the minimum viable build),
//!    not the whole project. Build-system heuristics ([`detect`]) are hints
//!    to the agent and the model-free fallback.
//! 4. Snapshots the sandbox into an image and stores the validated profile.

pub mod agent;
pub mod detect;
pub mod evidence;
pub mod key;
pub mod layer;
pub mod proposal;
pub mod tools;

pub use agent::{BuildAgent, BuildResult};
pub use detect::{detect, BuildSystem, Detection};
pub use key::{project_key, scan_profile};
pub use layer::BuildLayer;
pub use proposal::Proposal;
