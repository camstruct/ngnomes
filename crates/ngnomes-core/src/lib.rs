//! # ngnomes-core
//!
//! Foundational types and traits shared by every nGnomes pipeline layer.
//!
//! ## Design intent (read this before extending)
//!
//! nGnomes is a **reproduce-and-remediate** system, not an exploitation
//! framework. The whole point of the discovery/validation layers is to prove a
//! candidate defect is *real* (so maintainers don't waste time on false
//! positives) and to prove a proposed patch actually *removes* it. That scope is
//! encoded directly in the type system:
//!
//! * [`domain::ReproOutcome`] enumerates only *triage signals* — a crash, a
//!   sanitizer report, a failed assertion, a hang. There is deliberately no
//!   variant for "shell", "privilege escalation", or "capability achieved". A
//!   minimal reproducer exists to demonstrate and verify, not to weaponize.
//! * Everything an agent executes runs in a sandbox, and every outcome that
//!   matters is decided by code from execution evidence.
//!
//! Keep new code on the same side of that line.

pub mod config;
pub mod domain;
pub mod error;
pub mod events;
pub mod redact;
pub mod pipeline;
pub mod scope;

pub use error::{Error, Result};
