//! # ngnomes-tui
//!
//! Views over the scan event stream (see `docs/design.md`, "TUI design
//! note"): Pipeline, Agents (with live transcripts), Commands, Model
//! calls (full prompt/response on demand), Findings (with the related
//! events of their cluster), Artifacts, Events. Three modes share the
//! state: live (scan in-process), watch (tail a running scan's store),
//! inspect (a finished scan). Controls: cancel the scan, skip a cluster.

pub mod app;
pub mod config_view;
pub mod logo;
pub mod setup;
pub mod setup_ui;
pub mod state;
pub mod ui;

pub use app::{Session, Source};
pub use config_view::ConfigEditor;
pub use setup::{Setup, SetupResult, SubsystemChoice};
pub use state::{App, View};
