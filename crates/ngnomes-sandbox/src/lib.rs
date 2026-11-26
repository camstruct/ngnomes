//! # ngnomes-sandbox
//!
//! Every command nGnomes runs on behalf of an agent — build steps,
//! dependency installation, reproducers, test suites, debuggers — goes
//! through a [`Sandbox`]. The default backend is a Docker container holding
//! a *copy* of the project; the operator's checkout is never modified and
//! nothing an agent does can touch the host. The host backend exists for
//! development and trusted trees, is opt-in, and refuses system changes.
//!
//! A [`SandboxProvider`] creates sandboxes from a [`SandboxSpec`]; layers
//! hold a provider and create what they need (the build layer: one
//! container that is snapshotted into a reusable image; Layer 4 later: one
//! fresh, network-less container per reproduction).

pub mod docker;
pub mod guard;
pub mod host;
pub mod output;
pub mod scripted;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ngnomes_core::config::{SandboxBackend, SandboxConfig};
use ngnomes_core::error::Result;

pub use docker::{DockerProvider, DockerSandbox};
pub use guard::system_change;
pub use host::{HostProvider, HostSandbox};
pub use output::{tail, CommandOutput, CAPTURE_LIMIT};
pub use scripted::{ScriptedProvider, ScriptedSandbox};

/// Prefix nGnomes puts on its own bookkeeping commands (markers, artifact
/// counts) so logs and test doubles can tell them from build steps.
pub const EVIDENCE_PREFIX: &str = ": ngnomes-evidence;";

/// Prefix of a command whose text holds a secret the harness writes into
/// a sandbox (a debugger's token): the scan's event log records that the
/// command ran, never its text.
pub const SECRET_PREFIX: &str = ": ngnomes-secret;";

/// Per-command options.
#[derive(Debug, Clone)]
pub struct ExecOptions {
    /// Working directory inside the sandbox; `None` = the project work dir.
    pub cwd: Option<String>,
    pub timeout: Duration,
    pub env: BTreeMap<String, String>,
    /// Bytes of each output stream that are kept: the last ones.
    /// [`CAPTURE_LIMIT`] unless the caller reads the output as data.
    pub capture: usize,
}

impl ExecOptions {
    pub fn timeout(secs: u64) -> Self {
        Self { cwd: None, timeout: Duration::from_secs(secs.max(1)), env: BTreeMap::new(), capture: CAPTURE_LIMIT }
    }
    /// Keep up to `bytes` of each stream. A build's output is kept by
    /// its end, where the error is; a listing, a diff or a file printed
    /// to be read is wanted whole, and its beginning is the first thing
    /// the default would drop. Bound the command's own output (`head
    /// -c`) to what is asked for here.
    pub fn capturing(mut self, bytes: usize) -> Self {
        self.capture = bytes.max(CAPTURE_LIMIT);
        self
    }
    pub fn with_env(mut self, env: BTreeMap<String, String>) -> Self {
        self.env = env;
        self
    }
    pub fn in_dir(mut self, cwd: impl Into<String>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }
}

/// Per-sandbox resource limits overriding the configured defaults
/// (reproduction containers are much smaller than build containers).
#[derive(Debug, Clone, PartialEq)]
pub struct ResourceLimits {
    /// Docker `--memory`; empty = the configured default.
    pub memory: String,
    /// Docker `--cpus`; 0 = the configured default.
    pub cpus: f32,
    /// Docker `--pids-limit`; 0 = the configured default.
    pub pids_limit: u32,
}

/// What a layer asks for when it needs an environment.
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// The project to copy (or bind) into the sandbox.
    pub project_root: PathBuf,
    /// Image to start from; `None` = the configured base image.
    pub image: Option<String>,
    /// Allow network (dependency installation). Reproduction should say no.
    pub network: bool,
    /// Short label for container names and logs.
    pub label: String,
    /// Tighter limits than the configured defaults, if any.
    pub limits: Option<ResourceLimits>,
    /// Put the project into the work dir (copied or bound, as configured).
    /// A container that only installs a tool into an image, or only probes
    /// what an image holds, starts without it, so a commit of it holds the
    /// image and what was installed and nothing of the tree.
    pub tree: bool,
    /// Size-capped scratch file systems, as (absolute path, size such as
    /// `256m`): memory-backed, not executable, outside the work dir. Their
    /// pages count against the container's memory limit, so what is
    /// written there is bounded by it.
    pub scratch: Vec<(String, String)>,
}

impl SandboxSpec {
    /// A sandbox from an image (or the base image), holding the project.
    pub fn new(project_root: PathBuf, image: Option<String>, network: bool, label: impl Into<String>) -> Self {
        Self { project_root, image, network, label: label.into(), limits: None, tree: true, scratch: Vec::new() }
    }
    pub fn with_limits(mut self, limits: ResourceLimits) -> Self {
        self.limits = Some(limits);
        self
    }
    /// The same sandbox without the project in its work dir.
    pub fn without_tree(mut self) -> Self {
        self.tree = false;
        self
    }
    /// Mount a size-capped scratch file system at `path`.
    pub fn with_scratch(mut self, path: impl Into<String>, size: impl Into<String>) -> Self {
        self.scratch.push((path.into(), size.into()));
        self
    }
    /// Why a scratch mount cannot be rendered, if one cannot: the path must
    /// be absolute and plain, the size a number with an optional unit.
    pub fn scratch_problem(&self) -> Option<String> {
        self.scratch.iter().find_map(|(path, size)| {
            let plain_path = path.starts_with('/') && path.len() > 1 && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'.')) && !path.split('/').any(|c| c == "..");
            let digits = size.trim_end_matches(['k', 'm', 'g']);
            let plain_size = !digits.is_empty() && digits.len() + 1 >= size.len() && digits.bytes().all(|b| b.is_ascii_digit());
            (!plain_path || !plain_size).then(|| format!("scratch mount `{path}` of size `{size}`: the path must be absolute and plain, the size a number with k, m or g"))
        })
    }
}

/// An isolated environment holding a copy of the project.
#[async_trait]
pub trait Sandbox: Send + Sync {
    /// "docker", "host", "scripted".
    fn backend(&self) -> &str;
    /// Absolute path of the project copy inside the sandbox.
    fn workdir(&self) -> &str;
    /// True when installing packages / changing the system is acceptable
    /// here because the environment is disposable.
    fn allows_system_changes(&self) -> bool;
    /// True when the work dir is a fresh copy with no prior build output, so
    /// a successful build must have produced artifacts.
    fn fresh(&self) -> bool;
    /// Run a shell command.
    async fn exec(&self, command: &str, opts: &ExecOptions) -> Result<CommandOutput>;
    /// Read a file out of the sandbox (path relative to the work dir or absolute).
    async fn read_file(&self, path: &str) -> Result<Vec<u8>>;
    /// Persist the environment as a reusable image. `Ok(None)` when the
    /// backend cannot snapshot.
    async fn snapshot(&self, tag: &str) -> Result<Option<String>>;
    /// Hold what runs here from now on to `limits`, as a sandbox created
    /// with them is held (a field left unset is the configured default, as
    /// at creation), for a sandbox created without limits of its own, under
    /// the configured defaults: a tree built under the limits a build needs,
    /// then run under the ones its reproducers were made under. `Ok(false)` where
    /// the backend holds nothing to limits; an error where the limits
    /// cannot be given (a memory size of 0, which is no limit and which no
    /// update can restore) or the sandbox did not outlast them.
    async fn limit(&self, limits: &ResourceLimits) -> Result<bool>;
    /// End every process that what ran here left running (a daemon a
    /// build started, a program's child that outlived it), so that what
    /// runs next has nothing of an earlier command's beside it: the step
    /// taken before writing what only the harness's own scripts may read.
    /// `Ok(true)` when nothing is left; `Ok(false)` where the backend ends
    /// nothing (the host's processes are the user's own); an error where a
    /// process outlived the step or the step could not run.
    async fn end_processes(&self) -> Result<bool>;
    /// Tear the environment down. Idempotent.
    async fn destroy(&self) -> Result<()>;
}

/// Creates sandboxes.
#[async_trait]
pub trait SandboxProvider: Send + Sync {
    fn backend(&self) -> SandboxBackend;
    async fn create(&self, spec: &SandboxSpec) -> Result<Arc<dyn Sandbox>>;
    /// Whether a snapshot image is available locally.
    async fn image_exists(&self, image: &str) -> Result<bool>;
}

/// Build the configured provider. Docker availability is checked lazily on
/// first `create`, so constructing a provider never touches the daemon.
pub fn provider_for(cfg: &SandboxConfig) -> Arc<dyn SandboxProvider> {
    match cfg.backend {
        SandboxBackend::Docker => Arc::new(DockerProvider::new(cfg.clone())),
        SandboxBackend::Host => Arc::new(HostProvider),
    }
}
