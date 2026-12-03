//! The domain model that flows between pipeline layers.
//!
//! Types here are intentionally storage-agnostic (plain serde structs) so they
//! can be persisted to MongoDB, an in-memory store, or serialized into a
//! report without coupling the core model to any backend.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

/// Seconds since the Unix epoch. Avoids pulling a datetime dependency into the
/// core model; higher layers can format as needed.
pub type UnixSeconds = i64;

/// Current wall-clock time in Unix seconds.
pub fn now() -> UnixSeconds {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Identifier for a single scan run.
pub type ScanId = Uuid;

/// Stable key identifying a project (and a specific state of it) so Layer 1
/// build profiles can be reused across re-targets of the same project/version.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProjectKey {
    /// Human-facing project name.
    pub name: String,
    /// Content hash of the build-relevant inputs (e.g. hash of build files),
    /// so a changed build setup yields a different key.
    pub content_hash: String,
}

/// Commands for one build configuration (plain or sanitized).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildVariant {
    /// Configure/generate steps (e.g. `cmake -S . -B build ...`).
    pub configure: Vec<String>,
    /// Full build steps.
    pub build: Vec<String>,
    /// Extra environment for this variant (e.g. `CFLAGS=-fsanitize=address`).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// What a validated profile was actually proven against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationScope {
    /// Never executed successfully.
    None,
    /// The full build completed.
    Full,
    /// Only a subset target completed — the norm for very large trees
    /// (kernel, browsers), where a full build is neither needed nor cheap.
    Subset { target: String },
}

/// What a validated build actually produced. Collected by code from the
/// sandbox after the steps succeeded; the model never fills this in.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BuildEvidence {
    /// Object/archive/shared-object files written by the build.
    pub objects_built: u32,
    /// Executables written by the build (sample, relative paths).
    pub binaries: Vec<String>,
    /// Entries in `compile_commands.json`, if the profile declared one.
    pub compile_commands_entries: Option<u32>,
    /// Fraction of in-scope sources that appear in the compile database.
    pub compile_commands_coverage: Option<f32>,
    /// Whether a sampled object file carries DWARF debug info
    /// (`None` = could not determine, e.g. no readelf).
    pub debug_info: Option<bool>,
}

/// Result of running the project's own test command once, before any patch.
/// Layer 5 compares against this instead of assuming the suite is green.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TestBaseline {
    pub commands: Vec<String>,
    /// Every command exited 0.
    pub passed: bool,
    /// Exit code of the first failing command, if any.
    pub failing_exit_code: Option<i32>,
    /// Tail of the combined output (for the audit record and Layer 5 diffs).
    pub output_tail: String,
    pub duration_ms: u64,
}

/// Layer 1 output: how to build the target, cached for reuse keyed by
/// [`ProjectKey`]. Everything later layers need to *use* the build lives
/// here: a subset-build template for minimum-viable builds, the test command
/// for Layer 5, a sanitizer variant for Layer 4, and the compile database for
/// Layer 2.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildProfile {
    pub key: ProjectKey,
    /// Detected/declared build system ("cmake", "kbuild", ...; "unknown").
    pub build_system: String,
    /// Base container image the environment was built from.
    pub base_image: Option<String>,
    /// Snapshot image with dependencies installed and the validated build
    /// done. Reusing it skips setup entirely. `None` on the host backend.
    pub image: Option<String>,
    /// Dependency installation steps. Only ever executed inside a sandbox.
    pub setup: Vec<String>,
    /// The plain (debug, unoptimized) build.
    pub plain: BuildVariant,
    /// Template for building a subset; `{target}` is replaced by a path,
    /// directory, or target name (kernel: `make {target}`; CMake:
    /// `cmake --build build --target {target}`).
    pub build_subset: Option<String>,
    /// How to run the project's own test suite (Layer 5 functionality check).
    pub test: Vec<String>,
    /// Sanitizer build (ASan/UBSan or KASAN config fragments), validated
    /// lazily by Layer 4 when first needed.
    pub sanitized: Option<BuildVariant>,
    /// Where `compile_commands.json` lands, relative to the project root.
    pub compile_commands: Option<PathBuf>,
    /// Host-side copy of the compile database, exported after validation
    /// (under the data dir) so Layer 2 can read it without the container.
    #[serde(default)]
    pub compile_db_export: Option<PathBuf>,
    /// Toolchain/libraries the build needs.
    pub dependencies: Vec<String>,
    /// Whether the profile was executed successfully (see `validation`).
    pub validated: bool,
    pub validation: ValidationScope,
    /// What the validated build produced.
    #[serde(default)]
    pub evidence: BuildEvidence,
    /// The test command's result on the unpatched tree, if `test` is set.
    #[serde(default)]
    pub test_baseline: Option<TestBaseline>,
    /// Snapshot images of validated sanitizer+coverage variants, keyed by
    /// variant name ("address+undefined", "thread"). Built lazily by
    /// Layer 4 from `image`, validated by evidence (sanitizer symbols,
    /// coverage notes), reused across scans.
    #[serde(default)]
    pub sanitized_images: BTreeMap<String, String>,
    /// Whether each sanitizer image carries coverage notes, by variant
    /// name, as its build's evidence showed. An image kept without them
    /// (a repair that could not bring the flag to the compiler, an image
    /// with no gcov that reads its notes) says so here, and its runs report
    /// reachability as unknown instead of "not reached". A variant missing
    /// from the map was recorded before this was kept.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub image_coverage: BTreeMap<String, bool>,
    /// The compiler flags each sanitizer image was made for, by variant
    /// name: what the variant asked for when the image was built, whether
    /// or not its build brought every flag to the compiler (an image kept
    /// without coverage was accepted for these flags). An image is current
    /// while it was made for every flag its variant asks for today. A
    /// variant missing from the map was recorded before this was kept, and
    /// its commands say what it was built with.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub image_flags: BTreeMap<String, String>,
    /// The validated configure/build commands behind each sanitizer image,
    /// by variant name; Layer 5 rebuilds a patched tree with these.
    #[serde(default)]
    pub variants: BTreeMap<String, BuildVariant>,
    /// What the snapshot offers fuzzing campaigns, as code found it;
    /// `None` until a scan with fuzzing on looked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fuzz: Option<FuzzToolchain>,
    /// Backend / base image / mount mode the profile was validated in. Part
    /// of the project key, so a changed environment never reuses a profile.
    #[serde(default)]
    pub env_fingerprint: String,
    /// Validation attempts it took (1 = first try).
    pub attempts: u32,
    /// Agent exploration steps consumed (0 for heuristic-only profiles).
    pub agent_steps: u32,
    /// Agent notes about the build (quirks, caveats, what was skipped).
    pub notes: String,
    pub created_at: UnixSeconds,
}

impl BuildProfile {
    /// An empty, unvalidated profile for a key.
    pub fn empty(key: ProjectKey) -> Self {
        Self {
            key,
            build_system: "unknown".into(),
            base_image: None,
            image: None,
            setup: Vec::new(),
            plain: BuildVariant::default(),
            build_subset: None,
            test: Vec::new(),
            sanitized: None,
            compile_commands: None,
            compile_db_export: None,
            dependencies: Vec::new(),
            validated: false,
            validation: ValidationScope::None,
            evidence: BuildEvidence::default(),
            test_baseline: None,
            sanitized_images: BTreeMap::new(),
            image_coverage: BTreeMap::new(),
            image_flags: BTreeMap::new(),
            variants: BTreeMap::new(),
            fuzz: None,
            env_fingerprint: String::new(),
            attempts: 0,
            agent_steps: 0,
            notes: String::new(),
            created_at: now(),
        }
    }

    /// Render the subset template for a target, if the profile has one.
    pub fn subset_command(&self, target: &str) -> Option<String> {
        self.build_subset.as_ref().map(|t| t.replace("{target}", target))
    }
}

/// What a profile's snapshot offers fuzzing campaigns, found by code:
/// clang with libFuzzer and the sanitizer runtimes, the UBSan checks
/// both compilers report, and the fuzzing build made from the snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzToolchain {
    /// clang, libFuzzer and the runtimes work in the profile's `image`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ready: bool,
    /// The symbolizer campaigns are given as `ASAN_SYMBOLIZER_PATH`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub symbolizer: String,
    /// The UBSan checks the fuzzing build carries: those both compilers
    /// reported in the probe.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub checks: Vec<String>,
    /// The standard build's checks a campaign does not have: its blind
    /// spots.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<String>,
    /// Installs of the toolchain tried for this profile.
    pub install_attempts: u32,
    /// No install will give this profile the toolchain: one ran to its end
    /// and the probe still failed, or every attempt allowed failed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub final_failure: bool,
    /// The fuzzing build did not validate, with its last output. It is not
    /// tried again for this profile; a changed build file makes another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build_failed: Option<String>,
    /// The libraries the fuzzing build made.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub libraries: Vec<String>,
    /// How it got there, or why it did not.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A CWE identifier, e.g. `CWE-416` (use-after-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cwe(pub String);

/// Triage severity. Deliberately coarse; triage, not scoring theater.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// A span in a source file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeLocation {
    /// Path relative to the project root.
    pub file: PathBuf,
    pub line_start: u32,
    pub line_end: u32,
}

/// Model-call accounting for a layer or a whole scan.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenLedger {
    pub calls: u32,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    /// Prompt tokens served from the provider's cache (a subset of
    /// `prompt_tokens`); budgets and caps leave them out.
    #[serde(default)]
    pub cached_tokens: u64,
}

impl TokenLedger {
    /// Every token sent and received, cache reads included.
    pub fn total(&self) -> u64 {
        self.prompt_tokens + self.completion_tokens
    }
    /// What the calls cost: prompt tokens not served from cache, plus
    /// completions. `pipeline.max_tokens_per_scan` and the per-cluster
    /// caps count these.
    pub fn fresh(&self) -> u64 {
        self.prompt_tokens.saturating_sub(self.cached_tokens) + self.completion_tokens
    }
    pub fn add(&mut self, prompt: u64, completion: u64, cached: u64) {
        self.calls += 1;
        self.prompt_tokens += prompt;
        self.completion_tokens += completion;
        self.cached_tokens += cached.min(prompt);
    }
    pub fn merge(&mut self, other: &TokenLedger) {
        self.calls += other.calls;
        self.prompt_tokens += other.prompt_tokens;
        self.completion_tokens += other.completion_tokens;
        self.cached_tokens += other.cached_tokens;
    }
}

// ---------------------------------------------------------------------------
// Layer 2 — static facts (produced by code, never by a model)
// ---------------------------------------------------------------------------

/// Why a function counts as an entry point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// Non-static function declared in a public header.
    PublicApi,
    Main,
    /// `LLVMFuzzerTestOneInput` and friends: read for entry information;
    /// `fuzz_reproducer` may run one as `harness_file`.
    FuzzHarness,
    /// A function in a test program.
    TestProgram,
    /// Named by the operator.
    Hint,
}

/// A parameter or struct field: name and the type as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub type_text: String,
}

/// How a function touches a value of some struct type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchKind {
    Read,
    Write,
    Alloc,
    Free,
    Lock,
    Unlock,
    /// Passed whole to another function (possible mutation out of sight).
    PassedToCall,
}

/// One static observation: `function` touches `type_name[.field]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectTouch {
    pub type_name: String,
    pub field: Option<String>,
    pub kind: TouchKind,
    pub line: u32,
    /// For `Free` and `PassedToCall`: the function the object or the
    /// member is handed to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callee: Option<String>,
}

/// A call that one arm of a selection (a `switch`, or an `if` / `else if`
/// chain) makes under a test of a struct member, and a sibling arm of the
/// same selection makes without one. It is the shape of a check of this
/// side's own state (what it asked for, its mode, its role) that a path
/// chosen by someone else skips (CWE-841), and as often a difference the
/// arms mean to have: the facts say where, not which.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmDifference {
    /// The function the arms call.
    pub callee: String,
    /// The struct the tested member belongs to, under the name its
    /// record carries, as touches are filed (`Graph::canonical_type` of
    /// it is itself); where the tree's types do not say which struct that
    /// is, the type the access starts from, under its record's name where
    /// it has one, and empty where the function declares nothing the
    /// access starts from.
    pub type_name: String,
    /// The member; where the tree's types do not say which struct a
    /// member reached through others belongs to, the path to it from
    /// `type_name` (`state.upload`).
    pub field: String,
    /// The member as the code spells it where the first arm tests it
    /// (`data->state.upload`); for a test through a local copy, as the
    /// copy is taken.
    pub written: String,
    /// The local the first arm tests the member through, where it tests
    /// a copy (`up`, after `int up = s->req.sending;`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,
    /// The line the selection starts on.
    pub selection_line: u32,
    /// Arms that test the member on the way to every call of the callee
    /// they make, each with the line of its first such call and test.
    pub with: Vec<ArmCall>,
    /// Arms that call the callee with no test of the member on the way,
    /// each with the line of its first call.
    pub without: Vec<ArmCall>,
}

/// One arm of an [`ArmDifference`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArmCall {
    /// The arm as written: `case TFTP_EVENT_ACK`, `else if (type == 2)`, `else`.
    pub arm: String,
    pub call_line: u32,
    /// The line of the test of the member on the way to the call; none
    /// on the side without.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_line: Option<u32>,
}

impl ArmDifference {
    /// The member as code names it: `UrlState.upload`, or as written
    /// where no type is known.
    pub fn member(&self) -> String {
        if self.type_name.is_empty() {
            self.written.clone()
        } else {
            format!("{}.{}", self.type_name, self.field)
        }
    }
}

/// A function definition as parsed from source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionRecord {
    pub id: Uuid,
    /// Relative to the project root.
    pub file: PathBuf,
    pub name: String,
    /// Declarator text as written (`int parse(const char *s, size_t n)`).
    pub signature: String,
    pub params: Vec<Param>,
    pub return_type: String,
    pub line_start: u32,
    pub line_end: u32,
    /// SHA-256 of the body text; the incremental-analysis key.
    pub body_hash: String,
    pub is_static: bool,
    /// Callee identifiers found in the body (deduplicated, in order).
    pub calls: Vec<String>,
    pub entry: Option<EntryKind>,
    /// Reachable from some entry point over resolved call edges.
    pub reachable: bool,
    /// BFS depth from the nearest entry point.
    pub call_depth: Option<u32>,
    /// Whether the file appears in the build's compile database
    /// (`None` = no database available).
    pub compiled: Option<bool>,
    /// The file was compiled but this definition was not: clang parsed the
    /// unit with the build's flags and the function is absent from it
    /// (removed by the preprocessor in this configuration, e.g. another
    /// TLS backend). Such code cannot run in the build the scan works on.
    #[serde(default)]
    pub excluded: bool,
    pub touches: Vec<ObjectTouch>,
    /// Calls one arm of a selection makes under a test of a struct member
    /// and a sibling arm makes without one. Facts stored before these were
    /// read have none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arm_differences: Vec<ArmDifference>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypeKind {
    Struct,
    Union,
    Enum,
    Class,
    Typedef,
}

/// A type definition as parsed from source.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TypeRecord {
    pub id: Uuid,
    pub file: PathBuf,
    pub name: String,
    pub kind: TypeKind,
    pub fields: Vec<Param>,
    pub line_start: u32,
    pub line_end: u32,
    /// The other names code declares objects of this type by: its
    /// typedefs, and typedefs of a pointer to it. Every touch is filed
    /// under `name`; a type as a declaration writes it is resolved
    /// through these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
}

/// A name a `typedef` (or a C++ `using` alias) of the tree declares, one
/// per declarator: `typedef struct link *link_p, link_t;` is two. Every
/// type name the tree gives, scalar, struct or function type alike, so
/// that a later layer can tell a name the tree declares from one only
/// code outside it does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypedefRecord {
    pub name: String,
    /// The type the name stands for, as the typedef writes it with the
    /// declarator's pointers, arrays and parameter list and without the
    /// name: `struct link *`, `unsigned char`, `int (*)(void *)`. A
    /// struct, union or enum the typedef defines is written by its
    /// keyword and tag alone (`struct link`, or `struct` without a tag).
    pub target: String,
    pub file: PathBuf,
    pub line: u32,
}

/// A resolved (or unresolved) call relationship.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEdge {
    pub from: Uuid,
    /// `None` when the callee is not defined in scope (library, macro, …).
    pub to: Option<Uuid>,
    pub callee: String,
    pub sites: u32,
    /// The callee's address is taken (directly or through a file-scope
    /// table of function pointers) rather than called by name.
    #[serde(default)]
    pub indirect: bool,
}

/// Summary of how one function touches a shared object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectToucher {
    pub function: Uuid,
    pub name: String,
    pub file: PathBuf,
    pub kinds: Vec<TouchKind>,
    pub fields: Vec<String>,
    /// The function is reachable from an entry point.
    pub reachable: bool,
}

/// The model's lifespan narrative for a shared object.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ObjectNarrative {
    pub ownership: String,
    pub invariants: Vec<String>,
    /// Functions that mutate the object outside the obvious call chains.
    pub off_path_mutators: Vec<String>,
    /// Field pairs/sets whose consistency matters (buf/len, ptr/count…).
    pub race_prone_fields: Vec<String>,
    pub notes: String,
    pub model: String,
}

/// The README's object-lifespan analysis as a first-class record: every
/// function that touches a struct type during its life, from static facts,
/// plus the model's narrative on top.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedObject {
    pub id: Uuid,
    pub type_name: String,
    pub type_id: Option<Uuid>,
    pub touched_by: Vec<ObjectToucher>,
    pub alloc_sites: Vec<String>,
    pub free_sites: Vec<String>,
    /// Functions that lock/unlock around accesses.
    pub lock_functions: Vec<String>,
    /// Higher = more interesting to Layer 3 (touch breadth, reachability).
    pub priority: u32,
    pub narrative: Option<ObjectNarrative>,
}

/// What a function does with the memory it is handed or hands out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleKind {
    /// Returns an object the caller owns.
    Allocator,
    /// Releases the object its argument points to: the pointer dangles.
    Deallocator,
    /// Releases what its argument owns; the argument itself stays valid.
    Clears,
}

/// Where an API role came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleSource {
    /// A name the facts hold no definition for (a library function or a
    /// macro), by the name alone: `X509_free`, `curlx_free`.
    Name,
    /// Proposed by the model for a function of the tree and checked
    /// against the facts: the parameter exists and the call graph reaches
    /// an allocator or deallocator.
    Model,
}

/// The memory role of one function of the project's API or of a library
/// it calls: the project's own `malloc` and `free`, which no fixed list
/// of names knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiRole {
    pub name: String,
    /// The function's record; `None` for a function outside the tree.
    #[serde(default)]
    pub function: Option<Uuid>,
    pub kind: RoleKind,
    /// The parameter released (deallocator, clears), by name.
    #[serde(default)]
    pub param: Option<String>,
    /// An allocator that can return NULL.
    #[serde(default)]
    pub may_return_null: bool,
    pub source: RoleSource,
    #[serde(default)]
    pub note: String,
}

impl ApiRole {
    /// One line for a prompt: `freecookie(co): releases co; the pointer dangles`.
    pub fn describe(&self) -> String {
        let arg = self.param.as_deref().unwrap_or("its argument");
        let what = match self.kind {
            RoleKind::Allocator if self.may_return_null => "returns an object the caller owns; can return NULL".to_string(),
            RoleKind::Allocator => "returns an object the caller owns".to_string(),
            RoleKind::Deallocator => format!("releases {arg}; the pointer dangles afterwards"),
            RoleKind::Clears => format!("releases what {arg} owns; {arg} itself stays valid"),
        };
        match self.source {
            RoleSource::Name => format!("{}: {what} (by its name)", self.name),
            RoleSource::Model => format!("{}: {what}", self.name),
        }
    }
}

/// A defect this project fixed before, generalised from the fixing commit
/// so the same mistake can be looked for where it was not fixed.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FixPattern {
    /// The fixing commit (full hash) and its subject.
    pub commit: String,
    pub subject: String,
    pub family: Option<CweFamily>,
    pub cwe: String,
    /// What the code did wrong before the fix, in terms that apply to
    /// other code of the project.
    pub flaw: String,
    /// What the fix does about it.
    pub fix: String,
    /// Functions, macros and fields whose other uses can carry the same
    /// flaw; each one exists in the facts.
    pub anchors: Vec<String>,
    /// Functions the commit changed (from the diff's hunk headers).
    pub fixed_functions: Vec<String>,
    /// The diff, capped, for the hunter.
    pub diff: String,
    pub model: String,
}

/// Something the project, or a specification it points at, says its code
/// does: a passage quoted from a document, with what it requires. The
/// quote was found in its source by code. Rules are what a defect with
/// no sanitizer-visible outcome is measured against.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectRule {
    /// Stable short id (hash of source and quote).
    pub id: String,
    /// A path relative to the project root, or the URL a page was fetched from.
    pub source: String,
    /// The document is outside the tree (a specification the tree links to).
    pub external: bool,
    /// The passage, verbatim.
    pub quote: String,
    /// What it requires of the code, in one sentence.
    pub rule: String,
    /// Terms the rule is about, for finding the code it governs.
    pub subjects: Vec<String>,
}

// ---------------------------------------------------------------------------
// Layer 2 — model-written context
// ---------------------------------------------------------------------------

/// One function's one-line summary inside a file briefing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionBrief {
    pub name: String,
    pub summary: String,
}

/// Layer 2 base unit: the per-file security briefing (Aisle-style agent
/// decomposition of a single file, given that file's static facts as
/// context). This is the "node" in the project relationship graph.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisUnit {
    pub id: Uuid,
    pub location: CodeLocation,
    /// SHA-256 of the file contents; the incremental-analysis key.
    #[serde(default)]
    pub file_hash: String,
    /// Plain-language summary of what this code does.
    pub summary: String,
    /// Where untrusted/external input enters this unit.
    pub untrusted_inputs: Vec<String>,
    /// Fixed-size buffers worth tracking for overflow reasoning.
    pub fixed_size_buffers: Vec<String>,
    /// Parameters/fields that may be NULL.
    pub nullable: Vec<String>,
    /// Functions this unit calls (outgoing edges, by symbol) — as the model
    /// saw them; compare with `CallEdge`s for discrepancies.
    pub calls: Vec<String>,
    /// Object-lifespan notes: how this unit mutates shared/long-lived objects,
    /// including off-path mutations relevant to races and state corruption.
    pub lifespan_notes: Vec<String>,
    /// Invariants the code relies on (sizes, ordering, ownership).
    #[serde(default)]
    pub invariants: Vec<String>,
    /// Project conventions visible here (error handling, locking, naming).
    #[serde(default)]
    pub conventions: Vec<String>,
    #[serde(default)]
    pub functions: Vec<FunctionBrief>,
    /// Claims the model made that the static facts contradict.
    #[serde(default)]
    pub discrepancies: Vec<String>,
    #[serde(default)]
    pub model: String,
    pub created_at: UnixSeconds,
}

/// Trust level of an input as the model judged it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Untrusted,
    Validated,
    Internal,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputNote {
    pub name: String,
    pub trust: Trust,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalleeAssumption {
    pub callee: String,
    pub assumption: String,
}

/// Per-function annotation (OpenAnt-style self-contained unit: the function,
/// its file briefing, and its callees inlined to a token budget).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionUnit {
    pub id: Uuid,
    pub function: Uuid,
    pub name: String,
    pub file: PathBuf,
    pub body_hash: String,
    pub purpose: String,
    pub inputs: Vec<InputNote>,
    /// Buffer/length pairs and index/bound relationships.
    pub size_relations: Vec<String>,
    pub null_assumptions: Vec<String>,
    pub ownership: Vec<String>,
    /// Shared/global state this function changes.
    pub side_effects: Vec<String>,
    pub error_paths: Vec<String>,
    /// What this function assumes its callees guarantee — the semantic
    /// relationship edges.
    pub assumes_of_callees: Vec<CalleeAssumption>,
    pub risk_notes: Vec<String>,
    /// Callees that were inlined into the context.
    pub context_functions: Vec<String>,
    pub model: String,
    pub created_at: UnixSeconds,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// A business unit / subsystem (FuzzingBrain's "direction"): what the
/// operator picks for a targeted scan and what Layer 3 schedules by.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subsystem {
    pub id: Uuid,
    pub name: String,
    pub description: String,
    pub entry_functions: Vec<String>,
    pub core_functions: Vec<String>,
    pub paths: Vec<PathBuf>,
    pub risk_level: RiskLevel,
    pub risk_reason: String,
    pub model: String,
}

/// Where a relationship edge came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeSource {
    Static,
    Model,
}

/// Layer 2 relationship: an edge extending analysis across units.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelationshipEdge {
    pub id: Uuid,
    pub from: Uuid,
    pub to: Uuid,
    /// What the relationship is (call, field_write, assumes, aliases, ...).
    pub kind: String,
    /// Cross-file reasoning that justifies the edge.
    pub rationale: String,
    #[serde(default = "edge_source_default")]
    pub source: EdgeSource,
}

fn edge_source_default() -> EdgeSource {
    EdgeSource::Model
}

// ---------------------------------------------------------------------------
// Layer 3 — candidate discovery
// ---------------------------------------------------------------------------

/// The README's C/C++ vulnerability-class families (Layer 3 prompting).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CweFamily {
    /// OOB read/write, stack/heap overflow, off-by-one (CWE-125/787/121/122/193).
    Spatial,
    /// UAF, double free, invalid free, uninitialised use (CWE-416/415/590/457).
    Temporal,
    /// NULL deref, dangling pointers, type confusion (CWE-476/843).
    Pointer,
    /// Overflow/underflow/signedness/truncation feeding sizes (CWE-190/191/194/195/197).
    Integer,
    /// Races, TOCTOU, deadlock (CWE-362/367/833).
    Concurrency,
    /// Format string, command injection, path traversal (CWE-134/78/22).
    Input,
    /// Leaks, unchecked returns, error handling (CWE-401/772/252).
    Resource,
    /// Divide by zero, wrong buffer-size calculation (CWE-369/131).
    Arithmetic,
    /// A security decision that does not hold: a check skipped on some
    /// path, a reuse or cache key that leaves out what the decision
    /// depends on, an attribute parsed two ways, a stated rule not
    /// enforced (CWE-295/287/863/488/436/573). No memory error: the
    /// reproducer asserts the rule.
    Logic,
}

impl CweFamily {
    /// The states a family's defects can show as when no signal is
    /// raised, by `StatePrediction::kind`: a write outside an object
    /// for the write itself or a size computed wrongly before it; an
    /// access after the project's own release for a dangling pointer;
    /// input used as a format for the input family; a credential at a
    /// peer the application never named for a decision that does not
    /// hold or input that redirects the target.
    pub fn observable_states(self) -> &'static [&'static str] {
        match self {
            CweFamily::Spatial | CweFamily::Integer | CweFamily::Arithmetic => &["write-outside-object"],
            CweFamily::Temporal | CweFamily::Pointer => &["access-after-release"],
            CweFamily::Input => &["input-as-format", "credential-at-unnamed-peer"],
            CweFamily::Logic => &["credential-at-unnamed-peer"],
            _ => &[],
        }
    }

    pub const ALL: &'static [CweFamily] = &[
        CweFamily::Spatial,
        CweFamily::Temporal,
        CweFamily::Pointer,
        CweFamily::Integer,
        CweFamily::Concurrency,
        CweFamily::Input,
        CweFamily::Resource,
        CweFamily::Arithmetic,
        CweFamily::Logic,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CweFamily::Spatial => "spatial",
            CweFamily::Temporal => "temporal",
            CweFamily::Pointer => "pointer",
            CweFamily::Integer => "integer",
            CweFamily::Concurrency => "concurrency",
            CweFamily::Input => "input",
            CweFamily::Resource => "resource",
            CweFamily::Arithmetic => "arithmetic",
            CweFamily::Logic => "logic",
        }
    }

    pub fn parse(s: &str) -> Option<CweFamily> {
        let s = s.trim().to_ascii_lowercase();
        CweFamily::ALL.iter().copied().find(|f| f.as_str() == s)
    }

    /// Family for a CWE id such as `CWE-416`.
    pub fn for_cwe(cwe: &str) -> Option<CweFamily> {
        let n: u32 = cwe.trim().trim_start_matches("CWE-").trim_start_matches("cwe-").parse().ok()?;
        Some(match n {
            125 | 787 | 121 | 122 | 193 | 119 | 120 | 124 | 126 | 127 | 170 | 805 | 806 => CweFamily::Spatial,
            416 | 415 | 590 | 457 | 825 | 908 | 909 => CweFamily::Temporal,
            476 | 843 | 822 | 824 => CweFamily::Pointer,
            190 | 191 | 194 | 195 | 196 | 197 | 681 => CweFamily::Integer,
            362 | 367 | 366 | 833 | 764 | 667 => CweFamily::Concurrency,
            134 | 78 | 22 | 77 | 88 | 73 => CweFamily::Input,
            401 | 772 | 252 | 404 | 775 | 391 | 703 | 400 | 606 | 674 | 770 | 834 | 835 => CweFamily::Resource,
            369 | 131 | 128 | 682 => CweFamily::Arithmetic,
            295 | 287 | 284 | 285 | 290 | 294 | 297 | 299 | 306 | 345 | 346 | 347 | 358 | 372 | 436 | 444 | 488 | 573 | 597 | 613 | 639 | 693 | 697 | 841 | 862 | 863 | 200 | 201 => CweFamily::Logic,
            _ => return None,
        })
    }

    /// The CWEs the README lists for this family, for prompts.
    pub fn cwes(&self) -> &'static str {
        match self {
            CweFamily::Spatial => "CWE-125/787 out-of-bounds read/write, CWE-121/122 stack/heap buffer overflow, CWE-193 off-by-one",
            CweFamily::Temporal => "CWE-416 use-after-free, CWE-415 double free, CWE-590 invalid free, CWE-457 use of uninitialised memory",
            CweFamily::Pointer => "CWE-476 NULL dereference, dangling pointers, CWE-843 type confusion",
            CweFamily::Integer => "CWE-190 overflow/wraparound, CWE-191 underflow, CWE-194/195/197 signedness and lossy conversions feeding allocations or indices",
            CweFamily::Concurrency => "CWE-362 races on shared object state, CWE-367 TOCTOU, CWE-833 deadlock",
            CweFamily::Input => "CWE-134 format string, CWE-78 command injection, CWE-22 path traversal",
            CweFamily::Resource => "CWE-401/772 resource leaks, CWE-252 unchecked return values, improper error handling, CWE-835/834/674 a loop or recursion that outside data can keep running with no bound of its own, CWE-400/770 work or allocation without limit",
            CweFamily::Arithmetic => "CWE-369 divide by zero, CWE-131 incorrect calculation of buffer size",
            CweFamily::Logic => "CWE-295/287 a certificate, key or credential check that some path skips, CWE-863/693 a policy enforced on one path and not another, CWE-488 state reused across a boundary its reuse key ignores, CWE-436 an attribute parsed two ways, CWE-573 a rule the project or its protocol states and the code does not enforce",
        }
    }
}

/// The triage signal a reproducer is expected to produce for a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedSignal {
    Asan,
    Ubsan,
    Tsan,
    Msan,
    Assertion,
    Crash,
    Hang,
    Unknown,
}

impl ExpectedSignal {
    pub fn parse(s: &str) -> ExpectedSignal {
        match s.trim().to_ascii_lowercase().as_str() {
            "asan" | "addresssanitizer" | "address" => ExpectedSignal::Asan,
            "ubsan" | "undefinedbehaviorsanitizer" | "undefined" => ExpectedSignal::Ubsan,
            "tsan" | "threadsanitizer" | "thread" => ExpectedSignal::Tsan,
            "msan" | "memorysanitizer" | "memory" => ExpectedSignal::Msan,
            "assertion" | "assert" => ExpectedSignal::Assertion,
            "crash" | "segv" | "sigsegv" | "abort" => ExpectedSignal::Crash,
            "hang" | "timeout" | "deadlock" => ExpectedSignal::Hang,
            _ => ExpectedSignal::Unknown,
        }
    }
}

/// Who decides whether a defect is reached. It is the first thing a
/// maintainer asks of a report: a fault that data from outside can
/// cause is a vulnerability, one that needs the calling application to
/// do something is at most a bug in an interface, and one that needs
/// the machine to fail is a robustness note.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trigger {
    /// Data from outside alone: the contents of a file, the bytes a
    /// peer sends, an argument an ordinary application passes through
    /// from its user.
    Input,
    /// The calling application: the order of its calls, the lifetime of
    /// what it owns, an option it sets, what its callbacks do.
    Caller,
    /// A failure of the environment: an allocation or a system call
    /// that fails.
    Fault,
    /// Nobody has said.
    #[default]
    Unknown,
}

impl Trigger {
    pub fn parse(s: &str) -> Trigger {
        match s.trim().to_ascii_lowercase().as_str() {
            "input" | "data" | "attacker" | "untrusted" => Trigger::Input,
            "caller" | "application" | "api" | "misuse" => Trigger::Caller,
            "fault" | "failure" | "oom" | "environment" => Trigger::Fault,
            _ => Trigger::Unknown,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            Trigger::Input => "input",
            Trigger::Caller => "caller",
            Trigger::Fault => "fault",
            Trigger::Unknown => "unknown",
        }
    }
}

/// What a defect of a class does when it happens, as the worst
/// technical impact its CWE entry lists. It says nothing about a
/// particular defect and nothing about what one could be used for: it
/// orders the work, so that a possible write outside a buffer is looked
/// at before a possible leak. A report states only what was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Impact {
    /// Memory written, freed or interpreted out of turn.
    Memory,
    /// A boundary the program draws does not hold: a check, a scope, an
    /// identity, or which command, path or peer the input may choose.
    Boundary,
    /// Memory read out of turn.
    Read,
    /// The process stops or stalls.
    Stop,
    /// A resource or an error is lost.
    Hygiene,
}

impl Impact {
    pub fn as_str(&self) -> &'static str {
        match self {
            Impact::Memory => "memory",
            Impact::Boundary => "boundary",
            Impact::Read => "read",
            Impact::Stop => "stop",
            Impact::Hygiene => "hygiene",
        }
    }

    pub fn parse(s: &str) -> Option<Impact> {
        [Impact::Memory, Impact::Boundary, Impact::Read, Impact::Stop, Impact::Hygiene].into_iter().find(|i| i.as_str() == s.trim())
    }

    /// The impact of a CWE entry, from its "Common Consequences".
    pub fn for_cwe(cwe: &str) -> Option<Impact> {
        let n: u32 = cwe.trim().trim_start_matches("CWE-").trim_start_matches("cwe-").parse().ok()?;
        Some(match n {
            119 | 120 | 121 | 122 | 123 | 124 | 129 | 131 | 134 | 170 | 190 | 191 | 193 | 194 | 195 | 196 | 197 | 415 | 416 | 590 | 680 | 681 | 761 | 762 | 763 | 786 | 787 | 788 | 805 | 806 | 822 | 823 | 824 | 825 | 843 => Impact::Memory,
            22 | 23 | 36 | 59 | 73 | 74 | 77 | 78 | 88 | 91 | 93 | 94 | 113 | 200 | 201 | 203 | 208 | 209 | 284 | 285 | 287 | 288 | 290 | 294 | 295 | 297 | 299 | 300 | 306 | 311 | 312 | 319 | 345 | 346 | 347 | 350 | 352 | 358 | 367 | 372 | 384 | 425 | 436 | 441 | 444 | 488 | 522 | 523 | 573 | 597 | 601 | 610 | 611 | 613 | 639 | 640 | 668 | 669 | 693 | 697 | 706 | 732 | 841 | 862 | 863 | 918 | 1023 => Impact::Boundary,
            125 | 126 | 127 | 226 | 244 | 457 | 908 | 909 => Impact::Read,
            20 | 248 | 362 | 366 | 369 | 400 | 476 | 617 | 662 | 667 | 674 | 764 | 770 | 776 | 789 | 833 | 834 | 835 => Impact::Stop,
            252 | 253 | 390 | 391 | 392 | 394 | 396 | 397 | 401 | 404 | 459 | 544 | 703 | 754 | 755 | 772 | 775 => Impact::Hygiene,
            _ => return None,
        })
    }

    /// The impact of a family whose point names no CWE entry this
    /// table knows.
    pub fn for_family(family: CweFamily) -> Impact {
        match family {
            CweFamily::Spatial | CweFamily::Temporal | CweFamily::Integer => Impact::Memory,
            CweFamily::Input | CweFamily::Logic => Impact::Boundary,
            CweFamily::Pointer | CweFamily::Concurrency | CweFamily::Arithmetic => Impact::Stop,
            CweFamily::Resource => Impact::Hygiene,
        }
    }
}

/// The adversarial verifier's conclusion about a point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Dropped: the verifier quoted code that prevents the defect.
    Rejected,
    /// Not refuted, but something could not be established statically.
    Plausible,
    /// Path traced from an entry point and the missing/wrong guard shown.
    Confirmed,
}

/// What the verifier established, with the evidence it quoted.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Verification {
    pub verdict: Option<Verdict>,
    /// Source quotes the verdict rests on (guards checked, missing checks).
    pub evidence: Vec<String>,
    /// Function names from an entry point to the suspicious location.
    pub reachability_path: Vec<String>,
    /// The verifier rewrote the description because the story was wrong
    /// but the location right.
    pub corrected: bool,
    pub reasoning: String,
    /// 0.0–1.0.
    pub confidence: f32,
    /// Untrusted (attacker-influenced) data can reach the defect through
    /// normal use of the project.
    pub attacker_reachable: bool,
    /// Only reachable by calling the API outside its documented contract
    /// (e.g. passing INT_MIN where the docs say 8..15). Real, but low value.
    pub api_misuse_only: bool,
    /// What the project's documentation says about the call sequence the
    /// trigger needs; every passage was found in its file by code.
    pub contract: Vec<ContractQuote>,
    /// For a logic defect: the rule that does not hold, as the project
    /// states it (documentation, a header, a comment, the code that
    /// enforces it elsewhere); every passage was found in its file by code.
    pub rule: Vec<ContractQuote>,
    /// A specification outside the tree the verifier named for the rule
    /// (an RFC section). Nothing checked it: such a point is never
    /// `confirmed` on it alone.
    pub external_rule: String,
    /// The state by which reproduction can decide this defect by code,
    /// as `StatePrediction::kind` names it; empty when there is none. A
    /// logic point with no rule to quote stays `plausible`, and this
    /// puts it ahead of the other plausible points for reproduction.
    #[serde(default)]
    pub observable: String,
    /// The report the claim predicts a run shows when the defect happens,
    /// named before reproduction: a `ReportKind::name`, or `none` for a
    /// defect that shows as no report; empty when the verifier named none.
    /// Layer 4 matches a run on exactly this report in the predicted place
    /// even where the family's kinds leave it out.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub predicted_report: String,
    /// The defect is reached only when the environment fails: an
    /// allocation or a system call that returns an error.
    #[serde(default)]
    pub fault_only: bool,
    /// What the project's own security policy says about a defect of
    /// this kind, when it says it is not treated as a vulnerability:
    /// passages of the policy document, each found there by code.
    #[serde(default)]
    pub policy: Vec<ContractQuote>,
    /// The build option or runtime setting the trigger needs, when it
    /// is not the default; empty for the default configuration.
    #[serde(default)]
    pub configuration: String,
    /// For a rejection that stands on the project's documentation: the
    /// cases in which the code does not prevent what the point
    /// describes, and the documentation says that is intended.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remaining_cases: Vec<String>,
    /// The second look a rejection was given, when it was given one.
    #[serde(default)]
    pub challenge: Option<Challenge>,
    pub model: String,
    pub agent_steps: u32,
}

/// A second, independent look at a rejection. A rejection is the one
/// verdict that ends a point, and the usual way one goes wrong is that
/// every quote is real and the inference from them is not. The
/// challenger is given the argument and asked to break it; where it
/// shows, with lines code finds in the functions it names, a path on
/// which the quoted guard does not hold, the point is `plausible` again.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Challenge {
    /// The rejection did not survive.
    pub overturned: bool,
    /// What the challenger found, or which alternatives it examined.
    pub reasoning: String,
    /// The lines the counter-argument rests on, each found in the
    /// function it names.
    pub evidence: Vec<String>,
    /// The verdict's own reasoning, kept when the rejection is overturned.
    pub rejected_because: String,
    pub model: String,
}

/// A passage of the project's documentation, verbatim, with its file.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContractQuote {
    pub file: String,
    pub quote: String,
}

impl Verification {
    /// The trigger breaks a rule the project's documentation states: the
    /// behaviour is documented, so it is neither reproduced nor reported.
    pub fn documented_misuse(&self) -> bool {
        self.api_misuse_only && !self.contract.is_empty()
    }

    /// The report the claim predicts, when it predicts one.
    pub fn predicts(&self) -> Option<&'static ReportKind> {
        ReportKind::named(&self.predicted_report)
    }

    /// The project's own security policy says a defect of this kind is
    /// not a vulnerability: it is a bug, and is reported as one.
    pub fn out_of_policy(&self) -> bool {
        !self.policy.is_empty() && self.verdict != Some(Verdict::Rejected)
    }

    /// The verifier ran out of steps or answered in prose: the record
    /// holds a placeholder verdict and says nothing about the point.
    pub fn unassessed(&self) -> bool {
        self.evidence.is_empty() && self.reasoning.starts_with("verifier ")
    }

    /// Who decides the trigger, as the verifier found it. A rejection
    /// and an unassessed point say nothing.
    pub fn trigger(&self) -> Trigger {
        if self.verdict.is_none() || self.verdict == Some(Verdict::Rejected) || self.unassessed() {
            Trigger::Unknown
        } else if self.fault_only {
            Trigger::Fault
        } else if self.attacker_reachable && !self.api_misuse_only {
            Trigger::Input
        } else {
            Trigger::Caller
        }
    }
}

/// A cheap second look at a point, taken with the function's code and
/// all the points raised against it in view, before any verifier runs.
/// It issues no verdict: it re-ranks. A point it refutes is not
/// rejected, only looked at last.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Triage {
    /// No line of the code shown rules the point out.
    pub stands: bool,
    /// The estimate, 0 to 1, that a verifier would find the point real.
    /// Unlike the generator's score it was set against the other points
    /// of the same function.
    pub likelihood: f32,
    /// For a refuted point: the line that rules it out, which code
    /// found in the source the triage pass was shown.
    pub quote: String,
    pub reason: String,
    /// Who decides the trigger, judged with the callers in view.
    pub trigger: Trigger,
}

/// Layer 3 output: a suspicious point / candidate defect, before any
/// reproduction is attempted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityCandidate {
    pub id: Uuid,
    pub title: String,
    pub cwe: Option<Cwe>,
    #[serde(default = "family_default")]
    pub family: CweFamily,
    pub severity: Severity,
    pub primary_location: CodeLocation,
    /// The function the point lives in.
    #[serde(default)]
    pub function: Option<Uuid>,
    #[serde(default)]
    pub function_name: String,
    /// Control-flow landmarks instead of line numbers (models hallucinate
    /// line numbers): "in the else branch after X(), the memcpy …".
    #[serde(default)]
    pub landmarks: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "signal_default")]
    pub expected_signal: ExpectedSignal,
    /// The trigger scaffold: call/state sequence needed to reach the suspect
    /// state (recovered logic, not a weaponized payload).
    pub trigger_scaffold: String,
    /// Concrete conditions believed necessary to manifest the defect — for
    /// Layer 4 to test, not asserted as true.
    pub trigger_conditions: Vec<String>,
    /// Analysis units supporting this candidate.
    pub supporting_units: Vec<Uuid>,
    /// Generator confidence, 0.0–1.0.
    #[serde(default)]
    pub score: f32,
    /// Which passes produced it ("generalist", "specialist:spatial", "ensemble:2").
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub subsystem: Option<String>,
    #[serde(default)]
    pub verification: Option<Verification>,
    /// What the triage pass made of the point, when it has seen it.
    #[serde(default)]
    pub triage: Option<Triage>,
    /// Who decides the trigger, as the pass that raised the point saw it.
    #[serde(default)]
    pub trigger: Trigger,
    /// FuzzingBrain-style triage priority (higher = look first).
    pub priority: u32,
    pub created_at: UnixSeconds,
}

fn family_default() -> CweFamily {
    CweFamily::Spatial
}
fn signal_default() -> ExpectedSignal {
    ExpectedSignal::Unknown
}

impl VulnerabilityCandidate {
    /// The score a point is ranked by for verification: the triage
    /// pass's estimate where it has one, the generator's own otherwise.
    /// A refuted point keeps the lower of the two.
    pub fn rank_score(&self) -> f32 {
        match &self.triage {
            Some(t) if t.stands => t.likelihood,
            Some(t) => t.likelihood.min(self.score),
            None => self.score,
        }
    }
    /// The triage pass quoted a line that rules the point out.
    pub fn refuted(&self) -> bool {
        self.triage.as_ref().map(|t| !t.stands).unwrap_or(false)
    }
    pub fn verdict(&self) -> Option<Verdict> {
        self.verification.as_ref().and_then(|v| v.verdict)
    }
    /// See [`Verification::documented_misuse`].
    pub fn documented_misuse(&self) -> bool {
        self.verification.as_ref().map(|v| v.documented_misuse()).unwrap_or(false)
    }
    /// Who decides the trigger, by the best word there is: the
    /// verifier's, then the triage pass's, then the generator's.
    pub fn decided_by(&self) -> Trigger {
        let known = |t: Trigger| (t != Trigger::Unknown).then_some(t);
        // A candidate a reproduction ran into carries a verdict nobody
        // reached by reading: the signal was seen, and who can cause it
        // was never asked.
        self.verification.as_ref().filter(|_| !self.promoted()).and_then(|v| known(v.trigger())).or_else(|| self.triage.as_ref().and_then(|t| known(t.trigger))).unwrap_or(self.trigger)
    }
    /// A signal a reproduction ran into, promoted to a candidate: every
    /// source is `reproduction`. Its verdict is the run's, and no pass
    /// asked who decides its trigger.
    pub fn promoted(&self) -> bool {
        !self.sources.is_empty() && self.sources.iter().all(|s| s == "reproduction")
    }
    /// The impact of the point's class: of its CWE entry, or of its
    /// family when the entry is not one the table knows.
    pub fn impact(&self) -> Impact {
        self.cwe.as_ref().and_then(|c| Impact::for_cwe(&c.0)).unwrap_or_else(|| Impact::for_family(self.family))
    }
    /// See [`Verification::out_of_policy`].
    pub fn out_of_policy(&self) -> bool {
        self.verification.as_ref().map(|v| v.out_of_policy()).unwrap_or(false)
    }
    /// The point is real as far as the verifier went, only the calling
    /// application can trigger it, and the application must break the
    /// interface to do so. With a quoted rule that is documented
    /// behaviour; without one it is still not something an outsider
    /// reaches.
    pub fn misuse_only(&self) -> bool {
        self.verification.as_ref().map(|v| v.api_misuse_only && v.verdict != Some(Verdict::Rejected)).unwrap_or(false)
    }
    /// The verdict says the defect is reached only when the environment
    /// fails (an allocation or a system call that returns an error): the
    /// verifier's, or for a promoted candidate the one of the candidate
    /// whose reproducer raised its signal. A rejection says nothing.
    pub fn fault_only(&self) -> bool {
        self.verification.as_ref().is_some_and(|v| v.fault_only && v.verdict != Some(Verdict::Rejected))
    }
}

/// What a reproduction attempt observed.
///
/// NOTE (scope): these are *triage signals* — evidence that a defect is real
/// and, later, evidence that a patch removes it. There is intentionally no
/// variant describing an attacker capability (shell, privilege gain, etc.). A
/// reproducer in nGnomes demonstrates and verifies; it does not weaponize.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReproOutcome {
    /// Process crashed (signal / abort).
    Crash,
    /// A sanitizer (ASan/UBSan/TSan/MSan) reported an error.
    SanitizerError,
    /// An assertion or invariant check failed.
    AssertionFailure,
    /// Execution hung past the time budget (possible deadlock/livelock).
    HangTimeout,
    /// The attempt ran but did not manifest the defect within budget.
    #[default]
    NotReproduced,
}

/// Coverage-style diagnostic signals fed back for harness repair (Layer 4).
///
/// Hierarchical (SyzHarness): file → function → line. Each level tells the
/// agent which prerequisite is missing: file not reached = initialisation
/// or API sequence wrong; function not reached = wrong call/flags; lines
/// not reached = state constraints not met.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReachabilitySignals {
    /// Coverage data was available for this run (`false` = every other
    /// field is unknown, not "not reached").
    pub known: bool,
    pub file_reached: bool,
    pub function_reached: bool,
    pub functions_reached: Vec<String>,
    /// Landmark lines (inside the candidate's function) that executed.
    pub lines_reached: Vec<u32>,
    /// Landmark lines the layer looked for.
    pub lines_expected: Vec<u32>,
    /// The coverage dump held counters of a file of the project's own,
    /// outside the reproducer's: the run linked instrumented project
    /// code, so the dump's word that a function of it did not run can be
    /// believed. A run linked against a build without the variant's
    /// coverage writes counters for the driver alone, and then every
    /// project file reads as never run. Set by the dump only, never by a
    /// report's frames; `false` on a record made before it was kept.
    pub project_counters: bool,
}

/// A parsed crash/sanitizer signature: what kind of failure, and the
/// in-tree frames (`function file:line`) nearest the fault. Used to check a
/// reproducer hit the predicted defect and to deduplicate observations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CrashSignature {
    /// "asan", "ubsan", "tsan", "msan", "lsan", "signal", "assertion",
    /// "timeout", "watchpoint" and "breakpoint" (a state observed under
    /// the debugger), "peer" (bytes the harness's loopback peer received).
    pub tool: String,
    /// e.g. "heap-buffer-overflow", "signed-integer-overflow", "SEGV", "data-race".
    pub kind: String,
    /// Innermost in-tree frames first: "function file:line".
    pub frames: Vec<String>,
    /// First report line, verbatim (for reports and dedup).
    pub headline: String,
}

impl CrashSignature {
    /// Stable key for deduplication: tool, kind and the first two frames.
    pub fn key(&self) -> String {
        let frames: Vec<&str> = self.frames.iter().take(2).map(|s| s.as_str()).collect();
        format!("{}|{}|{}", self.tool, self.kind, frames.join("|"))
    }
}

/// A kind of report a reproduction run is read as: the tool that raised
/// it and the kind Layer 4's parser names it by (`CrashSignature`), with
/// what the tool's report says. The list is the reports the harness's
/// sanitized builds raise (AddressSanitizer with UndefinedBehaviorSanitizer
/// and LeakSanitizer, or ThreadSanitizer) and a failed assertion; a
/// verdict names the one its claim predicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportKind {
    pub tool: &'static str,
    pub kind: &'static str,
    /// The words of the report's first line, as the tool prints them.
    pub says: &'static str,
}

/// What a verdict says of a defect that shows as no report at all.
pub const NO_REPORT: &str = "none";

impl ReportKind {
    /// How a verdict names it: the tool and the kind (`ubsan misaligned`),
    /// or the kind alone where the two are one (`assertion`).
    pub fn name(&self) -> String {
        if self.tool == self.kind {
            self.kind.to_string()
        } else {
            format!("{} {}", self.tool, self.kind)
        }
    }

    /// The kind a name stands for, without regard to case or spacing.
    pub fn named(name: &str) -> Option<&'static ReportKind> {
        let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
        REPORT_KINDS.iter().find(|k| k.name().eq_ignore_ascii_case(&name))
    }

    /// Whether a run's report is one of this kind.
    pub fn is(&self, sig: &CrashSignature) -> bool {
        sig.tool == self.tool && sig.kind == self.kind
    }

    /// Every name a verdict may give, `none` last.
    pub fn names() -> Vec<String> {
        REPORT_KINDS.iter().map(ReportKind::name).chain(std::iter::once(NO_REPORT.to_string())).collect()
    }

    /// A name a verdict gave, as the list spells it; `None` for a name
    /// that is not on it.
    pub fn canonical(name: &str) -> Option<String> {
        let name = name.trim();
        if name.eq_ignore_ascii_case(NO_REPORT) {
            return Some(NO_REPORT.to_string());
        }
        ReportKind::named(name).map(ReportKind::name)
    }
}

const fn report(tool: &'static str, kind: &'static str, says: &'static str) -> ReportKind {
    ReportKind { tool, kind, says }
}

/// The reports a claim may predict. The parser's own tests read each
/// one's words back to its kind.
pub const REPORT_KINDS: &[ReportKind] = &[
    report("asan", "heap-buffer-overflow", "heap-buffer-overflow on address"),
    report("asan", "stack-buffer-overflow", "stack-buffer-overflow on address"),
    report("asan", "stack-buffer-underflow", "stack-buffer-underflow on address"),
    report("asan", "dynamic-stack-buffer-overflow", "dynamic-stack-buffer-overflow on address"),
    report("asan", "global-buffer-overflow", "global-buffer-overflow on address"),
    report("asan", "container-overflow", "container-overflow on address"),
    report("asan", "use-after-poison", "use-after-poison on address"),
    report("asan", "heap-use-after-free", "heap-use-after-free on address"),
    report("asan", "stack-use-after-return", "stack-use-after-return on address"),
    report("asan", "stack-use-after-scope", "stack-use-after-scope on address"),
    report("asan", "double-free", "attempting double-free on"),
    report("asan", "bad-free", "attempting free on address which was not malloc()-ed"),
    report("asan", "alloc-dealloc-mismatch", "alloc-dealloc-mismatch (malloc vs operator delete) on"),
    report("asan", "new-delete-type-mismatch", "new-delete-type-mismatch on"),
    report("asan", "memcpy-param-overlap", "memcpy-param-overlap: memory ranges overlap"),
    report("asan", "strcpy-param-overlap", "strcpy-param-overlap: memory ranges overlap"),
    report("asan", "negative-size-param", "negative-size-param"),
    report("asan", "requested-allocation-size", "requested allocation size exceeds maximum supported size"),
    report("asan", "stack-overflow", "stack-overflow on address"),
    report("asan", "unknown-crash", "unknown-crash on address"),
    report("asan", "SEGV", "SEGV on unknown address"),
    report("asan", "BUS", "BUS on unknown address"),
    report("asan", "FPE", "FPE on unknown address"),
    report("asan", "ILL", "ILL on unknown address"),
    report("asan", "ABRT", "ABRT on unknown address"),
    report("ubsan", "misaligned", "misaligned address"),
    report("ubsan", "signed-integer-overflow", "signed integer overflow"),
    report("ubsan", "negation-overflow", "negation of a value that cannot be represented in its type"),
    report("ubsan", "shift", "shift exponent too large, or left shift of a negative value"),
    report("ubsan", "division-by-zero", "division by zero"),
    report("ubsan", "index-out-of-bounds", "index out of bounds for type"),
    report("ubsan", "object-size", "insufficient space for an object of type"),
    report("ubsan", "pointer-overflow", "pointer index expression overflowed"),
    report("ubsan", "null-pointer", "member access within null pointer"),
    report("ubsan", "invalid-value", "load of value, which is not a valid value for type"),
    report("ubsan", "vla-bound", "variable length array bound evaluates to non-positive value"),
    report("ubsan", "missing-return", "execution reached the end of a value-returning function without returning a value"),
    report("lsan", "leak", "detected memory leaks"),
    report("tsan", "data-race", "data race"),
    report("tsan", "heap-use-after-free", "heap-use-after-free"),
    report("tsan", "lock-order-inversion", "lock-order-inversion (potential deadlock)"),
    report("tsan", "thread-leak", "thread leak"),
    report("tsan", "double-lock-of", "double lock of a mutex"),
    report("tsan", "unlock-of-an", "unlock of an unlocked mutex (or by a wrong thread)"),
    report("tsan", "destroy-of-a", "destroy of a locked mutex"),
    report("tsan", "use-of-an", "use of an invalid mutex (e.g. uninitialized or destroyed)"),
    report("tsan", "read-lock-of", "read lock of a write locked mutex"),
    report("tsan", "read-unlock-of", "read unlock of a write locked mutex"),
    report("tsan", "signal-unsafe-call-inside", "signal-unsafe call inside of a signal"),
    report("tsan", "signal-handler-spoils", "signal handler spoils errno"),
    report("assertion", "assertion", "Assertion failed"),
];

/// A program state the reproducer agent predicts for a defect that no
/// sanitizer reports. The prediction only names what to watch; whether
/// the state was reached, and whether reaching it is a defect, is decided
/// by code from a debugger's record of the run and the static facts. A
/// prediction states that an invariant of the language is violated,
/// never what could be done with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StatePrediction {
    /// While `at` runs, a write lands next to `object`, outside its
    /// bounds: past a struct member into its neighbour, or past a block
    /// the project's own allocator handed out. Such a write stays inside
    /// memory the process owns, so AddressSanitizer does not see it.
    WriteOutsideObject {
        at: String,
        object: WatchedObject,
        #[serde(default)]
        side: WatchSide,
    },
    /// While `at` runs, the block `object` pointed to when `release`
    /// was called is read or written, before `allocator` has handed it
    /// out again. Memory a project's own pool keeps stays allocated, so
    /// AddressSanitizer does not see the use after the release.
    AccessAfterRelease {
        at: String,
        release: String,
        /// A pointer, or an array member, as it reads at the entry of
        /// `release`: `n`, `pool->start`, `n->name`.
        object: String,
        allocator: String,
        /// The allocator's size parameter(s), when it has them.
        #[serde(default)]
        size: Vec<String>,
    },
    /// Bytes that reached the target as data (the run's canary) arrive
    /// as the format of a `printf`-family call (CWE-134).
    InputAsFormat,
    /// A credential the application gave the target for the peer it
    /// named arrives, as a credential, at a peer it never named: the
    /// target took the second address from what the first peer sent
    /// (CWE-522). Needs a `PeerScript` with a second listener.
    CredentialAtUnnamedPeer,
}

impl StatePrediction {
    /// The signature kind a held prediction is recorded under.
    pub fn kind(&self) -> &'static str {
        match self {
            StatePrediction::WriteOutsideObject { .. } => "write-outside-object",
            StatePrediction::AccessAfterRelease { .. } => "access-after-release",
            StatePrediction::InputAsFormat => "input-as-format",
            StatePrediction::CredentialAtUnnamedPeer => "credential-at-unnamed-peer",
        }
    }
    /// Is the state decided against a control run?
    pub fn needs_control(&self) -> bool {
        matches!(self, StatePrediction::WriteOutsideObject { .. } | StatePrediction::AccessAfterRelease { .. })
    }
}

/// What the harness's loopback peer says to the target. A reproducer
/// opens no sockets and its container has no network; where a defect
/// only shows when the target talks to someone, the harness starts a
/// fixed program on loopback addresses that sends these bytes and
/// records what it receives. Data only: the peer interprets nothing.
/// In the text, `{{peer}}` and `{{other}}` stand for the listeners'
/// `host:port` and `{{canary}}` for the run's canary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerScript {
    /// The listener whose address the reproducer is given.
    pub named: PeerListener,
    /// A second listener on another loopback host. Its address is drawn
    /// per run and given to nobody: the target can only learn it from
    /// what the named listener sends.
    pub other: Option<PeerListener>,
    /// For a target that is itself a server: the peer connects to it,
    /// at an address the reproducer is given to make the target listen
    /// on. `greeting` is sent on connecting, each reply after a message
    /// from the target.
    pub dial: Option<PeerListener>,
}

/// One listener's side of the conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerListener {
    /// Sent when a connection is accepted (a server that speaks first).
    pub greeting: String,
    /// More greeting bytes, as hex, after the text: for a protocol that
    /// is not text.
    pub greeting_hex: String,
    /// One per message received, in order, on whichever connection.
    pub replies: Vec<PeerReply>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PeerReply {
    pub send: String,
    /// More bytes, as hex, sent after the text: for a protocol that is
    /// not text (a JSON string cannot carry a byte above 0x7f).
    pub hex: String,
    /// Close the connection after sending.
    pub close: bool,
}

/// The object whose bounds a predicted write leaves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "in", rename_all = "snake_case")]
pub enum WatchedObject {
    /// A struct member, as an expression in the scope of the watched
    /// function (`ctx->name`); its bounds come from the debug information.
    Field { expr: String },
    /// A block returned by `allocator` while the watched function runs;
    /// its size is the product of the named parameters of the allocator.
    /// `cursor` is the arena's fill mark as it reads in the watched function
    /// at its entry: a pointer to the first free byte, or an offset from
    /// `base`, the arena's start. Every hand-out moves it, so it says which
    /// bytes are handed out and which are free.
    Block {
        allocator: String,
        size: Vec<String>,
        #[serde(default)]
        cursor: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base: Option<String>,
    },
}

/// Which edge of the object the write crosses.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchSide {
    #[default]
    After,
    Before,
}

/// What became of a prediction on one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationStatus {
    /// The predicted state was observed on the triggering run and not on
    /// the control run.
    Held,
    /// Both runs were observed and the prediction did not hold.
    #[default]
    NotHeld,
    /// The run could not be observed (no debugger, the program died
    /// first, the object could not be located), or what it showed could
    /// not be decided (a control that does not set the state apart, a
    /// credential leaked with no coverage to say whose code sent it):
    /// nothing is known.
    Unobserved,
}

/// A state prediction and what the observer made of it. The triggering
/// run is the record's own run command; `control_run` is the same
/// program on a benign input, which must reach the same watch and leave
/// the object's surroundings alone (empty for a prediction that is not
/// decided against a control).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Observation {
    pub prediction: StatePrediction,
    pub control_run: String,
    #[serde(default)]
    pub status: ObservationStatus,
    /// One line: what was seen, or why nothing could be.
    #[serde(default)]
    pub detail: String,
    /// Where the write that held came, for a block the allocator handed
    /// out: a replay's silence is read there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<BlockWindow>,
}

/// Where a write that held, past a block the allocator handed out, came on
/// the run that showed it: the block (the run's `block`th followed
/// allocation), the line of the call that made it (`site_file`,
/// `site_line`), and the line where the watched function stood (`file`,
/// `line`). A replay is silent of it where its own block of that ordinal
/// was made at the same place, and that line neither ran nor stood in
/// progress, while the function ran, with the block's edge where no write
/// past it could be seen, within the block's round (until the line ran
/// with the edge watched and the function took its next block from the
/// same place, or left); and where that block was never made, or its call
/// returned none. A replay on another tree reads the lines moved through
/// its changes: a rewritten line is every line written in its place
/// (`site_lines`, `lines`, empty where the line itself stands). A window
/// recorded in another shape reads with no place, which no replay can
/// match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BlockWindow {
    pub block: u64,
    pub site_file: String,
    pub site_line: u32,
    pub file: String,
    pub line: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub site_lines: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines: Vec<u32>,
}

impl BlockWindow {
    /// The lines the block may be made at on the tree read.
    pub fn sites(&self) -> Vec<u32> {
        if self.site_lines.is_empty() { vec![self.site_line] } else { self.site_lines.clone() }
    }

    /// The lines the write may come at on the tree read.
    pub fn at(&self) -> Vec<u32> {
        if self.lines.is_empty() { vec![self.line] } else { self.lines.clone() }
    }
}

/// One execution of a reproducer, decided by code from the captured output.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RunRecord {
    pub iteration: u32,
    pub build_command: String,
    pub run_command: String,
    /// Executions of `run_command` (stateful bugs may need several).
    pub executions: u32,
    /// Executions the run was allowed: the agent's `repeat`, or the
    /// family's default, within the layer's limit; it stopped at the first
    /// that showed a signal. A replay asks for at least these. `None` on
    /// a run whose build failed, and on a record made before this was kept.
    pub repeat: Option<u32>,
    pub exit_code: Option<i32>,
    pub outcome: ReproOutcome,
    pub signature: Option<CrashSignature>,
    /// The observed signal is the one the candidate predicted *and* a frame
    /// lies in the candidate's function or on its path.
    pub matched_expected: bool,
    /// Of a run that did not match: why an execution of it that no report
    /// ended did not end on its own (`outcome::unfinished`): its own bound
    /// (`timeout`'s 124, before the harness's limit), a signal no report
    /// names (the memory limit's SIGKILL, a SIGPIPE, an alarm), or no exit
    /// status; or why it may never have started its driver: it builds, in
    /// its command or a script it runs, and exited with a failure and no
    /// report. Such a run showed nothing either way, and a replay reads it
    /// as one that could not be made, never as silence. `None` otherwise,
    /// and on a record made before this was kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unfinished: Option<String>,
    pub reachability: ReachabilitySignals,
    /// Artifact ids (build log, run log, sanitizer report, coverage).
    pub artifacts: Vec<String>,
    pub duration_ms: u64,
    /// The state prediction this run was observed for, when the defect
    /// is one no sanitizer reports.
    pub observation: Option<Observation>,
    /// The loopback peer the run talked to, if any.
    pub peer: Option<PeerScript>,
    /// The campaign whose input this run replays, as its index in the
    /// record's `fuzz`: the run is judged by the own-place rule, and made
    /// with the campaign's allocation behaviour.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub campaign: Option<u32>,
    /// In a replay of a campaign's input, the first allocation request the
    /// replay's allocation cap refused, in bytes, as the sanitizer's
    /// warning gave it. The code ran on with a failed allocation the
    /// default allocator would have granted: what follows is a failure
    /// path, and the record counts it as allocation-failure injection.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capped_allocation: Option<u64>,
}

/// How a fuzzing campaign ended, decided by code from its exit status,
/// the artifacts it wrote and its log, in that order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzEnd {
    /// It ran its time and no input crashed.
    #[default]
    NothingFound,
    /// An input crashed the target: a sanitizer report or a deadly signal.
    Crash,
    /// One input ran longer than the input timeout.
    Timeout,
    /// The process went over its RSS limit.
    OutOfMemory,
    /// The code the harness calls is not instrumented for fuzzing.
    NoCoverage,
    /// The harness or the project ended the run or wrote to its input, or
    /// the fuzzer did not run with code's options.
    HarnessError,
    /// The fuzzer did not start: a loader error, exit 126 or 127.
    DidNotStart,
    /// A time bound or the memory limit cut the run short.
    Killed,
    /// The harness did not build.
    BuildFailed,
}

/// How far a campaign got in the candidate's function, read from a
/// coverage pass over its corpus by file and line range.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachStatus {
    /// The function's own coverage line says it ran.
    Reached,
    /// It has no line of its own, and lines of its range are listed under
    /// the function it was inlined into, which ran.
    Inlined,
    /// The function's own coverage line says no input got into it.
    NotReached,
    /// No coverage line names it: inlined, or not linked into the harness.
    #[default]
    Unknown,
}

/// What a campaign that did not end at the candidate ran of its function.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CampaignReach {
    pub status: ReachStatus,
    /// Edges covered of those instrumented in the function, when its own
    /// line gives them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edges: Option<(u32, u32)>,
    /// The function whose coverage lines hold an inlined candidate's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub inlined_into: String,
    /// Lines with code in the candidate's range that no input ran.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lines_not_reached: Vec<u32>,
    /// The landmark lines among them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub landmarks_not_reached: Vec<u32>,
}

/// The input a campaign ended on, without its bytes: those leave the
/// fuzzing container only when the campaign's own report is at the
/// candidate's place.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzFinding {
    /// What the campaign's own report showed, in the fuzzing build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<CrashSignature>,
    /// Where no sanitizer reported (a timeout, an out-of-memory end, an
    /// abort or a trap only libFuzzer reports), the in-tree frames of
    /// libFuzzer's own stack, innermost first: where the input was running
    /// when the campaign stopped.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stack: Vec<String>,
    /// The report was a fault of the candidate's kind at its place, and
    /// the input was replayed.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub at_candidate: bool,
    /// The harness's own frame was innermost: the harness faulted.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub harness_fault: bool,
    /// Bytes of the input as found.
    pub size: u32,
    /// Bytes of the minimized input, when one was kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimized: Option<u32>,
    /// The hex file the replay reads; only for an input at the candidate.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub input_file: String,
    /// Whether the replay against the sanitized build matched; `None` when
    /// nothing was replayed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay_matched: Option<bool>,
    /// An earlier campaign of the record ended on the same report: its
    /// index in the record's `fuzz`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub same_as: Option<u32>,
}

/// One bounded libFuzzer campaign a reproduction agent ran. Only the
/// counters, the ends and the report's signature are kept; the input's
/// bytes only when the input was replayed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FuzzCampaign {
    /// The agent iteration it ran in.
    pub iteration: u32,
    /// The harness copy the campaign built, under `.ngnomes-repro/`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub harness: String,
    /// The tree file a project harness was copied from.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub project_harness: String,
    /// The fuzzing build of the harness, flags spelled out.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub build_command: String,
    pub seconds_asked: u64,
    pub seconds_run: u64,
    /// The campaign's bounds: the largest input, one input's time, the RSS
    /// limit and the largest allocation that succeeds.
    pub max_len: u32,
    pub input_timeout_secs: u64,
    pub rss_limit_mb: u64,
    pub allocation_cap_mb: u64,
    /// libFuzzer's PRNG seed.
    pub seed: u32,
    /// Seed files and dictionary entries the campaign started from.
    pub seed_files: u32,
    pub dictionary: u32,
    /// What libFuzzer reported: instrumented counters, executions, their
    /// rate, the corpus, edges and features covered, the peak RSS.
    pub counters: u64,
    pub executions: u64,
    pub exec_per_sec: u64,
    pub corpus: u64,
    pub edges: u64,
    pub features: u64,
    pub peak_rss_mb: u64,
    /// How far it got in the candidate's function, when it did not end there.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reach: Option<CampaignReach>,
    pub ended: FuzzEnd,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found: Option<FuzzFinding>,
    /// Artifact ids: `fuzz-log` (the sections read, which hold no input
    /// bytes), `fuzz-input` and `fuzz-minimized`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<String>,
}

/// How a reproducer gets at the defect, read from its sources by code.
/// A sanitizer report proves that a sequence of calls faults, not that
/// an application using the interface can produce the sequence: a
/// driver that calls a function the project keeps to itself, or sets a
/// field of one of its private structures, has built a state by hand.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReproApproach {
    /// Functions of the project the reproducer calls that are not part
    /// of its interface: no entry point has that name.
    pub internal_calls: Vec<String>,
    /// Fields the reproducer writes of structures the project defines
    /// outside its public headers, as `type.field`.
    pub internal_writes: Vec<String>,
    /// Fields it writes of structures the interface itself defines.
    /// Some interfaces are used that way and some forbid it, so this is
    /// stated in the report and not judged.
    pub interface_writes: Vec<String>,
}

impl ReproApproach {
    /// The reproducer drives the project through its interface only.
    pub fn through_interface(&self) -> bool {
        self.internal_calls.is_empty() && self.internal_writes.is_empty()
    }
}

/// Layer 4 output: a minimal reproducer used for triage and patch verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reproducer {
    pub id: Uuid,
    /// The cluster representative (or the promoted candidate for a
    /// reproducer that surfaced an unexpected signal).
    pub candidate: Uuid,
    #[serde(default)]
    pub cluster: Option<Uuid>,
    pub outcome: ReproOutcome,
    /// How the minimal reproducer is built and run (goes into a header comment).
    pub build_and_run: String,
    /// Diagnostic coverage from the last attempt.
    pub reachability: ReachabilitySignals,
    /// Iteration count that produced this result (monotonic refinement).
    pub iterations: u32,
    /// Sanitizer variant the reproducer was validated against ("address+undefined", "thread").
    #[serde(default)]
    pub sanitizer: String,
    #[serde(default)]
    pub signature: Option<CrashSignature>,
    /// The final run produced the predicted signal in the predicted place.
    #[serde(default)]
    pub expected_matched: bool,
    /// The state prediction of the matched run, when the reproduction
    /// rests on an observed state instead of a sanitizer report; a
    /// replay must observe it again.
    #[serde(default)]
    pub observation: Option<Observation>,
    /// The loopback peer of the matched run; a replay starts it again.
    #[serde(default)]
    pub peer: Option<PeerScript>,
    /// The signal did not repeat on the confirmation run.
    #[serde(default)]
    pub flaky: bool,
    /// The record's files and commands do not rebuild its reproducer on
    /// their own: the confirmation, run from them alone in an emptied
    /// reproducer directory, did not build or run its driver, so the
    /// matched run executed something its recorded files did not make (a
    /// binary an earlier build of the session left there, a file written
    /// by a command). The signal was not tried again, so the record is not
    /// `flaky`; a replay from the record (the patch layer's, the upstream
    /// check's) cannot be made and reads as could not run. Written only
    /// when set, so a record from before it reads as it did.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_self_contained: bool,
    /// The confirmation run showed nothing either way: it did not finish,
    /// its state could not be observed, or its timeout's stacks were not
    /// taken. The signal was neither seen again nor shown not to repeat,
    /// so the record is not `flaky`, and a replay is made of it as of any.
    /// Written only when set.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unconfirmed: bool,
    /// The attempt was cut short by the model, not ended by the attempt:
    /// the provider stopped answering (an allowance that outlasted the
    /// hold, a call that kept failing). Nothing was concluded about the
    /// candidate, and a resumed scan tries it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub interrupted: bool,
    /// The provider's safeguards refused the attempts, and the refusals
    /// ended the cluster (`ended_by_refusals`): nothing was concluded
    /// about the candidate. Unlike an interrupted record it stands on a
    /// resume, since an attempt made again without new access is most
    /// likely refused again; `reproduction.retry_refused` makes it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refused: bool,
    /// The agent never even reached the candidate's file; stopped early.
    #[serde(default)]
    pub non_viable: bool,
    /// The reproducer injects allocation failures (the marker found in its
    /// sources or commands, e.g. `xmlMemSetup`, `--wrap=malloc`); decided
    /// by code and lowers the computed severity one step.
    #[serde(default)]
    pub allocation_failure_injected: Option<String>,
    /// How the reproducer reaches the defect; `None` on a record
    /// written before this was read from the sources.
    #[serde(default)]
    pub approach: Option<ReproApproach>,
    #[serde(default)]
    pub runs: Vec<RunRecord>,
    /// Reproducer files inside the sandbox work dir, relative paths.
    #[serde(default)]
    pub files: Vec<String>,
    /// Artifact ids: reproducer sources, logs, transcripts.
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub notes: String,
    /// The fuzzing campaigns the agent ran for the cluster, in order; a
    /// run's `campaign` is an index into these.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fuzz: Vec<FuzzCampaign>,
    /// Fresh model tokens the cluster's agents used (cache reads left out).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub tokens: u64,
    /// Wall time the cluster took, in seconds.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wall_secs: u64,
    pub created_at: UnixSeconds,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl Reproducer {
    /// An empty, not-reproduced record for a candidate.
    pub fn new(candidate: Uuid) -> Self {
        Self {
            id: Uuid::new_v4(),
            candidate,
            cluster: None,
            outcome: ReproOutcome::NotReproduced,
            build_and_run: String::new(),
            reachability: ReachabilitySignals::default(),
            iterations: 0,
            sanitizer: String::new(),
            signature: None,
            expected_matched: false,
            observation: None,
            peer: None,
            flaky: false,
            not_self_contained: false,
            unconfirmed: false,
            interrupted: false,
            refused: false,
            non_viable: false,
            allocation_failure_injected: None,
            approach: None,
            runs: Vec::new(),
            files: Vec::new(),
            artifacts: Vec::new(),
            notes: String::new(),
            fuzz: Vec::new(),
            tokens: 0,
            wall_secs: 0,
            created_at: now(),
        }
    }

    /// Reproduced: the predicted signal was observed in the predicted place.
    pub fn reproduced(&self) -> bool {
        self.expected_matched && self.outcome != ReproOutcome::NotReproduced
    }

    /// The run a replay of this record repeats: the last matched run that
    /// built something, else the last matched run (a confirmation re-run
    /// recorded before it built again has no build command, and a fresh
    /// tree must compile the driver). Its confirmation, where it matched,
    /// is that run: it builds by the matched run's command from its files.
    pub fn matched_run(&self) -> Option<&RunRecord> {
        Self::matched_index_of(&self.runs).map(|i| &self.runs[i])
    }

    /// The index of `matched_run` among `runs`.
    pub fn matched_index_of(runs: &[RunRecord]) -> Option<usize> {
        let matched = || (0..runs.len()).rev().filter(|&i| runs[i].matched_expected);
        matched().find(|&i| !runs[i].build_command.trim().is_empty()).or_else(|| matched().next())
    }

    /// The matched run replays an input a fuzzing campaign found: it is
    /// judged by the own-place rule wherever it is run again.
    pub fn found_by_campaign(&self) -> bool {
        self.matched_run().is_some_and(|r| r.campaign.is_some())
    }

    /// The campaign whose input the matched run replays.
    pub fn matched_campaign(&self) -> Option<&FuzzCampaign> {
        self.matched_run().and_then(|r| r.campaign).and_then(|i| self.fuzz.get(i as usize))
    }

    /// Cut short by the model and not reproduced: the candidate is still
    /// to be tried. A record written before the flag existed says so in
    /// its notes.
    pub fn was_interrupted(&self) -> bool {
        !self.reproduced() && (self.interrupted || self.notes.contains("model unavailable:"))
    }

    /// What the reproduction agent notes, after "iteration N", for each
    /// iteration the provider's safeguards refused (`refusal_note`). A
    /// record written before `refused` existed is read by it.
    pub const REFUSAL_NOTE: &'static str = "refused by the provider's safeguards";

    /// The refusals at which the reproduction agent ends a cluster.
    pub const REFUSALS_THAT_END: u32 = 2;

    /// The note for a refused iteration, numbered from 1, as every
    /// version of the agent that noted refusals has written it.
    pub fn refusal_note(iteration: u32) -> String {
        format!("iteration {iteration} {}", Self::REFUSAL_NOTE)
    }

    /// The iterations the notes say were refused, in the order noted.
    pub fn refused_iterations(&self) -> Vec<u32> {
        self.notes
            .match_indices(Self::REFUSAL_NOTE)
            .filter_map(|(at, _)| {
                let before = self.notes[..at].strip_suffix(' ')?;
                let number = before.trim_end_matches(|c: char| c.is_ascii_digit());
                number.ends_with("iteration ").then(|| before[number.len()..].parse().ok()).flatten()
            })
            .collect()
    }

    /// Whether refusals ended an attempt of `iterations` iterations,
    /// `refusals` of them refused: the agent ends a cluster at its
    /// second refusal, and a cluster whose every iteration was refused
    /// (one allowed, say) concluded nothing either.
    pub fn ended_by_refusals(refusals: u32, iterations: u32) -> bool {
        refusals >= Self::REFUSALS_THAT_END || (refusals > 0 && refusals >= iterations)
    }

    /// Ended by the provider's safeguards and not matched: nothing was
    /// concluded about the candidate. A matched record is never refused,
    /// whatever its notes say. A record written before the flag existed
    /// is read from its notes, which name each refused iteration: refused
    /// when they name its last iteration (`iterations`) and the refusals
    /// ended it. That holds for every version of the agent: one version
    /// counted refusals again after an answered iteration, so its record
    /// can hold two refusals and attempts that went on past them and
    /// concluded, and such a record's last iteration is not refused.
    pub fn was_refused(&self) -> bool {
        if self.expected_matched {
            return false;
        }
        if self.refused {
            return true;
        }
        let refused = self.refused_iterations();
        refused.contains(&self.iterations) && Self::ended_by_refusals(refused.len() as u32, self.iterations)
    }
}

/// A group of candidates that share one root cause (same callee on their
/// paths or the same corrupted object), reproduced once. The model
/// proposes clusters; the static graph confirms every merge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefectCluster {
    pub id: Uuid,
    pub members: Vec<Uuid>,
    /// The member nearest the creation site: the one most other members'
    /// paths pass through.
    pub representative: Uuid,
    pub rationale: String,
    /// What the graph confirmed the merge on.
    #[serde(default)]
    pub shared_callee: Option<String>,
    #[serde(default)]
    pub shared_object: Option<String>,
    pub created_at: UnixSeconds,
}

/// A content-addressed evidence file: reproducer source, command output,
/// sanitizer report, coverage dump, agent transcript, diff. Domain records
/// reference artifacts by id so reports can cite them and re-runs can diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// SHA-256 of the bytes.
    pub id: String,
    /// "reproducer-source", "build-log", "run-log", "sanitizer-report",
    /// "coverage", "transcript", "diff"; a fuzzing campaign's "fuzz-log"
    /// (the sections of its log read back, which hold no input bytes),
    /// "fuzz-input" (an input at the candidate, as found) and
    /// "fuzz-minimized" (the same input shrunk).
    pub kind: String,
    /// Where the bytes live (data-dir relative for the file store).
    pub path: PathBuf,
    /// "scan/<layer>/<agent or candidate>".
    pub created_by: String,
    pub bytes: u64,
    /// `None` = plain bytes; "gzip" = gzip-compressed text.
    #[serde(default)]
    pub encoding: Option<String>,
    pub created_at: UnixSeconds,
}

/// A real test quoted from the tree: the template a new test imitates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestExample {
    pub file: String,
    /// The test's own name (function, case or input file).
    pub name: String,
    /// The test verbatim; the submission is refused unless `file` contains it.
    pub snippet: String,
}

/// One of the project's test suites and how a test is added to it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestSuite {
    pub name: String,
    /// "C unit tests registered in a runner", "golden files", "shell script", …
    pub kind: String,
    /// Which code and which kinds of defect are tested here.
    pub covers: String,
    /// Existing test sources new tests are appended to.
    pub files: Vec<String>,
    /// Directories that hold the suite's tests and data; new files go here.
    pub dirs: Vec<String>,
    /// How a test is appended to an existing file (macro, naming,
    /// registration call, helpers).
    pub add_test: String,
    /// When a new file is warranted and how it is named and wired in;
    /// empty when tests are only ever appended.
    pub new_file: String,
    /// Build or runner files a new test file must be listed in.
    pub registration: Vec<String>,
    pub example: TestExample,
}

/// How this project writes and organises its tests, mined once per tree
/// at the start of Layer 5. Every path exists and every example is quoted
/// from its file, checked by code when the record is submitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TestConventions {
    pub id: Uuid,
    /// The cache key (see [`ProjectSemantics::tree_hash`]).
    pub tree_hash: String,
    pub suites: Vec<TestSuite>,
    pub notes: String,
    /// Content hash of every file the record names. Tests may live outside
    /// the inventory, so a cached record is reused only while these match.
    pub fingerprint: BTreeMap<String, String>,
    pub model: String,
    pub created_at: UnixSeconds,
}

impl TestConventions {
    pub fn known(&self) -> bool {
        !self.suites.is_empty()
    }
}

/// One document the project's guidelines were read from: a file of the
/// tree, or a page the tree links to.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuidelineDocument {
    /// Path relative to the root, or an `https://` URL.
    pub source: String,
    pub title: String,
    /// Read from outside the tree.
    pub external: bool,
}

/// One rule the project asks of contributions or of vulnerability
/// reports, with the passage of its document that states it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GuidelineRule {
    /// `code_style`, `contribution` (how a change is prepared and
    /// described) or `report` (how a vulnerability is written up and
    /// where it is sent).
    pub topic: String,
    pub rule: String,
    /// The document that states it (a [`GuidelineDocument::source`]).
    pub source: String,
    /// The passage, quoted from the document.
    pub quote: String,
}

/// A check the project runs over its own sources (style checker, linter,
/// format check). Recorded only after code watched it flag `probe_text`
/// appended to `probe_file`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LintCommand {
    pub name: String,
    /// Run from the project root; exit 0 = clean.
    pub command: String,
    /// What it checks, in the project's words.
    pub covers: String,
    pub probe_file: String,
    pub probe_text: String,
}

/// What the project itself says about how changes and vulnerability
/// reports are to be written (style guides, contribution rules, security
/// policy), and the checks it runs over its sources. Evidence, not
/// opinion: every rule is quoted from a document that was read, every
/// lint command was seen to detect a violation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectGuidelines {
    pub id: Uuid,
    /// The cache key (see [`ProjectSemantics::tree_hash`]).
    pub tree_hash: String,
    pub documents: Vec<GuidelineDocument>,
    pub rules: Vec<GuidelineRule>,
    pub lint: Vec<LintCommand>,
    /// Pages outside the tree could be read when this was mined.
    pub external_allowed: bool,
    /// Lint commands could be tried in a container when this was mined.
    pub lint_checked: bool,
    /// Content hash of every tree file the record names.
    pub fingerprint: BTreeMap<String, String>,
    /// Which generation of the study wrote this; an older record is
    /// mined again.
    pub version: u32,
    pub notes: String,
    pub model: String,
    pub created_at: UnixSeconds,
}

impl ProjectGuidelines {
    pub fn known(&self) -> bool {
        !self.rules.is_empty() || !self.lint.is_empty()
    }

    /// The rules of the given topics, in record order.
    pub fn rules_for<'a>(&'a self, topics: &'a [&str]) -> impl Iterator<Item = &'a GuidelineRule> {
        self.rules.iter().filter(move |r| topics.contains(&r.topic.as_str()))
    }
}

/// Where a patch's regression test lives.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegressionKind {
    /// In the project's own suite, decided by the project's test command.
    ProjectSuite,
    /// A separate driver with its own build-and-run command.
    Standalone,
}

/// Per-project conventions mined once per tree (README Layer 5
/// "project-semantics agent"): what a patch must look like to be accepted
/// by this project's maintainers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ProjectSemantics {
    pub id: Uuid,
    /// SHA-256 over the inventory's file hashes; the cache key.
    pub tree_hash: String,
    /// Formatting and naming conventions (indentation, braces, prefixes).
    pub style: Vec<String>,
    /// How errors are handled and reported (return codes, goto cleanup,
    /// allocation hooks, logging).
    pub error_handling: Vec<String>,
    /// Documented API contracts relevant to patches (ownership, NULL
    /// tolerance, length semantics).
    pub contracts: Vec<String>,
    /// How this project has fixed bugs before (from history or changelog).
    pub fix_examples: Vec<String>,
    pub notes: String,
    pub model: String,
    pub created_at: UnixSeconds,
}

/// The root-cause analysis that precedes synthesis (AIxCC SoK: separate
/// RCA from patching). Functions named here must exist in the facts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RootCause {
    /// Where the corrupted state is first formed.
    pub creation_site: String,
    pub creation_landmarks: String,
    /// Where the sanitizer/assertion fires.
    pub manifestation_site: String,
    pub invariant_violated: String,
    pub fix_strategy: String,
    /// Required when creation ≠ manifestation: why the fix belongs at the
    /// creation site and what a usage-site check would miss.
    pub why_not_at_manifestation: String,
    pub confidence: f32,
    pub model: String,
}

/// What the reflection judge concluded about a candidate patch.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct JudgeVerdict {
    /// "root_cause" | "superficial" | "bypassable" | "specification_violation"
    pub verdict: String,
    pub reasoning: String,
    pub model: String,
}

/// Criteria a candidate patch must satisfy to be considered valid. All
/// decided by code from execution evidence (the judge's verdict is the one
/// model opinion, and it can only reject).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PatchValidation {
    /// Patch applies cleanly to a fresh copy of the tree.
    pub applies: bool,
    /// Patched tree compiles.
    pub compiles: bool,
    /// Every reproducer of the cluster no longer manifests the defect.
    pub repro_mitigated: bool,
    /// Existing functionality tests still pass (no failures beyond the
    /// recorded baseline).
    pub tests_pass: bool,
    /// The reproduced run's landmark lines still execute on the patched
    /// tree (`None` = coverage unavailable). `Some(false)` means the path
    /// was deleted, not fixed.
    pub landmarks_still_reached: Option<bool>,
    /// No reproducer produced a *different* signal on the patched tree.
    pub no_new_signal: bool,
    /// A PoC+ regression test was required (the project's test
    /// conventions are known).
    pub regression_test_required: bool,
    /// Where the test that was validated lives (`None` = no test).
    pub regression_test_kind: Option<RegressionKind>,
    /// The regression test fails on the unpatched tree …
    pub regression_test_fails_before: Option<bool>,
    /// … and passes on the patched tree.
    pub regression_test_passes_after: Option<bool>,
    /// Check-circumvention / scope findings from the diff screen; any entry
    /// rejects the patch.
    pub circumvention_flags: Vec<String>,
    /// The project's own lint reports nothing on the patched tree that it
    /// does not report on the unpatched one (`None` = the project has no
    /// lint the harness could run).
    pub lint_clean: Option<bool>,
    pub judge: Option<JudgeVerdict>,
    /// The judge was on when this validation ran: the patch is accepted
    /// only once it has said `root_cause`. A validation the judge never
    /// reviewed (the cluster was stopped first) is not an accepted patch.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub judge_required: bool,
    /// Signals the patched tree raised in functions the patch did not
    /// touch; recorded as new candidates, not counted against the patch.
    pub further_signals: Vec<String>,
}

impl PatchValidation {
    /// A patch is accepted only when every criterion holds.
    pub fn is_accepted(&self) -> bool {
        let regression_ok = if self.regression_test_required {
            self.regression_test_fails_before == Some(true) && self.regression_test_passes_after == Some(true)
        } else {
            self.regression_test_passes_after != Some(false) && self.regression_test_fails_before != Some(false)
        };
        self.applies
            && self.compiles
            && self.repro_mitigated
            && self.tests_pass
            && self.landmarks_still_reached != Some(false)
            && self.no_new_signal
            && self.circumvention_flags.is_empty()
            && self.lint_clean != Some(false)
            && self.judge.as_ref().map(|j| j.verdict == "root_cause").unwrap_or(!self.judge_required)
            && regression_ok
    }

    /// Short list of what failed, for summaries and agent feedback.
    pub fn failures(&self) -> Vec<String> {
        let mut v = Vec::new();
        if !self.applies {
            v.push("does not apply to a fresh tree".into());
        }
        if !self.compiles {
            v.push("does not compile".into());
        }
        if !self.repro_mitigated {
            v.push("a reproducer still fires".into());
        }
        if self.landmarks_still_reached == Some(false) {
            v.push("the reproduced path no longer executes (deleted, not fixed)".into());
        }
        if !self.no_new_signal {
            v.push("a reproducer shows a new signal".into());
        }
        if !self.tests_pass {
            v.push("test suite regressed against the baseline".into());
        }
        if self.lint_clean == Some(false) {
            v.push("the project's lint reports new findings".into());
        }
        if self.regression_test_required && self.regression_test_fails_before.is_none() && self.regression_test_passes_after.is_none() {
            v.push("no regression test".into());
        } else if self.regression_test_required && self.regression_test_fails_before != Some(true) {
            v.push("regression test does not fail on the unpatched tree".into());
        }
        if self.regression_test_passes_after == Some(false) {
            v.push("regression test fails on the patched tree".into());
        }
        for f in &self.circumvention_flags {
            v.push(format!("screen: {f}"));
        }
        if let Some(j) = &self.judge {
            if j.verdict != "root_cause" {
                v.push(format!("judge: {}", j.verdict));
            }
        }
        v
    }
}

/// Layer 5 output: a root-cause-oriented patch plus its validation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Patch {
    pub id: Uuid,
    pub candidate: Uuid,
    #[serde(default)]
    pub cluster: Option<Uuid>,
    /// Unified diff.
    pub diff: String,
    /// Why this fixes the root cause (at the creation site, not a usage-site
    /// band-aid or a check-circumvention).
    pub rationale: String,
    #[serde(default)]
    pub root_cause: Option<RootCause>,
    /// Files the diff touches, relative paths.
    #[serde(default)]
    pub files_changed: Vec<String>,
    /// Path of the PoC+ regression test added, if any, and how to run it.
    #[serde(default)]
    pub regression_test: Option<String>,
    #[serde(default)]
    pub regression_test_command: Option<String>,
    pub validation: PatchValidation,
    #[serde(default)]
    pub iterations: u32,
    /// Artifact ids: diff, validation logs, transcripts.
    #[serde(default)]
    pub artifacts: Vec<String>,
    #[serde(default)]
    pub notes: String,
    /// The model stopped answering before the patch was decided, or it or
    /// a token budget stopped the agent with edits the judge never saw:
    /// nothing was concluded about the cluster, and a resumed scan patches
    /// it again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub interrupted: bool,
    pub created_at: UnixSeconds,
}

impl Patch {
    /// Cut short and not accepted: the cluster is still to be patched. A
    /// record written before the flag existed says so in its notes.
    pub fn was_interrupted(&self) -> bool {
        !self.validation.is_accepted() && (self.interrupted || self.notes.contains("model unavailable:"))
    }

    /// Why the patch was not accepted, for summaries and advisories. A
    /// patch whose last edits were never validated carries an empty
    /// validation record: that is "not checked", which the notes say,
    /// not a failure of every criterion.
    pub fn why_not_accepted(&self) -> String {
        let never_ran = !self.validation.applies && !self.validation.compiles;
        if never_ran && !self.notes.trim().is_empty() {
            return self.notes.clone();
        }
        let why = self.validation.failures();
        if why.is_empty() { self.notes.clone() } else { why.join("; ") }
    }

    pub fn new(candidate: Uuid) -> Self {
        Self {
            id: Uuid::new_v4(),
            candidate,
            cluster: None,
            diff: String::new(),
            rationale: String::new(),
            root_cause: None,
            files_changed: Vec::new(),
            regression_test: None,
            regression_test_command: None,
            validation: PatchValidation::default(),
            iterations: 0,
            artifacts: Vec::new(),
            notes: String::new(),
            interrupted: false,
            created_at: now(),
        }
    }
}

/// How much evidence stands behind a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceLevel {
    /// Verifier confirmed statically; never reproduced.
    StaticallyConfirmed,
    /// Layer 4 reproduced the predicted signal.
    Reproduced,
    /// Reproduced and a patch passed Layer 5's acceptance criteria.
    ReproducedPatchValidated,
}

/// What a report is. Where the line runs is the first thing its reader
/// decides, so the report says on which side the evidence puts it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportClass {
    /// Data from outside reaches the defect through the project's
    /// interface, and nothing the pipeline recorded says otherwise.
    Vulnerability,
    /// A real, reproduced defect that was not shown to be reachable
    /// that way: the application has to cause it, the environment has
    /// to fail, the reproducer reaches past the interface, only a
    /// resource is lost, or the project's own security policy says a
    /// defect of this kind is no vulnerability.
    Bug,
}

/// A possible prior report or fix found by the duplicate check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateHint {
    /// "changelog", "git-log", "github-issue", "nvd".
    pub source: String,
    pub reference: String,
    pub excerpt: String,
}

/// Layer 6 output: the disclosure report, in the advisory layout (short
/// metadata around one Description block, as AISLE publishes them).
/// Prose (`title`, `description`) is the model's, screened by code;
/// everything else is computed from the records.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisclosureReport {
    pub id: Uuid,
    /// Stable identifier for humans: NGNOMES-<scan8>-<n>.
    #[serde(default)]
    pub identifier: String,
    pub candidate: Uuid,
    #[serde(default)]
    pub cluster: Option<Uuid>,
    #[serde(default)]
    pub title: String,
    /// One block: root cause, how it is triggered, impact, remediation.
    #[serde(default)]
    pub description: String,
    /// Kept for the README's wording; the advisory layout folds them into
    /// `description`.
    #[serde(default)]
    pub introduction: String,
    #[serde(default)]
    pub explanation: String,
    #[serde(default)]
    pub impact: String,
    #[serde(default)]
    pub cwes: Vec<String>,
    #[serde(default = "severity_default")]
    pub severity: Severity,
    /// Vulnerability or bug, decided by code from the records; `None`
    /// on a report written before reports were classed.
    #[serde(default)]
    pub class: Option<ReportClass>,
    /// Why it is a bug and not a vulnerability; empty for a vulnerability.
    #[serde(default)]
    pub class_reasons: Vec<String>,
    #[serde(default = "evidence_default")]
    pub evidence_level: EvidenceLevel,
    /// Project name, commit/tree identity, file, function.
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub commit: Option<String>,
    #[serde(default)]
    pub tree_hash: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub function: String,
    #[serde(default)]
    pub reproducer: Option<Uuid>,
    #[serde(default)]
    pub patch: Option<Uuid>,
    #[serde(default)]
    pub duplicates: Vec<DuplicateHint>,
    /// What the facts screen changed or refused in the prose.
    #[serde(default)]
    pub screen_notes: Vec<String>,
    /// Report directory, relative to the data dir.
    #[serde(default)]
    pub directory: String,
    #[serde(default)]
    pub artifacts: Vec<String>,
    /// Operator intends coordinated disclosure (carried from scope).
    pub coordinated_disclosure: bool,
    pub created_at: UnixSeconds,
}

fn severity_default() -> Severity {
    Severity::Medium
}
fn evidence_default() -> EvidenceLevel {
    EvidenceLevel::StaticallyConfirmed
}

impl DisclosureReport {
    pub fn new(candidate: Uuid, coordinated_disclosure: bool) -> Self {
        Self {
            id: Uuid::new_v4(),
            identifier: String::new(),
            candidate,
            cluster: None,
            title: String::new(),
            description: String::new(),
            introduction: String::new(),
            explanation: String::new(),
            impact: String::new(),
            cwes: Vec::new(),
            severity: Severity::Medium,
            class: None,
            class_reasons: Vec::new(),
            evidence_level: EvidenceLevel::StaticallyConfirmed,
            project: String::new(),
            commit: None,
            tree_hash: String::new(),
            file: String::new(),
            function: String::new(),
            reproducer: None,
            patch: None,
            duplicates: Vec::new(),
            screen_notes: Vec::new(),
            directory: String::new(),
            artifacts: Vec::new(),
            coordinated_disclosure,
            created_at: now(),
        }
    }
}


/// Lifecycle state of a scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanStatus {
    /// Constructed but not yet started.
    Pending,
    /// Layers are executing.
    Running,
    /// Every registered layer finished successfully.
    Completed,
    /// A layer failed; the orchestrator stopped at that layer.
    Failed { reason: String },
    /// The operator cancelled; layers persisted what they had.
    Cancelled,
}

/// How a single layer execution ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StageOutcome {
    Succeeded,
    Failed(String),
    /// Exceeded its configured time budget.
    TimedOut { budget_secs: u64 },
}

/// Audit record for one layer execution within a scan run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageRecord {
    pub stage: String,
    pub started_at: UnixSeconds,
    pub finished_at: UnixSeconds,
    pub outcome: StageOutcome,
    /// Free-text summary the layer reported (counts, notes).
    pub summary: String,
    /// Number of agent tasks the layer fanned out.
    pub agent_tasks: u32,
    /// Model calls and tokens this layer consumed.
    #[serde(default)]
    pub tokens: TokenLedger,
}

/// The audit record of a whole scan: who ran it, against what, and how
/// each layer ended.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRun {
    pub id: ScanId,
    pub scope: crate::scope::ScanScope,
    pub status: ScanStatus,
    pub stages: Vec<StageRecord>,
    /// Totals across all layers.
    #[serde(default)]
    pub tokens: TokenLedger,
    pub started_at: UnixSeconds,
    pub finished_at: Option<UnixSeconds>,
}

impl ScanRun {
    pub fn new(scope: crate::scope::ScanScope) -> Self {
        Self {
            id: Uuid::new_v4(),
            scope,
            status: ScanStatus::Pending,
            stages: Vec::new(),
            tokens: TokenLedger::default(),
            started_at: now(),
            finished_at: None,
        }
    }
}

/// The set of source files a scan will analyze, resolved from the scope.
///
/// Produced before Layer 1 so every later layer shares one view of what is
/// in scope (a full tree or the targeted subtrees).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SourceInventory {
    /// C/C++ source and header files, relative to the project root.
    pub sources: Vec<PathBuf>,
    /// Build-system files detected (CMakeLists.txt, Makefile, meson.build,
    /// configure.ac, ...), relative to the project root. Input for Layer 1.
    pub build_files: Vec<PathBuf>,
    /// Build *evidence*: CI configs, Dockerfiles, INSTALL/BUILDING/README
    /// docs, top-level scripts. Not hashed into the project key, but the
    /// richest source for how maintainers actually build.
    #[serde(default)]
    pub evidence: Vec<PathBuf>,
    /// Total bytes across `sources`.
    pub total_bytes: u64,
    /// The SHA-256 of every source of the tree, as the inventory layer
    /// read it: those `sources` lists and, for a targeted scan, every
    /// other source of the tree too, which the facts are read from. What
    /// a later reader of the tree compares it with to know it is the tree
    /// the scan read (`ngnomes_patch::upstream::same_tree`). Empty in an
    /// inventory written before they were kept, and not written then.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub digests: std::collections::BTreeMap<PathBuf, String>,
    /// The SHA-256 of every file of the tree a container's copy receives,
    /// as the inventory layer read it: ignored and hidden files included,
    /// `.git`, the data directory and the project's `.ngnomes` aside, a
    /// link by its target. What a build reads is all of it, not the
    /// sources alone: a table a source includes, a template a configure
    /// step fills, a header the ignore rules hide. Empty in an inventory
    /// written before they were kept.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub files: std::collections::BTreeMap<PathBuf, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An observation stored before arenas were read by their cursor still
    /// reads: a block named without one, and a window of the earlier shape,
    /// which keeps its block and no place, so no replay matches it.
    #[test]
    fn an_observation_stored_before_the_cursor_still_reads() {
        let stored = r#"{"prediction": {"kind": "write_outside_object", "at": "copy", "object": {"in": "block", "allocator": "pool_alloc", "size": ["n"]}, "side": "after"}, "control_run": "./r 8", "status": "held", "detail": "d", "window": {"block": 7, "followed": 7}}"#;
        let o: Observation = serde_json::from_str(stored).unwrap();
        let Some(w) = &o.window else { panic!("{o:?}") };
        assert_eq!((w.block, w.site_file.as_str(), w.site_line, w.line), (7, "", 0, 0));
        assert!(matches!(&o.prediction, StatePrediction::WriteOutsideObject { object: WatchedObject::Block { cursor, base: None, .. }, .. } if cursor.is_empty()));
    }

    #[test]
    fn the_ledger_counts_cache_reads_in_the_total_but_not_in_what_the_caps_see() {
        let mut l = TokenLedger::default();
        l.add(1000, 50, 800);
        l.add(200, 10, 500);
        assert_eq!(l.calls, 2);
        assert_eq!(l.total(), 1260);
        assert_eq!(l.cached_tokens, 1000, "cache reads never exceed the prompt they were part of");
        assert_eq!(l.fresh(), 260);
        let mut m = TokenLedger::default();
        m.merge(&l);
        assert_eq!(m.fresh(), 260);
    }

    #[test]
    fn patch_accepted_only_when_all_criteria_hold() {
        let mut v = PatchValidation { applies: true, compiles: true, repro_mitigated: true, tests_pass: true, no_new_signal: true, ..Default::default() };
        assert!(v.is_accepted());
        v.tests_pass = false;
        assert!(!v.is_accepted());
        v.tests_pass = true;
        v.landmarks_still_reached = Some(false);
        assert!(!v.is_accepted() && v.failures()[0].contains("deleted"));
        v.landmarks_still_reached = None;
        v.regression_test_required = true;
        assert!(!v.is_accepted(), "required regression test missing");
        v.regression_test_fails_before = Some(true);
        v.regression_test_passes_after = Some(true);
        assert!(v.is_accepted());
        // With the judge on, a validation it never reviewed is not accepted,
        // though it is no failed criterion of the checks themselves.
        v.judge_required = true;
        assert!(!v.is_accepted() && v.failures().is_empty());
        v.judge = Some(JudgeVerdict { verdict: "superficial".into(), reasoning: String::new(), model: String::new() });
        assert!(!v.is_accepted());
        v.judge = Some(JudgeVerdict { verdict: "root_cause".into(), reasoning: String::new(), model: String::new() });
        assert!(v.is_accepted());
        // A record written before the field existed reads as one without it.
        let old: PatchValidation = serde_json::from_str(r#"{"applies":true,"compiles":true,"repro_mitigated":true,"tests_pass":true,"no_new_signal":true}"#).unwrap();
        assert!(!old.judge_required && old.is_accepted());
        v.circumvention_flags.push("assert removed".into());
        assert!(!v.is_accepted());
        assert!(PatchValidation::default().failures().len() >= 4);
    }

    /// A record whose files and commands do not rebuild its reproducer
    /// says so with a flag of its own, written only when set: a record
    /// from before it reads as it did, flaky or not.
    #[test]
    fn a_record_that_does_not_rebuild_its_reproducer_says_so_apart_from_flakiness() {
        let mut r = Reproducer::new(Uuid::new_v4());
        assert!(!serde_json::to_string(&r).unwrap().contains("not_self_contained"), "written only when set");
        r.not_self_contained = true;
        let back: Reproducer = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(back.not_self_contained && !back.flaky);
        let mut old = serde_json::to_value(Reproducer::new(Uuid::new_v4())).unwrap();
        old["flaky"] = serde_json::json!(true);
        let old: Reproducer = serde_json::from_value(old).unwrap();
        assert!(old.flaky && !old.not_self_contained, "a record from before the flag reads as it did");
    }

    /// A reproduction the provider's safeguards ended concluded nothing,
    /// and is known by its flag or, in a record written before the flag,
    /// by the notes the agent wrote for each refused iteration.
    #[test]
    fn a_reproduction_the_provider_refused_is_known_by_its_flag_or_its_notes() {
        let refusal = |n: u32| format!("iteration {n} {}", Reproducer::REFUSAL_NOTE);
        let mut r = Reproducer::new(Uuid::new_v4());
        assert!(!r.was_refused());
        r.refused = true;
        assert!(r.was_refused());
        let back: Reproducer = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert!(back.refused);
        assert!(!serde_json::to_string(&Reproducer::new(Uuid::new_v4())).unwrap().contains("\"refused\""), "written only when set");
        // The agent gives up at the second refusal, whatever came before it.
        let mut old = Reproducer::new(Uuid::new_v4());
        old.iterations = 4;
        old.notes = format!("{}; {}", refusal(3), refusal(4));
        assert!(old.was_refused());
        // One refusal among attempts that were answered: they concluded.
        old.iterations = 6;
        old.notes = refusal(4);
        assert!(!old.was_refused());
        // Unless it was the only iteration there was.
        old.iterations = 1;
        old.notes = refusal(1);
        assert!(old.was_refused());
        // The agent of one version counted refusals again after an
        // answered iteration: two refusals apart, then attempts that went
        // on and concluded. Its last iteration was answered.
        old.iterations = 5;
        old.notes = format!("{}; {}", refusal(1), refusal(3));
        assert_eq!(old.refused_iterations(), vec![1, 3]);
        assert!(!old.was_refused(), "two refusals, then attempts that concluded");
        // Two refusals apart, the second of the last iteration: that one ended it.
        old.iterations = 4;
        old.notes = format!("{}; {}", refusal(2), refusal(4));
        assert!(old.was_refused());
        // A refusal the notes give without its iteration is none.
        old.notes = format!("the provider said it was {}; {}", Reproducer::REFUSAL_NOTE, refusal(4));
        assert_eq!(old.refused_iterations(), vec![4]);
        assert!(!old.was_refused(), "one refusal in four iterations");
        // The text every version of the agent wrote.
        assert_eq!(Reproducer::refusal_note(12), "iteration 12 refused by the provider's safeguards");
        old.iterations = 12;
        old.notes = format!("{}; {}", Reproducer::refusal_note(11), Reproducer::refusal_note(12));
        assert_eq!(old.refused_iterations(), vec![11, 12]);
        assert!(old.was_refused());
        // A matched record is never refused, whatever its notes say.
        let mut matched = Reproducer::new(Uuid::new_v4());
        matched.expected_matched = true;
        matched.outcome = ReproOutcome::SanitizerError;
        matched.iterations = 4;
        matched.notes = format!("{}; {}; matched by evidence although the agent did not submit", refusal(2), refusal(3));
        assert!(!matched.was_refused());
        matched.refused = true;
        assert!(!matched.was_refused());
    }

    /// A replay repeats the matched run that built, and a record whose
    /// matched run replays a campaign's input says so. Records written
    /// before campaigns existed read as records without any, and a record
    /// without campaigns writes none of their fields.
    #[test]
    fn a_record_knows_the_run_a_replay_repeats_and_whether_a_campaign_found_it() {
        let mut r = Reproducer::new(Uuid::new_v4());
        assert!(r.matched_run().is_none() && !r.found_by_campaign());
        r.fuzz = vec![FuzzCampaign { iteration: 1, ended: FuzzEnd::Crash, found: Some(FuzzFinding { at_candidate: true, size: 412, minimized: Some(23), input_file: ".ngnomes-repro/crash-3f9a1c2b7d10.hex".into(), replay_matched: Some(true), ..Default::default() }), ..Default::default() }];
        r.runs = vec![
            RunRecord { build_command: "cc d.c".into(), run_command: "./d".into(), matched_expected: true, ..Default::default() },
            RunRecord { build_command: "cc h.c .ngnomes-repro/ngnomes_replay.c".into(), run_command: "./replay crash.hex".into(), matched_expected: true, campaign: Some(0), ..Default::default() },
            RunRecord { build_command: String::new(), run_command: "./replay crash.hex".into(), matched_expected: true, campaign: Some(0), ..Default::default() },
        ];
        assert_eq!(r.matched_run().map(|m| m.build_command.as_str()), Some("cc h.c .ngnomes-repro/ngnomes_replay.c"), "the last matched run that built");
        assert!(r.found_by_campaign());
        assert_eq!(r.matched_campaign().and_then(|c| c.found.as_ref()).and_then(|f| f.minimized), Some(23));
        r.runs[1].matched_expected = false;
        assert_eq!(r.matched_run().map(|m| m.build_command.as_str()), Some("cc d.c"));
        assert!(!r.found_by_campaign(), "a driver's matched run keeps the path rule");
        r.runs[0].matched_expected = false;
        assert_eq!(r.matched_run().map(|m| m.run_command.as_str()), Some("./replay crash.hex"), "no matched run built: the last matched run");
        let back: Reproducer = serde_json::from_str(&serde_json::to_string(&r).unwrap()).unwrap();
        assert_eq!(back.fuzz, r.fuzz);
        assert_eq!(back.runs[2].campaign, Some(0));

        let plain = serde_json::to_string(&Reproducer::new(Uuid::new_v4())).unwrap();
        for field in ["\"fuzz\"", "\"tokens\"", "\"wall_secs\"", "\"campaign\""] {
            assert!(!plain.contains(field), "{field} is written only when set: {plain}");
        }
        let old: Reproducer = serde_json::from_str(r#"{"id":"00000000-0000-0000-0000-000000000001","candidate":"00000000-0000-0000-0000-000000000002","outcome":"NotReproduced","build_and_run":"","reachability":{},"iterations":1,"runs":[{"run_command":"./r","matched_expected":true}],"created_at":0}"#).unwrap();
        assert!(old.fuzz.is_empty() && old.tokens == 0 && old.runs[0].campaign.is_none() && !old.found_by_campaign());
        let profile: BuildProfile = serde_json::from_str(&serde_json::to_string(&BuildProfile::empty(ProjectKey { name: "k".into(), content_hash: "h".into() })).unwrap()).unwrap();
        assert!(profile.fuzz.is_none(), "never looked at");
        let tc = FuzzToolchain { ready: true, symbolizer: "/usr/bin/addr2line".into(), checks: vec!["shift".into()], install_attempts: 1, ..Default::default() };
        let json = serde_json::to_string(&tc).unwrap();
        assert!(!json.contains("final_failure") && !json.contains("build_failed"), "{json}");
        assert_eq!(serde_json::from_str::<FuzzToolchain>(&json).unwrap(), tc);
        assert_eq!(serde_json::to_string(&FuzzEnd::OutOfMemory).unwrap(), "\"out_of_memory\"");
        assert_eq!(serde_json::to_string(&ReachStatus::NotReached).unwrap(), "\"not_reached\"");
    }

    #[test]
    fn severity_orders() {
        assert!(Severity::Critical > Severity::Low);
    }

    /// A verdict names the report its claim predicts as the list spells
    /// it, by tool and kind, case and spacing aside; `none` is a name too.
    /// A record written before the field existed names none.
    #[test]
    fn a_verdict_names_a_report_by_tool_and_kind() {
        assert_eq!(ReportKind::canonical(" UBSan   misaligned "), Some("ubsan misaligned".into()));
        assert_eq!(ReportKind::canonical("asan segv"), Some("asan SEGV".into()));
        assert_eq!(ReportKind::canonical("Assertion"), Some("assertion".into()));
        assert_eq!(ReportKind::canonical("None"), Some(NO_REPORT.into()));
        assert_eq!(ReportKind::canonical("misaligned"), None, "the tool is part of the name");
        assert_eq!(ReportKind::canonical("ubsan runtime-error"), None, "a report the parser could not class predicts nothing");
        let names = ReportKind::names();
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
        assert_eq!(names.last().map(String::as_str), Some(NO_REPORT));

        let sig = |tool: &str, kind: &str| CrashSignature { tool: tool.into(), kind: kind.into(), ..Default::default() };
        let v = Verification { predicted_report: "ubsan misaligned".into(), ..Default::default() };
        let k = v.predicts().unwrap();
        assert!(k.is(&sig("ubsan", "misaligned")) && !k.is(&sig("asan", "misaligned")) && !k.is(&sig("ubsan", "null-pointer")));
        assert!(ReportKind::named("tsan heap-use-after-free").unwrap().is(&sig("tsan", "heap-use-after-free")) && !ReportKind::named("asan heap-use-after-free").unwrap().is(&sig("tsan", "heap-use-after-free")));
        assert!(Verification { predicted_report: NO_REPORT.into(), ..Default::default() }.predicts().is_none());
        let old: Verification = serde_json::from_str(r#"{"verdict":"confirmed","observable":"","fault_only":false}"#).unwrap();
        assert!(old.predicted_report.is_empty() && old.predicts().is_none());
        assert!(!serde_json::to_string(&old).unwrap().contains("predicted_report"), "an empty one is left out of the record");
        assert!(serde_json::to_string(&v).unwrap().contains(r#""predicted_report":"ubsan misaligned""#));
    }

    #[test]
    fn cwe_families_map_and_parse() {
        assert_eq!(CweFamily::for_cwe("CWE-416"), Some(CweFamily::Temporal));
        assert_eq!(CweFamily::for_cwe("cwe-787"), Some(CweFamily::Spatial));
        assert_eq!(CweFamily::for_cwe("CWE-9999"), None);
        assert_eq!(CweFamily::parse(" Integer "), Some(CweFamily::Integer));
        assert_eq!(ExpectedSignal::parse("AddressSanitizer"), ExpectedSignal::Asan);
        assert_eq!(ExpectedSignal::parse("???"), ExpectedSignal::Unknown);
        assert!(Verdict::Confirmed > Verdict::Plausible && Verdict::Plausible > Verdict::Rejected);
    }

    #[test]
    fn token_ledger_adds_and_merges() {
        let mut a = TokenLedger::default();
        a.add(10, 5, 0);
        a.add(1, 1, 0);
        let mut b = TokenLedger::default();
        b.add(100, 0, 0);
        b.merge(&a);
        assert_eq!(b.calls, 3);
        assert_eq!(b.total(), 117);
    }

    #[test]
    fn build_profile_subset_template_renders() {
        let mut p = BuildProfile::empty(ProjectKey { name: "k".into(), content_hash: "h".into() });
        assert!(p.subset_command("fs/ext4/").is_none());
        p.build_subset = Some("make -j8 {target}".into());
        assert_eq!(p.subset_command("fs/ext4/").unwrap(), "make -j8 fs/ext4/");
        assert_eq!(p.validation, ValidationScope::None);
        assert!(!p.validated);
    }

    #[test]
    fn scan_run_starts_pending_and_round_trips_through_json() {
        use crate::scope::{ScanKind, ScanScope};
        let run = ScanRun::new(ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            operator: "cam".into(),
        });
        assert_eq!(run.status, ScanStatus::Pending);
        let json = serde_json::to_string(&run).unwrap();
        let back: ScanRun = serde_json::from_str(&json).unwrap();
        assert_eq!(back.id, run.id);
    }

    /// Facts stored before arm differences were read load as a function
    /// without any, and a function without any is stored as before.
    #[test]
    fn a_function_record_without_arm_differences_reads_and_writes_as_before() {
        let old = r#"{"id":"00000000-0000-0000-0000-000000000000","file":"lib/a.c","name":"f","signature":"int f(void)","params":[],"return_type":"int","line_start":1,"line_end":3,"body_hash":"","is_static":false,"calls":[],"entry":null,"reachable":false,"call_depth":null,"compiled":null,"touches":[]}"#;
        let mut f: FunctionRecord = serde_json::from_str(old).unwrap();
        assert!(f.arm_differences.is_empty() && !f.excluded);
        assert!(!serde_json::to_string(&f).unwrap().contains("arm_differences"));
        let d = ArmDifference {
            callee: "start_send".into(),
            type_name: "request".into(),
            field: "sending".into(),
            written: "s->req.sending".into(),
            through: None,
            selection_line: 2,
            with: vec![ArmCall { arm: "case R_OPTIONS".into(), call_line: 5, test_line: Some(4) }],
            without: vec![ArmCall { arm: "case R_ACK".into(), call_line: 9, test_line: None }],
        };
        assert_eq!(d.member(), "request.sending");
        f.arm_differences.push(d.clone());
        let json = serde_json::to_string(&f).unwrap();
        assert!(json.contains(r#""without":[{"arm":"case R_ACK","call_line":9}]"#) && !json.contains("through"), "{json}");
        let back: FunctionRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(back.arm_differences, vec![d.clone()]);
        // A test through a local copy names the local.
        let copy = ArmDifference { through: Some("up".into()), ..d.clone() };
        let json = serde_json::to_string(&copy).unwrap();
        assert!(json.contains(r#""through":"up""#), "{json}");
        assert_eq!(serde_json::from_str::<ArmDifference>(&json).unwrap(), copy);
        assert_eq!(ArmDifference { type_name: String::new(), ..d }.member(), "s->req.sending", "a member no declaration types is named as written");
    }
}
