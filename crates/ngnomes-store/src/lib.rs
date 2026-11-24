//! Storage abstraction for nGnomes.
//!
//! The pipeline persists everything it derives — analysis units, relationship
//! edges, candidates, reproducers, patches, reports — plus a reusable Layer 1
//! [`BuildProfile`] cache keyed by [`ProjectKey`].
//!
//! The [`Store`] trait is backend-agnostic. This crate ships a thread-safe
//! in-memory backend ([`MemoryStore`]) so the whole system runs with no
//! external services. A MongoDB backend will be added behind a `mongo` feature
//! flag; it must satisfy the same trait and the same tests.
//!
//! The trait is synchronous for now (the in-memory backend needs no runtime);
//! when the Mongo backend lands we will revisit with a blocking client or an
//! async variant, keeping this trait as the contract.
//!
//! [`FileStore`] is the default persistent backend: plain JSON / JSON-lines
//! files under the project's data directory, so build profiles and scan
//! records survive across runs with no service to operate.

pub mod file;

pub use file::FileStore;

use std::collections::HashMap;
use std::sync::Mutex;

use ngnomes_core::domain::{
    now, AnalysisUnit, ApiRole, Artifact, BuildProfile, CallEdge, DefectCluster, DisclosureReport, FixPattern, FunctionRecord,
    FunctionUnit, Patch, ProjectKey, ProjectRule, ProjectSemantics, RelationshipEdge, Reproducer, ScanId, ScanRun, ProjectGuidelines, TestConventions,
    SharedObject, SourceInventory, Subsystem, TypeRecord, TypedefRecord, VulnerabilityCandidate,
};
use ngnomes_core::error::Result;
use ngnomes_core::events::ScanEvent;

/// Persistence contract shared by every backend.
pub trait Store: Send + Sync {
    /// Insert or replace the audit record for a scan run.
    fn put_scan_run(&self, run: ScanRun) -> Result<()>;
    fn scan_run(&self, scan: ScanId) -> Result<Option<ScanRun>>;
    /// All recorded runs, oldest first.
    fn scan_runs(&self) -> Result<Vec<ScanRun>>;

    /// The resolved set of in-scope files for a scan (set once, pre-Layer 1).
    fn put_inventory(&self, scan: ScanId, inventory: SourceInventory) -> Result<()>;
    fn inventory(&self, scan: ScanId) -> Result<Option<SourceInventory>>;

    /// Drop everything Layer 2 wrote for a scan (facts and model-written
    /// context), so a re-run of the layer replaces its output instead of
    /// appending a second generation. The cross-scan caches are kept.
    fn clear_context(&self, scan: ScanId) -> Result<()>;

    // ---- Layer 2 static facts
    fn put_function(&self, scan: ScanId, f: FunctionRecord) -> Result<()>;
    fn functions(&self, scan: ScanId) -> Result<Vec<FunctionRecord>>;
    fn put_type(&self, scan: ScanId, t: TypeRecord) -> Result<()>;
    fn types(&self, scan: ScanId) -> Result<Vec<TypeRecord>>;
    /// The names the tree's typedefs declare, replaced as a whole and
    /// stored even when there are none: `None` from `typedefs` says the
    /// facts were made before these were recorded, which is not a tree
    /// that declares no type names.
    fn put_typedefs(&self, scan: ScanId, typedefs: Vec<TypedefRecord>) -> Result<()>;
    fn typedefs(&self, scan: ScanId) -> Result<Option<Vec<TypedefRecord>>>;
    fn put_call_edge(&self, scan: ScanId, e: CallEdge) -> Result<()>;
    fn call_edges(&self, scan: ScanId) -> Result<Vec<CallEdge>>;
    fn put_object(&self, scan: ScanId, o: SharedObject) -> Result<()>;
    fn objects(&self, scan: ScanId) -> Result<Vec<SharedObject>>;
    fn put_subsystem(&self, scan: ScanId, s: Subsystem) -> Result<()>;
    fn subsystems(&self, scan: ScanId) -> Result<Vec<Subsystem>>;

    // ---- Layer 2 model-written context
    fn put_unit(&self, scan: ScanId, unit: AnalysisUnit) -> Result<()>;
    fn units(&self, scan: ScanId) -> Result<Vec<AnalysisUnit>>;
    fn put_function_unit(&self, scan: ScanId, u: FunctionUnit) -> Result<()>;
    fn function_units(&self, scan: ScanId) -> Result<Vec<FunctionUnit>>;

    /// Cross-scan caches keyed by content hash, so re-scanning a new version
    /// re-annotates only what changed.
    fn cached_unit(&self, file_hash: &str) -> Result<Option<AnalysisUnit>>;
    fn cache_unit(&self, unit: &AnalysisUnit) -> Result<()>;
    fn cached_function_unit(&self, body_hash: &str) -> Result<Option<FunctionUnit>>;
    fn cache_function_unit(&self, unit: &FunctionUnit) -> Result<()>;

    /// The memory roles of the project's functions and of the library
    /// functions it calls; replaced as a whole.
    fn put_api_roles(&self, scan: ScanId, roles: Vec<ApiRole>) -> Result<()>;
    fn api_roles(&self, scan: ScanId) -> Result<Vec<ApiRole>>;
    /// What the project's documents and linked specifications require of
    /// the code; replaced as a whole.
    fn put_project_rules(&self, scan: ScanId, rules: Vec<ProjectRule>) -> Result<()>;
    fn project_rules(&self, scan: ScanId) -> Result<Vec<ProjectRule>>;
    /// Patterns of the project's past fixes; replaced as a whole.
    fn put_fix_patterns(&self, scan: ScanId, patterns: Vec<FixPattern>) -> Result<()>;
    fn fix_patterns(&self, scan: ScanId) -> Result<Vec<FixPattern>>;
    fn put_edge(&self, scan: ScanId, edge: RelationshipEdge) -> Result<()>;
    fn edges(&self, scan: ScanId) -> Result<Vec<RelationshipEdge>>;

    fn put_candidate(&self, scan: ScanId, candidate: VulnerabilityCandidate) -> Result<()>;
    fn candidates(&self, scan: ScanId) -> Result<Vec<VulnerabilityCandidate>>;
    /// Replace the scan's whole candidate list (layers persist partial
    /// results as they go, then overwrite with the final ordering).
    fn replace_candidates(&self, scan: ScanId, candidates: Vec<VulnerabilityCandidate>) -> Result<()>;

    // ---- Layer 4
    fn put_cluster(&self, scan: ScanId, cluster: DefectCluster) -> Result<()>;
    fn clusters(&self, scan: ScanId) -> Result<Vec<DefectCluster>>;
    fn put_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()>;
    /// Store a record in the place of an earlier one for the same
    /// candidate that concluded nothing, cut short by the model or
    /// refused by the provider's safeguards (`takes_the_place_of`); a
    /// plain `put_reproducer` when there is none. One step: cluster tasks
    /// run in parallel, and a record another writes meanwhile is kept.
    fn replace_interrupted_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()>;
    /// The scan's reproducer records, all of them, as given.
    fn replace_reproducers(&self, scan: ScanId, all: Vec<Reproducer>) -> Result<()>;
    fn reproducers(&self, scan: ScanId) -> Result<Vec<Reproducer>>;

    /// Store evidence bytes content-addressed and record the artifact.
    /// Returns the record (its `id` is the SHA-256 of `bytes`).
    fn put_artifact(&self, scan: ScanId, kind: &str, created_by: &str, bytes: &[u8]) -> Result<Artifact> {
        self.put_artifact_enc(scan, kind, created_by, bytes, None)
    }
    /// As `put_artifact`, recording how the bytes are encoded ("gzip").
    fn put_artifact_enc(&self, scan: ScanId, kind: &str, created_by: &str, bytes: &[u8], encoding: Option<&str>) -> Result<Artifact>;
    /// The event stream: appended as events happen, read back whole.
    fn append_event(&self, scan: ScanId, event: &ScanEvent) -> Result<()>;
    fn events(&self, scan: ScanId) -> Result<Vec<ScanEvent>>;
    fn artifacts(&self, scan: ScanId) -> Result<Vec<Artifact>>;
    /// The events appended after `cursor` (0 = from the start), and the
    /// cursor to pass next time. A reader that follows a running scan
    /// asks for what is new instead of reading the stream back whole.
    fn events_after(&self, scan: ScanId, cursor: u64) -> Result<(Vec<ScanEvent>, u64)> {
        let all = self.events(scan)?;
        let next = all.len() as u64;
        Ok((all.into_iter().skip(cursor as usize).collect(), next))
    }
    /// The artifact records added after `cursor`, as [`Store::events_after`].
    fn artifacts_after(&self, scan: ScanId, cursor: u64) -> Result<(Vec<Artifact>, u64)> {
        let all = self.artifacts(scan)?;
        let next = all.len() as u64;
        Ok((all.into_iter().skip(cursor as usize).collect(), next))
    }
    fn artifact_bytes(&self, scan: ScanId, id: &str) -> Result<Option<Vec<u8>>>;

    // ---- Layer 5
    fn put_semantics(&self, scan: ScanId, s: ProjectSemantics) -> Result<()>;
    fn semantics(&self, scan: ScanId) -> Result<Option<ProjectSemantics>>;
    /// Cross-scan cache keyed by tree hash.
    fn cached_semantics(&self, tree_hash: &str) -> Result<Option<ProjectSemantics>>;
    fn cache_semantics(&self, s: &ProjectSemantics) -> Result<()>;
    fn put_test_conventions(&self, scan: ScanId, t: TestConventions) -> Result<()>;
    fn test_conventions(&self, scan: ScanId) -> Result<Option<TestConventions>>;
    /// Cross-scan cache keyed by tree hash.
    fn cached_test_conventions(&self, tree_hash: &str) -> Result<Option<TestConventions>>;
    fn cache_test_conventions(&self, t: &TestConventions) -> Result<()>;
    /// Replace the patch record of `patch.cluster` (appended when there is none).
    fn replace_patch(&self, scan: ScanId, patch: Patch) -> Result<()>;
    fn put_guidelines(&self, scan: ScanId, g: ProjectGuidelines) -> Result<()>;
    fn guidelines(&self, scan: ScanId) -> Result<Option<ProjectGuidelines>>;
    /// Project guidelines mined for a tree with this hash, from any scan.
    fn cached_guidelines(&self, tree_hash: &str) -> Result<Option<ProjectGuidelines>>;
    fn cache_guidelines(&self, g: &ProjectGuidelines) -> Result<()>;
    fn put_patch(&self, scan: ScanId, patch: Patch) -> Result<()>;
    fn patches(&self, scan: ScanId) -> Result<Vec<Patch>>;

    fn put_report(&self, scan: ScanId, report: DisclosureReport) -> Result<()>;
    fn reports(&self, scan: ScanId) -> Result<Vec<DisclosureReport>>;
    /// Replace the scan's reports with this list.
    fn replace_reports(&self, scan: ScanId, reports: Vec<DisclosureReport>) -> Result<()>;

    /// Cache a validated build profile for reuse across re-targets.
    fn put_build_profile(&self, profile: BuildProfile) -> Result<()>;
    /// Look up a cached build profile by project key.
    fn build_profile(&self, key: &ProjectKey) -> Result<Option<BuildProfile>>;
    /// Every cached profile (for warm-starting a new version of a project).
    fn build_profiles(&self) -> Result<Vec<BuildProfile>>;
}

/// Whether a new reproducer record takes the place of a stored one: the
/// same candidate, an attempt that concluded nothing because the model
/// cut it short or the provider's safeguards refused it.
pub fn takes_the_place_of(new: &Reproducer, old: &Reproducer) -> bool {
    old.candidate == new.candidate && (old.was_interrupted() || old.was_refused())
}

/// Hex SHA-256, the artifact id.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Default)]
struct ScanData {
    inventory: Option<SourceInventory>,
    functions: Vec<FunctionRecord>,
    types: Vec<TypeRecord>,
    typedefs: Option<Vec<TypedefRecord>>,
    call_edges: Vec<CallEdge>,
    objects: Vec<SharedObject>,
    subsystems: Vec<Subsystem>,
    function_units: Vec<FunctionUnit>,
    units: Vec<AnalysisUnit>,
    edges: Vec<RelationshipEdge>,
    api_roles: Vec<ApiRole>,
    fix_patterns: Vec<FixPattern>,
    project_rules: Vec<ProjectRule>,
    candidates: Vec<VulnerabilityCandidate>,
    clusters: Vec<DefectCluster>,
    reproducers: Vec<Reproducer>,
    semantics: Option<ProjectSemantics>,
    test_conventions: Option<TestConventions>,
    guidelines: Option<ProjectGuidelines>,
    artifacts: Vec<Artifact>,
    artifact_bytes: HashMap<String, Vec<u8>>,
    events: Vec<ScanEvent>,
    patches: Vec<Patch>,
    reports: Vec<DisclosureReport>,
}

/// Thread-safe, process-local backend. Nothing is persisted across runs.
#[derive(Default)]
pub struct MemoryStore {
    runs: Mutex<Vec<ScanRun>>,
    scans: Mutex<HashMap<ScanId, ScanData>>,
    build_profiles: Mutex<HashMap<ProjectKey, BuildProfile>>,
    unit_cache: Mutex<HashMap<String, AnalysisUnit>>,
    function_unit_cache: Mutex<HashMap<String, FunctionUnit>>,
    semantics_cache: Mutex<HashMap<String, ProjectSemantics>>,
    guidelines_cache: Mutex<HashMap<String, ProjectGuidelines>>,
    tests_cache: Mutex<HashMap<String, TestConventions>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl Store for MemoryStore {
    fn put_scan_run(&self, run: ScanRun) -> Result<()> {
        let mut runs = self.runs.lock().unwrap();
        match runs.iter_mut().find(|r| r.id == run.id) {
            Some(existing) => *existing = run,
            None => runs.push(run),
        }
        Ok(())
    }
    fn scan_run(&self, scan: ScanId) -> Result<Option<ScanRun>> {
        Ok(self.runs.lock().unwrap().iter().find(|r| r.id == scan).cloned())
    }
    fn scan_runs(&self) -> Result<Vec<ScanRun>> {
        Ok(self.runs.lock().unwrap().clone())
    }

    fn put_inventory(&self, scan: ScanId, inventory: SourceInventory) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().inventory = Some(inventory);
        Ok(())
    }
    fn inventory(&self, scan: ScanId) -> Result<Option<SourceInventory>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.inventory.clone()))
    }

    fn clear_context(&self, scan: ScanId) -> Result<()> {
        if let Some(s) = self.scans.lock().unwrap().get_mut(&scan) {
            s.functions.clear();
            s.types.clear();
            s.typedefs = None;
            s.call_edges.clear();
            s.objects.clear();
            s.subsystems.clear();
            s.units.clear();
            s.function_units.clear();
            s.edges.clear();
            s.api_roles.clear();
        }
        Ok(())
    }
    fn put_function(&self, scan: ScanId, f: FunctionRecord) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().functions.push(f);
        Ok(())
    }
    fn functions(&self, scan: ScanId) -> Result<Vec<FunctionRecord>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.functions.clone()).unwrap_or_default())
    }
    fn put_type(&self, scan: ScanId, t: TypeRecord) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().types.push(t);
        Ok(())
    }
    fn types(&self, scan: ScanId) -> Result<Vec<TypeRecord>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.types.clone()).unwrap_or_default())
    }
    fn put_typedefs(&self, scan: ScanId, typedefs: Vec<TypedefRecord>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().typedefs = Some(typedefs);
        Ok(())
    }
    fn typedefs(&self, scan: ScanId) -> Result<Option<Vec<TypedefRecord>>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.typedefs.clone()))
    }
    fn put_call_edge(&self, scan: ScanId, e: CallEdge) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().call_edges.push(e);
        Ok(())
    }
    fn call_edges(&self, scan: ScanId) -> Result<Vec<CallEdge>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.call_edges.clone()).unwrap_or_default())
    }
    fn put_object(&self, scan: ScanId, o: SharedObject) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().objects.push(o);
        Ok(())
    }
    fn objects(&self, scan: ScanId) -> Result<Vec<SharedObject>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.objects.clone()).unwrap_or_default())
    }
    fn put_subsystem(&self, scan: ScanId, s: Subsystem) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().subsystems.push(s);
        Ok(())
    }
    fn subsystems(&self, scan: ScanId) -> Result<Vec<Subsystem>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.subsystems.clone()).unwrap_or_default())
    }

    fn put_unit(&self, scan: ScanId, unit: AnalysisUnit) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().units.push(unit);
        Ok(())
    }
    fn units(&self, scan: ScanId) -> Result<Vec<AnalysisUnit>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.units.clone()).unwrap_or_default())
    }
    fn put_function_unit(&self, scan: ScanId, u: FunctionUnit) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().function_units.push(u);
        Ok(())
    }
    fn function_units(&self, scan: ScanId) -> Result<Vec<FunctionUnit>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.function_units.clone()).unwrap_or_default())
    }
    fn cached_unit(&self, file_hash: &str) -> Result<Option<AnalysisUnit>> {
        Ok(self.unit_cache.lock().unwrap().get(file_hash).cloned())
    }
    fn cache_unit(&self, unit: &AnalysisUnit) -> Result<()> {
        self.unit_cache.lock().unwrap().insert(unit.file_hash.clone(), unit.clone());
        Ok(())
    }
    fn cached_function_unit(&self, body_hash: &str) -> Result<Option<FunctionUnit>> {
        Ok(self.function_unit_cache.lock().unwrap().get(body_hash).cloned())
    }
    fn cache_function_unit(&self, unit: &FunctionUnit) -> Result<()> {
        self.function_unit_cache.lock().unwrap().insert(unit.body_hash.clone(), unit.clone());
        Ok(())
    }

    fn put_api_roles(&self, scan: ScanId, roles: Vec<ApiRole>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().api_roles = roles;
        Ok(())
    }
    fn api_roles(&self, scan: ScanId) -> Result<Vec<ApiRole>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.api_roles.clone()).unwrap_or_default())
    }
    fn put_fix_patterns(&self, scan: ScanId, patterns: Vec<FixPattern>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().fix_patterns = patterns;
        Ok(())
    }
    fn put_project_rules(&self, scan: ScanId, rules: Vec<ProjectRule>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().project_rules = rules;
        Ok(())
    }
    fn project_rules(&self, scan: ScanId) -> Result<Vec<ProjectRule>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.project_rules.clone()).unwrap_or_default())
    }
    fn fix_patterns(&self, scan: ScanId) -> Result<Vec<FixPattern>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.fix_patterns.clone()).unwrap_or_default())
    }
    fn put_edge(&self, scan: ScanId, edge: RelationshipEdge) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().edges.push(edge);
        Ok(())
    }
    fn edges(&self, scan: ScanId) -> Result<Vec<RelationshipEdge>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.edges.clone()).unwrap_or_default())
    }

    fn put_candidate(&self, scan: ScanId, candidate: VulnerabilityCandidate) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().candidates.push(candidate);
        Ok(())
    }
    fn candidates(&self, scan: ScanId) -> Result<Vec<VulnerabilityCandidate>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.candidates.clone()).unwrap_or_default())
    }
    fn replace_candidates(&self, scan: ScanId, candidates: Vec<VulnerabilityCandidate>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().candidates = candidates;
        Ok(())
    }

    fn put_cluster(&self, scan: ScanId, cluster: DefectCluster) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().clusters.push(cluster);
        Ok(())
    }
    fn clusters(&self, scan: ScanId) -> Result<Vec<DefectCluster>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.clusters.clone()).unwrap_or_default())
    }
    fn put_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().reproducers.push(repro);
        Ok(())
    }
    fn reproducers(&self, scan: ScanId) -> Result<Vec<Reproducer>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.reproducers.clone()).unwrap_or_default())
    }
    fn replace_reproducers(&self, scan: ScanId, all: Vec<Reproducer>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().reproducers = all;
        Ok(())
    }
    fn replace_interrupted_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()> {
        let mut scans = self.scans.lock().unwrap();
        let all = &mut scans.entry(scan).or_default().reproducers;
        all.retain(|r| !takes_the_place_of(&repro, r));
        all.push(repro);
        Ok(())
    }
    fn append_event(&self, scan: ScanId, event: &ScanEvent) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().events.push(event.clone());
        Ok(())
    }
    fn events(&self, scan: ScanId) -> Result<Vec<ScanEvent>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.events.clone()).unwrap_or_default())
    }
    fn put_artifact_enc(&self, scan: ScanId, kind: &str, created_by: &str, bytes: &[u8], encoding: Option<&str>) -> Result<Artifact> {
        let id = sha256_hex(bytes);
        let artifact = Artifact {
            id: id.clone(),
            kind: kind.into(),
            path: std::path::PathBuf::from(format!("memory://{scan}/{id}")),
            created_by: created_by.into(),
            bytes: bytes.len() as u64,
            encoding: encoding.map(String::from),
            created_at: now(),
        };
        let mut scans = self.scans.lock().unwrap();
        let data = scans.entry(scan).or_default();
        data.artifact_bytes.insert(id, bytes.to_vec());
        if !data.artifacts.iter().any(|a| a.id == artifact.id && a.kind == artifact.kind) {
            data.artifacts.push(artifact.clone());
        }
        Ok(artifact)
    }
    fn artifacts(&self, scan: ScanId) -> Result<Vec<Artifact>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.artifacts.clone()).unwrap_or_default())
    }
    fn artifact_bytes(&self, scan: ScanId, id: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.artifact_bytes.get(id).cloned()))
    }

    fn put_semantics(&self, scan: ScanId, s: ProjectSemantics) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().semantics = Some(s);
        Ok(())
    }
    fn semantics(&self, scan: ScanId) -> Result<Option<ProjectSemantics>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.semantics.clone()))
    }
    fn cached_semantics(&self, tree_hash: &str) -> Result<Option<ProjectSemantics>> {
        Ok(self.semantics_cache.lock().unwrap().get(tree_hash).cloned())
    }
    fn cache_semantics(&self, s: &ProjectSemantics) -> Result<()> {
        self.semantics_cache.lock().unwrap().insert(s.tree_hash.clone(), s.clone());
        Ok(())
    }
    fn put_test_conventions(&self, scan: ScanId, t: TestConventions) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().test_conventions = Some(t);
        Ok(())
    }
    fn test_conventions(&self, scan: ScanId) -> Result<Option<TestConventions>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.test_conventions.clone()))
    }
    fn cached_test_conventions(&self, tree_hash: &str) -> Result<Option<TestConventions>> {
        Ok(self.tests_cache.lock().unwrap().get(tree_hash).cloned())
    }
    fn cache_test_conventions(&self, t: &TestConventions) -> Result<()> {
        self.tests_cache.lock().unwrap().insert(t.tree_hash.clone(), t.clone());
        Ok(())
    }
    fn replace_patch(&self, scan: ScanId, patch: Patch) -> Result<()> {
        let mut scans = self.scans.lock().unwrap();
        let patches = &mut scans.entry(scan).or_default().patches;
        match patches.iter_mut().find(|p| p.cluster == patch.cluster) {
            Some(p) => *p = patch,
            None => patches.push(patch),
        }
        Ok(())
    }
    fn put_guidelines(&self, scan: ScanId, g: ProjectGuidelines) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().guidelines = Some(g);
        Ok(())
    }
    fn guidelines(&self, scan: ScanId) -> Result<Option<ProjectGuidelines>> {
        Ok(self.scans.lock().unwrap().get(&scan).and_then(|s| s.guidelines.clone()))
    }
    fn cached_guidelines(&self, tree_hash: &str) -> Result<Option<ProjectGuidelines>> {
        Ok(self.guidelines_cache.lock().unwrap().get(tree_hash).cloned())
    }
    fn cache_guidelines(&self, g: &ProjectGuidelines) -> Result<()> {
        self.guidelines_cache.lock().unwrap().insert(g.tree_hash.clone(), g.clone());
        Ok(())
    }
    fn put_patch(&self, scan: ScanId, patch: Patch) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().patches.push(patch);
        Ok(())
    }
    fn patches(&self, scan: ScanId) -> Result<Vec<Patch>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.patches.clone()).unwrap_or_default())
    }

    fn put_report(&self, scan: ScanId, report: DisclosureReport) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().reports.push(report);
        Ok(())
    }
    fn replace_reports(&self, scan: ScanId, reports: Vec<DisclosureReport>) -> Result<()> {
        self.scans.lock().unwrap().entry(scan).or_default().reports = reports;
        Ok(())
    }
    fn reports(&self, scan: ScanId) -> Result<Vec<DisclosureReport>> {
        Ok(self.scans.lock().unwrap().get(&scan).map(|s| s.reports.clone()).unwrap_or_default())
    }

    fn put_build_profile(&self, profile: BuildProfile) -> Result<()> {
        self.build_profiles.lock().unwrap().insert(profile.key.clone(), profile);
        Ok(())
    }
    fn build_profile(&self, key: &ProjectKey) -> Result<Option<BuildProfile>> {
        Ok(self.build_profiles.lock().unwrap().get(key).cloned())
    }
    fn build_profiles(&self) -> Result<Vec<BuildProfile>> {
        Ok(self.build_profiles.lock().unwrap().values().cloned().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, Severity, VulnerabilityCandidate};
    use std::path::PathBuf;
    use uuid::Uuid;

    fn candidate() -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: "possible use-after-free in parse()".into(),
            cwe: None,
            severity: Severity::High,
            primary_location: CodeLocation {
                file: PathBuf::from("src/parse.c"),
                line_start: 10,
                line_end: 20,
            },
            family: ngnomes_core::domain::CweFamily::Temporal,
            function: None,
            function_name: "parse".into(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ngnomes_core::domain::ExpectedSignal::Asan,
            trigger_scaffold: "call init() then free_ctx() then parse()".into(),
            trigger_conditions: vec!["ctx reused after free".into()],
            supporting_units: vec![],
            score: 0.8,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 90,
            triage: None, trigger: Default::default(),
            created_at: now(),
        }
    }

    #[test]
    fn candidates_are_scoped_per_scan() {
        let store = MemoryStore::new();
        let scan_a = Uuid::new_v4();
        let scan_b = Uuid::new_v4();
        store.put_candidate(scan_a, candidate()).unwrap();
        assert_eq!(store.candidates(scan_a).unwrap().len(), 1);
        assert_eq!(store.candidates(scan_b).unwrap().len(), 0);
        store.replace_candidates(scan_a, vec![candidate(), candidate()]).unwrap();
        assert_eq!(store.candidates(scan_a).unwrap().len(), 2);
        store.replace_candidates(scan_a, vec![]).unwrap();
        assert!(store.candidates(scan_a).unwrap().is_empty());
    }

    #[test]
    fn artifacts_are_content_addressed() {
        let store = MemoryStore::new();
        let s = Uuid::new_v4();
        let a = store.put_artifact(s, "run-log", "scan/reproduction/x", b"hello").unwrap();
        let b = store.put_artifact(s, "run-log", "scan/reproduction/y", b"hello").unwrap();
        assert_eq!(a.id, b.id);
        assert_eq!(a.id.len(), 64);
        assert_eq!(store.artifacts(s).unwrap().len(), 1, "same bytes, same kind: one record");
        assert_eq!(store.artifact_bytes(s, &a.id).unwrap().unwrap(), b"hello");
        assert!(store.artifact_bytes(s, "nope").unwrap().is_none());
        store.put_cluster(s, DefectCluster { id: Uuid::new_v4(), members: vec![], representative: Uuid::new_v4(), rationale: String::new(), shared_callee: None, shared_object: None, created_at: now() }).unwrap();
        assert_eq!(store.clusters(s).unwrap().len(), 1);
    }

    /// In every store a record that concluded nothing gives way to the
    /// next attempt for its candidate: cut short by the model, or refused
    /// by the provider's safeguards (a record from before the flag known
    /// by its notes). A record that concluded stays beside the new one.
    #[test]
    fn a_record_that_concluded_nothing_gives_way_to_the_next_for_its_candidate() {
        let dir = std::env::temp_dir().join(format!("ngnomes-store-refused-{}", Uuid::new_v4()));
        let stores: Vec<Box<dyn Store>> = vec![Box::new(MemoryStore::new()), Box::new(crate::FileStore::open(&dir).unwrap())];
        let refusal = |n: u32| format!("iteration {n} {}", Reproducer::REFUSAL_NOTE);
        for store in stores {
            let scan = Uuid::new_v4();
            let (flagged, noted, cut, concluded) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
            let mut r = Reproducer::new(flagged);
            r.refused = true;
            store.put_reproducer(scan, r).unwrap();
            let mut r = Reproducer::new(noted);
            r.iterations = 3;
            r.notes = format!("{}; {}", refusal(2), refusal(3));
            store.put_reproducer(scan, r).unwrap();
            let mut r = Reproducer::new(cut);
            r.interrupted = true;
            store.put_reproducer(scan, r).unwrap();
            // Four attempts answered, the fifth refused: not reproduced.
            let mut r = Reproducer::new(concluded);
            r.iterations = 5;
            r.notes = refusal(5);
            store.put_reproducer(scan, r).unwrap();
            for candidate in [flagged, noted, cut, concluded] {
                let mut again = Reproducer::new(candidate);
                again.notes = "made again".into();
                store.replace_interrupted_reproducer(scan, again).unwrap();
            }
            let records = store.reproducers(scan).unwrap();
            for candidate in [flagged, noted, cut] {
                let mine: Vec<&Reproducer> = records.iter().filter(|r| r.candidate == candidate).collect();
                assert!(mine.len() == 1 && mine[0].notes == "made again", "{mine:?}");
            }
            assert_eq!(records.iter().filter(|r| r.candidate == concluded).count(), 2, "a record that concluded stays");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn scan_run_upsert_replaces_in_place() {
        use ngnomes_core::domain::ScanStatus;
        use ngnomes_core::scope::{ScanKind, ScanScope};
        let store = MemoryStore::new();
        let mut run = ScanRun::new(ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            operator: "cam".into(),
        });
        store.put_scan_run(run.clone()).unwrap();
        run.status = ScanStatus::Completed;
        store.put_scan_run(run.clone()).unwrap();
        assert_eq!(store.scan_runs().unwrap().len(), 1);
        assert_eq!(store.scan_run(run.id).unwrap().unwrap().status, ScanStatus::Completed);
        assert!(store.scan_run(Uuid::new_v4()).unwrap().is_none());
    }

    #[test]
    fn build_profile_round_trips_by_key() {
        let store = MemoryStore::new();
        let key = ProjectKey { name: "libfoo".into(), content_hash: "abc123".into() };
        assert!(store.build_profile(&key).unwrap().is_none());
        let mut profile = BuildProfile::empty(key.clone());
        profile.plain.configure = vec!["./configure".into()];
        profile.plain.build = vec!["make".into()];
        profile.validated = true;
        store.put_build_profile(profile).unwrap();
        let got = store.build_profile(&key).unwrap().unwrap();
        assert!(got.validated);
        assert_eq!(got.plain.build, vec!["make".to_string()]);
        assert_eq!(store.build_profiles().unwrap().len(), 1);
    }
}
