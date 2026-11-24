//! File-backed store: JSON and JSON-lines under a data directory.
//!
//! Layout (relative to the data dir):
//!
//! ```text
//! .gitignore                 # "*" — the data dir never gets committed
//! profiles/<content_hash>.json
//! cache/units/<file_hash>.json          # file briefings, cross-scan
//! cache/function-units/<body_hash>.json # function annotations, cross-scan
//! scans/<scan_id>/run.json
//! scans/<scan_id>/inventory.json
//! scans/<scan_id>/{api_roles,fix_patterns,project_rules}.json
//! scans/<scan_id>/{functions,types,typedefs,call_edges,objects,subsystems}.jsonl
//! scans/<scan_id>/{units,edges,candidates,clusters,reproducers,patches,reports,artifacts,events}.jsonl
//! scans/<scan_id>/artifacts/<sha256>      # content-addressed evidence bytes
//! ```
//!
//! Appends are one line per record, so Layer 2's volume stays O(1) per
//! insert. Reads parse the whole file. Writes are serialized by one mutex.
//! A put of an artifact reads the scan's artifact index once and keeps
//! what it holds.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ngnomes_core::domain::{
    now, AnalysisUnit, ApiRole, Artifact, BuildProfile, CallEdge, DefectCluster, DisclosureReport, FixPattern, FunctionRecord,
    FunctionUnit, Patch, ProjectKey, ProjectRule, ProjectSemantics, ProjectGuidelines, RelationshipEdge, Reproducer, ScanId, ScanRun, TestConventions,
    SharedObject, SourceInventory, Subsystem, TypeRecord, TypedefRecord, VulnerabilityCandidate,
};
use ngnomes_core::error::{Error, Result};
use ngnomes_core::events::ScanEvent;
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::{sha256_hex, Store};

pub struct FileStore {
    dir: PathBuf,
    /// Serialises every write. It also holds what the store has read of
    /// each scan's artifact index, so that a put does not parse the whole
    /// index again.
    write_lock: Mutex<HashMap<ScanId, ArtifactIndex>>,
}

/// What a store has read of one scan's `artifacts.jsonl`: the id and kind
/// of each record, and how many bytes of the file they were read from.
#[derive(Default)]
struct ArtifactIndex {
    recorded: HashSet<(String, String)>,
    read: u64,
}

impl FileStore {
    /// Open (creating if needed) a store under `dir`.
    pub fn open(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir.join("profiles"))?;
        fs::create_dir_all(dir.join("scans"))?;
        fs::create_dir_all(dir.join("cache").join("units"))?;
        fs::create_dir_all(dir.join("cache").join("function-units"))?;
        fs::create_dir_all(dir.join("cache").join("semantics"))?;
        fs::create_dir_all(dir.join("cache").join("test-conventions"))?;
        fs::create_dir_all(dir.join("cache").join("guidelines"))?;
        let gi = dir.join(".gitignore");
        if !gi.exists() {
            fs::write(&gi, "# nGnomes data directory: never commit.\n*\n")?;
        }
        Ok(Self { dir: dir.to_path_buf(), write_lock: Mutex::new(HashMap::new()) })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn scan_dir(&self, scan: ScanId) -> PathBuf {
        self.dir.join("scans").join(scan.to_string())
    }

    fn cache_path(&self, kind: &str, hash: &str) -> PathBuf {
        let safe: String = hash.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        self.dir.join("cache").join(kind).join(format!("{safe}.json"))
    }

    fn profile_path(&self, key: &ProjectKey) -> PathBuf {
        let safe: String = key.content_hash.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        self.dir.join("profiles").join(format!("{safe}.json"))
    }

    fn write_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    fn read_json<T: DeserializeOwned>(&self, path: &Path) -> Result<Option<T>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }

    fn append_line<T: Serialize>(&self, scan: ScanId, file: &str, value: &T) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        self.append_locked(scan, file, value).map(drop)
    }

    /// `append_line` for a caller that holds the write lock. Returns the
    /// bytes it wrote.
    fn append_locked<T: Serialize>(&self, scan: ScanId, file: &str, value: &T) -> Result<u64> {
        let dir = self.scan_dir(scan);
        fs::create_dir_all(&dir)?;
        let mut f = OpenOptions::new().create(true).append(true).open(dir.join(file))?;
        let mut line = serde_json::to_vec(value)?;
        line.push(b'\n');
        f.write_all(&line)?;
        Ok(line.len() as u64)
    }

    /// A whole line file written again, for a caller that holds the write
    /// lock. Written aside and moved over the old file: a crash leaves one
    /// or the other whole, and a reader sees one or the other.
    fn write_lines_locked<T: Serialize>(&self, scan: ScanId, file: &str, all: &[T]) -> Result<()> {
        let dir = self.scan_dir(scan);
        fs::create_dir_all(&dir)?;
        let path = dir.join(file);
        let mut text = Vec::new();
        for v in all {
            text.extend(serde_json::to_vec(v)?);
            text.push(b'\n');
        }
        let tmp = path.with_extension("jsonl.tmp");
        fs::write(&tmp, text)?;
        fs::rename(&tmp, &path)?;
        Ok(())
    }

    fn read_lines<T: DeserializeOwned>(&self, scan: ScanId, file: &str) -> Result<Vec<T>> {
        let path = self.scan_dir(scan).join(file);
        let f = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(Error::Io(e)),
        };
        let mut out = Vec::new();
        for line in BufReader::new(f).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            out.push(serde_json::from_str(&line)?);
        }
        Ok(out)
    }
}

impl FileStore {
    /// The complete lines of an append-only file past byte `offset`, and
    /// the offset after the last of them. A line still being written is
    /// left for the next call; a file shorter than `offset` was replaced
    /// and is read from its start.
    fn read_lines_after<T: DeserializeOwned>(&self, scan: ScanId, file: &str, offset: u64) -> Result<(Vec<T>, u64)> {
        use std::io::{Read, Seek, SeekFrom};
        let path = self.scan_dir(scan).join(file);
        let mut f = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
            Err(e) => return Err(Error::Io(e)),
        };
        let len = f.metadata()?.len();
        let offset = if offset > len { 0 } else { offset };
        if offset == len {
            return Ok((Vec::new(), offset));
        }
        f.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::with_capacity((len - offset) as usize);
        f.read_to_end(&mut bytes)?;
        let Some(end) = bytes.iter().rposition(|b| *b == b'\n') else { return Ok((Vec::new(), offset)) };
        let out = bytes[..end].split(|b| *b == b'\n').filter(|l| !l.iter().all(|b| b.is_ascii_whitespace())).filter_map(|l| serde_json::from_slice(l).ok()).collect();
        Ok((out, offset + end as u64 + 1))
    }
}

impl Store for FileStore {
    fn put_scan_run(&self, run: ScanRun) -> Result<()> {
        self.write_json(&self.scan_dir(run.id).join("run.json"), &run)
    }
    fn scan_run(&self, scan: ScanId) -> Result<Option<ScanRun>> {
        self.read_json(&self.scan_dir(scan).join("run.json"))
    }
    fn scan_runs(&self) -> Result<Vec<ScanRun>> {
        let mut runs: Vec<ScanRun> = Vec::new();
        let scans = self.dir.join("scans");
        if let Ok(rd) = fs::read_dir(&scans) {
            for entry in rd.filter_map(|e| e.ok()) {
                if let Some(run) = self.read_json::<ScanRun>(&entry.path().join("run.json"))? {
                    runs.push(run);
                }
            }
        }
        runs.sort_by_key(|r| r.started_at);
        Ok(runs)
    }

    fn put_inventory(&self, scan: ScanId, inventory: SourceInventory) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("inventory.json"), &inventory)
    }
    fn inventory(&self, scan: ScanId) -> Result<Option<SourceInventory>> {
        self.read_json(&self.scan_dir(scan).join("inventory.json"))
    }

    fn clear_context(&self, scan: ScanId) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        let dir = self.scan_dir(scan);
        for file in ["functions.jsonl", "types.jsonl", "typedefs.jsonl", "call_edges.jsonl", "objects.jsonl", "subsystems.jsonl", "units.jsonl", "function_units.jsonl", "edges.jsonl", "api_roles.json"] {
            match fs::remove_file(dir.join(file)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        Ok(())
    }
    fn put_function(&self, scan: ScanId, f: FunctionRecord) -> Result<()> {
        self.append_line(scan, "functions.jsonl", &f)
    }
    fn functions(&self, scan: ScanId) -> Result<Vec<FunctionRecord>> {
        self.read_lines(scan, "functions.jsonl")
    }
    fn put_type(&self, scan: ScanId, t: TypeRecord) -> Result<()> {
        self.append_line(scan, "types.jsonl", &t)
    }
    fn types(&self, scan: ScanId) -> Result<Vec<TypeRecord>> {
        self.read_lines(scan, "types.jsonl")
    }
    fn put_typedefs(&self, scan: ScanId, typedefs: Vec<TypedefRecord>) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        self.write_lines_locked(scan, "typedefs.jsonl", &typedefs)
    }
    fn typedefs(&self, scan: ScanId) -> Result<Option<Vec<TypedefRecord>>> {
        // Absent: facts made before typedefs were recorded.
        match fs::metadata(self.scan_dir(scan).join("typedefs.jsonl")) {
            Ok(_) => self.read_lines(scan, "typedefs.jsonl").map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }
    fn put_call_edge(&self, scan: ScanId, e: CallEdge) -> Result<()> {
        self.append_line(scan, "call_edges.jsonl", &e)
    }
    fn call_edges(&self, scan: ScanId) -> Result<Vec<CallEdge>> {
        self.read_lines(scan, "call_edges.jsonl")
    }
    fn put_object(&self, scan: ScanId, o: SharedObject) -> Result<()> {
        self.append_line(scan, "objects.jsonl", &o)
    }
    fn objects(&self, scan: ScanId) -> Result<Vec<SharedObject>> {
        self.read_lines(scan, "objects.jsonl")
    }
    fn put_subsystem(&self, scan: ScanId, s: Subsystem) -> Result<()> {
        self.append_line(scan, "subsystems.jsonl", &s)
    }
    fn subsystems(&self, scan: ScanId) -> Result<Vec<Subsystem>> {
        self.read_lines(scan, "subsystems.jsonl")
    }

    fn put_unit(&self, scan: ScanId, unit: AnalysisUnit) -> Result<()> {
        self.append_line(scan, "units.jsonl", &unit)
    }
    fn units(&self, scan: ScanId) -> Result<Vec<AnalysisUnit>> {
        self.read_lines(scan, "units.jsonl")
    }
    fn put_function_unit(&self, scan: ScanId, u: FunctionUnit) -> Result<()> {
        self.append_line(scan, "function_units.jsonl", &u)
    }
    fn function_units(&self, scan: ScanId) -> Result<Vec<FunctionUnit>> {
        self.read_lines(scan, "function_units.jsonl")
    }
    fn cached_unit(&self, file_hash: &str) -> Result<Option<AnalysisUnit>> {
        self.read_json(&self.cache_path("units", file_hash))
    }
    fn cache_unit(&self, unit: &AnalysisUnit) -> Result<()> {
        self.write_json(&self.cache_path("units", &unit.file_hash), unit)
    }
    fn cached_function_unit(&self, body_hash: &str) -> Result<Option<FunctionUnit>> {
        self.read_json(&self.cache_path("function-units", body_hash))
    }
    fn cache_function_unit(&self, unit: &FunctionUnit) -> Result<()> {
        self.write_json(&self.cache_path("function-units", &unit.body_hash), unit)
    }
    fn put_api_roles(&self, scan: ScanId, roles: Vec<ApiRole>) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("api_roles.json"), &roles)
    }
    fn api_roles(&self, scan: ScanId) -> Result<Vec<ApiRole>> {
        Ok(self.read_json(&self.scan_dir(scan).join("api_roles.json"))?.unwrap_or_default())
    }
    fn put_project_rules(&self, scan: ScanId, rules: Vec<ProjectRule>) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("project_rules.json"), &rules)
    }
    fn project_rules(&self, scan: ScanId) -> Result<Vec<ProjectRule>> {
        Ok(self.read_json(&self.scan_dir(scan).join("project_rules.json"))?.unwrap_or_default())
    }
    fn put_fix_patterns(&self, scan: ScanId, patterns: Vec<FixPattern>) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("fix_patterns.json"), &patterns)
    }
    fn fix_patterns(&self, scan: ScanId) -> Result<Vec<FixPattern>> {
        Ok(self.read_json(&self.scan_dir(scan).join("fix_patterns.json"))?.unwrap_or_default())
    }
    fn put_edge(&self, scan: ScanId, edge: RelationshipEdge) -> Result<()> {
        self.append_line(scan, "edges.jsonl", &edge)
    }
    fn edges(&self, scan: ScanId) -> Result<Vec<RelationshipEdge>> {
        self.read_lines(scan, "edges.jsonl")
    }
    fn put_candidate(&self, scan: ScanId, candidate: VulnerabilityCandidate) -> Result<()> {
        self.append_line(scan, "candidates.jsonl", &candidate)
    }
    fn candidates(&self, scan: ScanId) -> Result<Vec<VulnerabilityCandidate>> {
        self.read_lines(scan, "candidates.jsonl")
    }
    fn replace_candidates(&self, scan: ScanId, candidates: Vec<VulnerabilityCandidate>) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        self.write_lines_locked(scan, "candidates.jsonl", &candidates)
    }
    fn put_cluster(&self, scan: ScanId, cluster: DefectCluster) -> Result<()> {
        self.append_line(scan, "clusters.jsonl", &cluster)
    }
    fn clusters(&self, scan: ScanId) -> Result<Vec<DefectCluster>> {
        self.read_lines(scan, "clusters.jsonl")
    }
    fn put_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()> {
        self.append_line(scan, "reproducers.jsonl", &repro)
    }
    fn reproducers(&self, scan: ScanId) -> Result<Vec<Reproducer>> {
        self.read_lines(scan, "reproducers.jsonl")
    }
    fn replace_reproducers(&self, scan: ScanId, all: Vec<Reproducer>) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        self.write_lines_locked(scan, "reproducers.jsonl", &all)
    }
    fn replace_interrupted_reproducer(&self, scan: ScanId, repro: Reproducer) -> Result<()> {
        // Read and written under the one lock: a record another task
        // appends or rewrites in between is never lost.
        let _g = self.write_lock.lock().unwrap();
        let all: Vec<Reproducer> = self.read_lines(scan, "reproducers.jsonl")?;
        if !all.iter().any(|r| crate::takes_the_place_of(&repro, r)) {
            return self.append_locked(scan, "reproducers.jsonl", &repro).map(drop);
        }
        let mut kept: Vec<Reproducer> = all.into_iter().filter(|r| !crate::takes_the_place_of(&repro, r)).collect();
        kept.push(repro);
        self.write_lines_locked(scan, "reproducers.jsonl", &kept)
    }
    fn append_event(&self, scan: ScanId, event: &ScanEvent) -> Result<()> {
        self.append_line(scan, "events.jsonl", event)
    }
    fn events(&self, scan: ScanId) -> Result<Vec<ScanEvent>> {
        self.read_lines(scan, "events.jsonl")
    }
    fn put_artifact_enc(&self, scan: ScanId, kind: &str, created_by: &str, bytes: &[u8], encoding: Option<&str>) -> Result<Artifact> {
        let id = sha256_hex(bytes);
        let rel = PathBuf::from("scans").join(scan.to_string()).join("artifacts").join(&id);
        let full = self.dir.join(&rel);
        let artifact = Artifact { id, kind: kind.into(), path: rel, created_by: created_by.into(), bytes: bytes.len() as u64, encoding: encoding.map(String::from), created_at: now() };
        // The bytes, the look for a record and the append are one step
        // under the lock: puts of the same evidence at once record it once.
        let mut indexes = self.write_lock.lock().unwrap();
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        if !full.exists() {
            let tmp = full.with_extension("tmp");
            fs::write(&tmp, bytes)?;
            fs::rename(&tmp, &full)?;
        }
        // The index is read whole the first time this store puts an
        // artifact of the scan. After that only lines appended since are
        // read, which are another store's on the same directory: this
        // store's own are kept as it writes them.
        let index = indexes.entry(scan).or_default();
        let len = fs::metadata(self.scan_dir(scan).join("artifacts.jsonl")).map(|m| m.len()).unwrap_or(0);
        if len != index.read {
            if len < index.read {
                // Replaced under the store: read from its start.
                *index = ArtifactIndex::default();
            }
            let (more, read) = self.read_lines_after::<Artifact>(scan, "artifacts.jsonl", index.read)?;
            index.recorded.extend(more.into_iter().map(|a| (a.id, a.kind)));
            index.read = read;
        }
        let key = (artifact.id.clone(), artifact.kind.clone());
        if !index.recorded.contains(&key) {
            self.append_locked(scan, "artifacts.jsonl", &artifact)?;
            index.recorded.insert(key);
            // The offset stays where this read ended: another store may
            // have appended between the length read above and this line,
            // so this line's place is not known. The next put reads from
            // here, this line again (already recorded) and whole lines of
            // any other.
        }
        Ok(artifact)
    }
    fn artifacts(&self, scan: ScanId) -> Result<Vec<Artifact>> {
        self.read_lines(scan, "artifacts.jsonl")
    }
    fn events_after(&self, scan: ScanId, cursor: u64) -> Result<(Vec<ScanEvent>, u64)> {
        self.read_lines_after(scan, "events.jsonl", cursor)
    }
    fn artifacts_after(&self, scan: ScanId, cursor: u64) -> Result<(Vec<Artifact>, u64)> {
        self.read_lines_after(scan, "artifacts.jsonl", cursor)
    }
    fn artifact_bytes(&self, scan: ScanId, id: &str) -> Result<Option<Vec<u8>>> {
        let safe: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if safe.len() != id.len() {
            return Ok(None);
        }
        let path = self.scan_dir(scan).join("artifacts").join(safe);
        match fs::read(&path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io(e)),
        }
    }
    fn put_semantics(&self, scan: ScanId, s: ProjectSemantics) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("semantics.json"), &s)
    }
    fn semantics(&self, scan: ScanId) -> Result<Option<ProjectSemantics>> {
        self.read_json(&self.scan_dir(scan).join("semantics.json"))
    }
    fn cached_semantics(&self, tree_hash: &str) -> Result<Option<ProjectSemantics>> {
        self.read_json(&self.cache_path("semantics", tree_hash))
    }
    fn cache_semantics(&self, s: &ProjectSemantics) -> Result<()> {
        self.write_json(&self.cache_path("semantics", &s.tree_hash), s)
    }
    fn put_test_conventions(&self, scan: ScanId, t: TestConventions) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("test_conventions.json"), &t)
    }
    fn test_conventions(&self, scan: ScanId) -> Result<Option<TestConventions>> {
        self.read_json(&self.scan_dir(scan).join("test_conventions.json"))
    }
    fn cached_test_conventions(&self, tree_hash: &str) -> Result<Option<TestConventions>> {
        self.read_json(&self.cache_path("test-conventions", tree_hash))
    }
    fn cache_test_conventions(&self, t: &TestConventions) -> Result<()> {
        self.write_json(&self.cache_path("test-conventions", &t.tree_hash), t)
    }
    fn replace_patch(&self, scan: ScanId, patch: Patch) -> Result<()> {
        // Read and written under the one lock, as a reproducer is.
        let _g = self.write_lock.lock().unwrap();
        let mut all: Vec<Patch> = self.read_lines(scan, "patches.jsonl")?;
        match all.iter_mut().find(|p| p.cluster == patch.cluster) {
            Some(p) => *p = patch,
            None => return self.append_locked(scan, "patches.jsonl", &patch).map(drop),
        }
        self.write_lines_locked(scan, "patches.jsonl", &all)
    }
    fn put_guidelines(&self, scan: ScanId, g: ProjectGuidelines) -> Result<()> {
        self.write_json(&self.scan_dir(scan).join("guidelines.json"), &g)
    }
    fn guidelines(&self, scan: ScanId) -> Result<Option<ProjectGuidelines>> {
        self.read_json(&self.scan_dir(scan).join("guidelines.json"))
    }
    fn cached_guidelines(&self, tree_hash: &str) -> Result<Option<ProjectGuidelines>> {
        self.read_json(&self.cache_path("guidelines", tree_hash))
    }
    fn cache_guidelines(&self, g: &ProjectGuidelines) -> Result<()> {
        self.write_json(&self.cache_path("guidelines", &g.tree_hash), g)
    }
    fn put_patch(&self, scan: ScanId, patch: Patch) -> Result<()> {
        self.append_line(scan, "patches.jsonl", &patch)
    }
    fn patches(&self, scan: ScanId) -> Result<Vec<Patch>> {
        self.read_lines(scan, "patches.jsonl")
    }
    fn put_report(&self, scan: ScanId, report: DisclosureReport) -> Result<()> {
        self.append_line(scan, "reports.jsonl", &report)
    }
    fn replace_reports(&self, scan: ScanId, reports: Vec<DisclosureReport>) -> Result<()> {
        let _g = self.write_lock.lock().unwrap();
        self.write_lines_locked(scan, "reports.jsonl", &reports)
    }
    fn reports(&self, scan: ScanId) -> Result<Vec<DisclosureReport>> {
        self.read_lines(scan, "reports.jsonl")
    }

    fn put_build_profile(&self, profile: BuildProfile) -> Result<()> {
        self.write_json(&self.profile_path(&profile.key), &profile)
    }
    fn build_profile(&self, key: &ProjectKey) -> Result<Option<BuildProfile>> {
        Ok(self.read_json::<BuildProfile>(&self.profile_path(key))?.filter(|p| p.key == *key))
    }
    fn build_profiles(&self) -> Result<Vec<BuildProfile>> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(self.dir.join("profiles")) {
            for entry in rd.filter_map(|e| e.ok()) {
                let path = entry.path();
                // Profiles are `<hash>.json`; exported compile databases sit
                // beside them as `<hash>.compile_commands.json` and are not
                // profiles (a JSON array deserialises into a struct by
                // position, which fails confusingly).
                let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                let is_profile = name.ends_with(".json") && name.trim_end_matches(".json").chars().all(|c| c.is_ascii_hexdigit());
                if !is_profile {
                    continue;
                }
                match self.read_json::<BuildProfile>(&path) {
                    Ok(Some(p)) => out.push(p),
                    Ok(None) => {}
                    Err(e) => return Err(Error::Other(format!("unreadable build profile {}: {e}", path.display()))),
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::{now, CodeLocation, ScanStatus, Severity};
    use ngnomes_core::scope::{ScanKind, ScanScope};
    use uuid::Uuid;

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("ngnomes-filestore-{}", Uuid::new_v4()))
    }

    fn run() -> ScanRun {
        ScanRun::new(ScanScope {
            root: PathBuf::from("/tmp/proj"),
            kind: ScanKind::Full,
            operator: "cam".into(),
        })
    }

    fn candidate(title: &str) -> VulnerabilityCandidate {
        VulnerabilityCandidate {
            id: Uuid::new_v4(),
            title: title.into(),
            cwe: None,
            severity: Severity::High,
            primary_location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 2 },
            family: ngnomes_core::domain::CweFamily::Spatial,
            function: None,
            function_name: String::new(),
            landmarks: String::new(),
            description: String::new(),
            expected_signal: ngnomes_core::domain::ExpectedSignal::Unknown,
            trigger_scaffold: String::new(),
            trigger_conditions: vec![],
            supporting_units: vec![],
            score: 0.0,
            sources: vec![],
            subsystem: None,
            verification: None,
            priority: 1,
            triage: None, trigger: Default::default(),
            created_at: now(),
        }
    }

    fn patch(cluster: Uuid) -> Patch {
        Patch {
            id: Uuid::new_v4(),
            candidate: Uuid::new_v4(),
            cluster: Some(cluster),
            diff: "x".repeat(4000),
            rationale: String::new(),
            root_cause: None,
            files_changed: vec![],
            regression_test: None,
            regression_test_command: None,
            validation: Default::default(),
            iterations: 0,
            artifacts: vec![],
            notes: String::new(),
            interrupted: false,
            created_at: now(),
        }
    }

    /// Cluster tasks write in parallel: a rewrite that reads a file and
    /// moves a new one over it must not lose what another task wrote in
    /// between. Two writers are released together, many times over.
    #[test]
    fn parallel_rewrites_lose_no_record() {
        let dir = tmp();
        let store = std::sync::Arc::new(FileStore::open(&dir).unwrap());
        let scan = Uuid::new_v4();
        // Records the model cut short, one per candidate, for the reproducers to replace.
        let candidates: Vec<Uuid> = (0..40).map(|_| Uuid::new_v4()).collect();
        for c in &candidates {
            let mut r = Reproducer::new(*c);
            r.interrupted = true;
            r.notes = "y".repeat(4000);
            store.put_reproducer(scan, r).unwrap();
        }
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|w| {
                let (store, barrier, candidates) = (store.clone(), barrier.clone(), candidates.clone());
                std::thread::spawn(move || {
                    for (i, c) in candidates.iter().enumerate().filter(|(i, _)| i % 2 == w) {
                        barrier.wait();
                        store.replace_patch(scan, patch(Uuid::new_v4())).unwrap();
                        let mut r = Reproducer::new(*c);
                        r.notes = format!("retried {i}");
                        store.replace_interrupted_reproducer(scan, r).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(store.patches(scan).unwrap().len(), candidates.len(), "every new patch is kept");
        let records = store.reproducers(scan).unwrap();
        assert_eq!(records.len(), candidates.len(), "one record per candidate");
        assert!(records.iter().all(|r| r.notes.starts_with("retried") && !r.was_interrupted()), "every cut-short record was replaced");
        // A patch for a stored cluster takes its record's place.
        let cluster = store.patches(scan).unwrap()[3].cluster.unwrap();
        let mut again = patch(cluster);
        again.notes = "again".into();
        store.replace_patch(scan, again).unwrap();
        let patches = store.patches(scan).unwrap();
        assert_eq!(patches.len(), candidates.len());
        assert_eq!(patches.iter().filter(|p| p.cluster == Some(cluster)).map(|p| p.notes.as_str()).collect::<Vec<_>>(), vec!["again"]);
        fs::remove_dir_all(&dir).ok();
    }

    /// Tasks that store the same evidence at once keep one record of it:
    /// the look for an existing record and the append are one step.
    #[test]
    fn the_same_artifact_stored_at_once_is_recorded_once() {
        let dir = tmp();
        let store = std::sync::Arc::new(FileStore::open(&dir).unwrap());
        for round in 0..50 {
            let scan = Uuid::new_v4();
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
            let writers: Vec<_> = (0..4)
                .map(|_| {
                    let (store, barrier) = (store.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        store.put_artifact(scan, "run-log", "test", format!("run log {round}").as_bytes()).unwrap();
                    })
                })
                .collect();
            for w in writers {
                w.join().unwrap();
            }
            assert_eq!(store.artifacts(scan).unwrap().len(), 1, "round {round}");
        }
        fs::remove_dir_all(&dir).ok();
    }

    /// A store reads a scan's artifact index once, and after that only
    /// what was appended to it since: a put does not parse the whole index
    /// again. A second store on the same directory sees what the first
    /// recorded, each sees what the other adds, and nothing is recorded
    /// twice.
    #[test]
    fn the_artifact_index_is_read_once_and_nothing_is_recorded_twice() {
        let dir = tmp();
        let scan = Uuid::new_v4();
        let first = FileStore::open(&dir).unwrap();
        first.put_artifact(scan, "run-log", "t", b"one").unwrap();
        first.put_artifact(scan, "run-log", "t", b"two").unwrap();
        // Opened on the same directory: it reads the index when it first needs it.
        let second = FileStore::open(&dir).unwrap();
        second.put_artifact(scan, "run-log", "t", b"one").unwrap();
        second.put_artifact(scan, "diff", "t", b"one").unwrap();
        first.put_artifact(scan, "diff", "t", b"one").unwrap();
        first.put_artifact(scan, "run-log", "t", b"three").unwrap();
        second.put_artifact(scan, "run-log", "t", b"three").unwrap();
        let records: Vec<(String, String)> = first.artifacts(scan).unwrap().into_iter().map(|a| (a.kind, a.id)).collect();
        assert_eq!(records.len(), 4, "{records:?}");
        assert_eq!(records.iter().collect::<std::collections::BTreeSet<_>>().len(), 4, "no record twice: {records:?}");
        // What a store read of the index it does not read again: with a
        // line it read made unreadable, a put goes by what it recorded.
        let path = dir.join("scans").join(scan.to_string()).join("artifacts.jsonl");
        let text = fs::read_to_string(&path).unwrap();
        let end = text.find('\n').unwrap();
        fs::write(&path, format!("{}{}", "#".repeat(end), &text[end..])).unwrap();
        first.put_artifact(scan, "run-log", "t", b"four").unwrap();
        first.put_artifact(scan, "run-log", "t", b"one").unwrap();
        let now = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{}{}", &text[..end], &now[end..])).unwrap();
        assert_eq!(first.artifacts(scan).unwrap().len(), 5);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn persists_across_reopen_and_isolates_scans() {
        let dir = tmp();
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        {
            let store = FileStore::open(&dir).unwrap();
            let mut r = run();
            r.id = a;
            store.put_scan_run(r.clone()).unwrap();
            r.status = ScanStatus::Completed;
            store.put_scan_run(r).unwrap();
            store.put_inventory(a, SourceInventory { sources: vec![PathBuf::from("a.c")], ..Default::default() }).unwrap();
            store.put_candidate(a, candidate("one")).unwrap();
            store.put_candidate(a, candidate("two")).unwrap();
            store.put_candidate(b, candidate("other")).unwrap();
            let key = ProjectKey { name: "p".into(), content_hash: "abc123".into() };
            let mut prof = BuildProfile::empty(key);
            prof.validated = true;
            store.put_build_profile(prof).unwrap();
        }
        let store = FileStore::open(&dir).unwrap();
        assert_eq!(store.scan_run(a).unwrap().unwrap().status, ScanStatus::Completed);
        assert_eq!(store.scan_runs().unwrap().len(), 1, "run.json is upserted, not appended");
        assert_eq!(store.inventory(a).unwrap().unwrap().sources.len(), 1);
        assert!(store.inventory(b).unwrap().is_none());
        let titles: Vec<_> = store.candidates(a).unwrap().into_iter().map(|c| c.title).collect();
        assert_eq!(titles, vec!["one", "two"]);
        store.replace_candidates(a, vec![candidate("only")]).unwrap();
        assert_eq!(store.candidates(a).unwrap().len(), 1);
        assert_eq!(store.candidates(b).unwrap().len(), 1);
        assert_eq!(store.candidates(Uuid::new_v4()).unwrap().len(), 0);
        let key = ProjectKey { name: "p".into(), content_hash: "abc123".into() };
        assert!(store.build_profile(&key).unwrap().unwrap().validated);
        let other_name = ProjectKey { name: "q".into(), content_hash: "abc123".into() };
        assert!(store.build_profile(&other_name).unwrap().is_none(), "same hash, different name: not a hit");
        assert_eq!(store.build_profiles().unwrap().len(), 1);
        // An exported compile database beside the profiles is not a profile.
        fs::write(dir.join("profiles").join("abc123.compile_commands.json"), br#"[{"directory":"/work","command":"cc","file":"a.c"}]"#).unwrap();
        assert_eq!(store.build_profiles().unwrap().len(), 1);
        assert_eq!(fs::read_to_string(dir.join(".gitignore")).unwrap().trim_end().lines().last(), Some("*"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn all_collections_round_trip() {
        let dir = tmp();
        let store = FileStore::open(&dir).unwrap();
        let s = Uuid::new_v4();
        let unit = AnalysisUnit {
            id: Uuid::new_v4(),
            location: CodeLocation { file: PathBuf::from("a.c"), line_start: 1, line_end: 9 },
            summary: "parses".into(),
            untrusted_inputs: vec!["buf".into()],
            fixed_size_buffers: vec![],
            nullable: vec![],
            calls: vec![],
            lifespan_notes: vec![],
            file_hash: "fh1".into(),
            invariants: vec![],
            conventions: vec![],
            functions: vec![],
            discrepancies: vec![],
            model: "m".into(),
            created_at: now(),
        };
        store.put_unit(s, unit.clone()).unwrap();
        store.cache_unit(&unit).unwrap();
        assert_eq!(store.cached_unit("fh1").unwrap().unwrap().summary, "parses");
        assert!(store.cached_unit("nope").unwrap().is_none());
        store.put_edge(s, RelationshipEdge { id: Uuid::new_v4(), from: unit.id, to: unit.id, kind: "call".into(), rationale: String::new(), source: ngnomes_core::domain::EdgeSource::Static }).unwrap();
        store.put_reproducer(s, Reproducer::new(Uuid::new_v4())).unwrap();
        let a = store.put_artifact(s, "run-log", "test", b"ASan says hi").unwrap();
        assert_eq!(store.artifact_bytes(s, &a.id).unwrap().unwrap(), b"ASan says hi");
        assert!(dir.join(&a.path).exists());
        store.put_artifact(s, "run-log", "test", b"ASan says hi").unwrap();
        assert_eq!(store.artifacts(s).unwrap().len(), 1);
        assert!(store.artifact_bytes(s, "../../etc/passwd").unwrap().is_none());
        store.put_cluster(s, DefectCluster { id: Uuid::new_v4(), members: vec![], representative: Uuid::new_v4(), rationale: "r".into(), shared_callee: None, shared_object: None, created_at: now() }).unwrap();
        assert_eq!(store.clusters(s).unwrap().len(), 1);
        store.put_patch(s, Patch::new(Uuid::new_v4())).unwrap();
        let sem = ProjectSemantics { tree_hash: "th1".into(), style: vec!["4 spaces".into()], ..Default::default() };
        store.put_semantics(s, sem.clone()).unwrap();
        store.cache_semantics(&sem).unwrap();
        assert_eq!(store.semantics(s).unwrap().unwrap().style, vec!["4 spaces"]);
        assert!(store.cached_semantics("th1").unwrap().is_some() && store.cached_semantics("x").unwrap().is_none());
        let tests = ngnomes_core::domain::TestConventions { tree_hash: "th1".into(), suites: vec![ngnomes_core::domain::TestSuite { name: "runtests".into(), ..Default::default() }], ..Default::default() };
        store.put_test_conventions(s, tests.clone()).unwrap();
        store.cache_test_conventions(&tests).unwrap();
        assert_eq!(store.test_conventions(s).unwrap().unwrap().suites[0].name, "runtests");
        assert!(store.cached_test_conventions("th1").unwrap().is_some() && store.cached_test_conventions("x").unwrap().is_none());
        let mut rep = DisclosureReport::new(Uuid::new_v4(), true);
        rep.impact = "m".into();
        store.put_report(s, rep).unwrap();
        assert_eq!(store.units(s).unwrap()[0].summary, "parses");
        assert_eq!(store.edges(s).unwrap().len(), 1);
        assert_eq!(store.reproducers(s).unwrap().len(), 1);
        assert_eq!(store.patches(s).unwrap().len(), 1);
        assert_eq!(store.reports(s).unwrap()[0].impact, "m");
        // Clearing Layer 2's output keeps the caches and the later layers' records.
        store.clear_context(s).unwrap();
        assert!(store.units(s).unwrap().is_empty() && store.edges(s).unwrap().is_empty());
        assert!(store.cached_unit("fh1").unwrap().is_some());
        assert_eq!(store.reproducers(s).unwrap().len(), 1);
        store.clear_context(s).unwrap();
        fs::remove_dir_all(&dir).ok();
    }

    /// The typedef names are stored whole and read back; none recorded is
    /// told from none declared, in both backends, and clearing the context
    /// takes them with the other facts.
    #[test]
    fn typedef_names_round_trip_and_go_with_the_context() {
        use ngnomes_core::domain::TypedefRecord;
        let dir = tmp();
        let file = FileStore::open(&dir).unwrap();
        let memory = crate::MemoryStore::new();
        let records = vec![
            TypedefRecord { name: "link_t".into(), target: "struct link".into(), file: PathBuf::from("include/link.h"), line: 3 },
            TypedefRecord { name: "cb_t".into(), target: "int (*)(void *)".into(), file: PathBuf::from("include/link.h"), line: 4 },
        ];
        for store in [&file as &dyn Store, &memory] {
            let (s, empty) = (Uuid::new_v4(), Uuid::new_v4());
            assert_eq!(store.typedefs(s).unwrap(), None, "facts made before they were recorded");
            store.put_typedefs(s, records.clone()).unwrap();
            store.put_typedefs(empty, vec![]).unwrap();
            assert_eq!(store.typedefs(s).unwrap(), Some(records.clone()));
            assert_eq!(store.typedefs(empty).unwrap(), Some(vec![]), "a tree that declares none");
            // Replaced as a whole.
            store.put_typedefs(s, records[1..].to_vec()).unwrap();
            assert_eq!(store.typedefs(s).unwrap(), Some(records[1..].to_vec()));
            store.clear_context(s).unwrap();
            assert_eq!(store.typedefs(s).unwrap(), None);
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_follower_reads_only_what_was_appended() {
        use ngnomes_core::events::{Event, ScanEvent};
        let dir = std::env::temp_dir().join(format!("ngnomes-follow-{}", Uuid::new_v4()));
        let store = FileStore::open(&dir).unwrap();
        let s = Uuid::new_v4();
        let ev = |seq| ScanEvent { seq, ts_ms: 0, scan: s, layer: "l".into(), agent: None, cluster: None, event: Event::Note { text: format!("n{seq}") } };
        assert_eq!(store.events_after(s, 0).unwrap().1, 0, "no stream yet");
        store.append_event(s, &ev(1)).unwrap();
        store.append_event(s, &ev(2)).unwrap();
        let (first, cursor) = store.events_after(s, 0).unwrap();
        assert_eq!(first.len(), 2);
        assert!(store.events_after(s, cursor).unwrap().0.is_empty());
        // A line still being written waits for its newline.
        let path = dir.join("scans").join(s.to_string()).join("events.jsonl");
        let whole = serde_json::to_string(&ev(3)).unwrap();
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        f.write_all(&whole.as_bytes()[..10]).unwrap();
        let (none, same) = store.events_after(s, cursor).unwrap();
        assert!(none.is_empty() && same == cursor);
        f.write_all(&whole.as_bytes()[10..]).unwrap();
        f.write_all(b"\n").unwrap();
        let (third, next) = store.events_after(s, cursor).unwrap();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].seq, 3);
        assert_eq!(store.events(s).unwrap().len(), 3);
        // A replaced, shorter file is read from its start.
        std::fs::write(&path, format!("{whole}\n")).unwrap();
        assert_eq!(store.events_after(s, next).unwrap().0.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

}
