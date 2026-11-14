//! The vulnerability-context corpus: confirmed points, by family, as
//! few-shot calibration for later generator calls (same scan via the lab,
//! later scans via a file under the data dir).

use std::collections::BTreeMap;
use std::io::Write;

use ngnomes_core::domain::{CweFamily, Verdict, VulnerabilityCandidate};
use ngnomes_core::error::Result;
use ngnomes_orchestrator::LayerContext;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Example {
    pub family: CweFamily,
    pub title: String,
    pub landmarks: String,
    pub description: String,
}

#[derive(Debug, Default)]
pub struct Corpus {
    by_family: BTreeMap<CweFamily, Vec<Example>>,
}

impl Corpus {
    pub fn examples(&self, family: Option<CweFamily>, n: usize) -> String {
        let mut out = String::new();
        let families: Vec<CweFamily> = match family {
            Some(f) => vec![f],
            None => self.by_family.keys().copied().collect(),
        };
        for f in families {
            for e in self.by_family.get(&f).into_iter().flatten().take(n) {
                out.push_str(&format!("- [{}] {}: {} — {}\n", e.family.as_str(), e.title, e.landmarks, e.description.chars().take(240).collect::<String>()));
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.by_family.values().map(Vec::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Where a project's confirmed points are kept. Examples calibrate the
/// hunters of the project they were confirmed in and of no other: a data
/// directory that several projects share keeps one corpus per project.
fn corpus_dir(ctx: &LayerContext) -> std::path::PathBuf {
    let dir = ctx.config.data_dir_for(&ctx.scope.root).join("cache").join("corpus");
    match (&ctx.config.data_dir, ctx.scope.root.file_name()) {
        (Some(_), Some(project)) => dir.join(project),
        _ => dir,
    }
}

pub fn load(ctx: &LayerContext) -> Result<std::sync::Arc<Corpus>> {
    let mut c = Corpus::default();
    let dir = corpus_dir(ctx);
    for f in CweFamily::ALL {
        let path = dir.join(format!("{}.jsonl", f.as_str()));
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines().rev().take(50) {
                if let Ok(e) = serde_json::from_str::<Example>(line) {
                    c.by_family.entry(*f).or_default().push(e);
                }
            }
        }
    }
    Ok(std::sync::Arc::new(c))
}

/// Publish confirmed points to the lab and append them to the corpus.
pub fn publish(ctx: &LayerContext, points: &[VulnerabilityCandidate]) -> Result<()> {
    let dir = corpus_dir(ctx);
    for p in points.iter().filter(|p| p.verdict() == Some(Verdict::Confirmed)) {
        let e = Example { family: p.family, title: p.title.clone(), landmarks: p.landmarks.clone(), description: p.description.clone() };
        ctx.publish(&format!("discovery:{}", p.family.as_str()), &e)?;
        std::fs::create_dir_all(&dir)?;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("{}.jsonl", p.family.as_str())))?;
        writeln!(f, "{}", serde_json::to_string(&e)?)?;
    }
    Ok(())
}
