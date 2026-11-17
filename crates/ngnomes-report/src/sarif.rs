//! SARIF 2.1.0 export: one result per report, Layer 3 location, class,
//! evidence level and severity in properties.

use ngnomes_core::domain::DisclosureReport;
use serde_json::{json, Value};

pub fn document(reports: &[DisclosureReport]) -> Value {
    let results: Vec<Value> = reports
        .iter()
        .map(|r| {
            json!({
                "ruleId": r.cwes.first().cloned().unwrap_or_else(|| "CWE-unknown".into()),
                "level": match crate::severity::label(r.severity) { "HIGH" | "CRITICAL" => "error", "MEDIUM" => "warning", _ => "note" },
                "message": { "text": format!("{} [{}]", r.title, crate::severity::evidence_label(r.evidence_level)) },
                "locations": [{ "physicalLocation": { "artifactLocation": { "uri": r.file }, "region": { "startLine": 1 } }, "logicalLocations": [{ "name": r.function, "kind": "function" }] }],
                "properties": { "identifier": r.identifier, "class": r.class.map(crate::severity::class_label), "severity": crate::severity::label(r.severity), "evidence_level": format!("{:?}", r.evidence_level), "reproducer": r.reproducer.map(|u| u.to_string()), "patch": r.patch.map(|u| u.to_string()), "directory": r.directory, "coordinated_disclosure": r.coordinated_disclosure }
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": { "name": "nGnomes", "version": env!("CARGO_PKG_VERSION"), "informationUri": "https://github.com/camstruct/ngnomes" } },
            "results": results
        }]
    })
}
