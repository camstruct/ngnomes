//! Nothing in the code knows a project.
//!
//! Word lists, gates, prompt text and thresholds come from the defect
//! classes, never from a project the pipeline was run on or measured
//! against: a tool that was told what one project's defects look like
//! finds those and proves nothing about the next project. The rule is
//! easy to break one harmless-looking word at a time, so this test reads
//! every source file of every crate, outside its tests and comments, for
//! the names and symbol prefixes of the projects in the trials and the
//! benches. Tests, documents and comments may name a project as an
//! example; code and prompts may not.

use std::path::{Path, PathBuf};

/// Projects the pipeline has been run on or benchmarked against, as
/// they would appear in a word list or a prompt.
const PROJECTS: &[&str] = &[
    "curl", "libcurl", "openssl", "libssl", "libcrypto", "libxml", "libxml2", "expat", "libexpat", "zlib", "cjson", "libpng", "wolfssl", "gnutls", "mbedtls", "rustls", "schannel", "nghttp2", "nghttp3", "ngtcp2", "libssh", "libssh2",
    "sqlite", "nginx", "httpd", "samba", "openvpn", "openssh", "libtiff", "freetype", "ffmpeg", "glibc", "busybox",
    "krb5", "sssd", "wireshark", "libxi", "libavcodec", "libavformat", "capstone",
];
/// The way their symbols start.
const PREFIXES: &[&str] = &["Curl_", "curlx_", "CURLOPT_", "CURLE_", "xmlParse", "xmlSchema", "xmlXPath", "XML_Parse", "XML_Set", "cJSON_", "png_", "inflate_", "deflate_", "SSL_CTX_", "EVP_", "X509_", "ASN1_", "BIO_", "OPENSSL_", "krb5_", "gnutls_", "avcodec_", "avformat_", "tvb_get", "proto_tree_", "XIQuery", "XListInput"];
/// The one use that is not a project: the command-line tool of that
/// name, in the lists of network tools a reproducer or a host command
/// may not run.
const ALLOWED: &[(&str, &str)] = &[("crates/ngnomes-repro/src/screen.rs", "curl"), ("crates/ngnomes-sandbox/src/guard.rs", "curl")];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.filter_map(|e| e.ok()) {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().map(|n| n != "tests" && n != "target").unwrap_or(false) {
                sources(&p, out);
            }
        } else if p.extension().map(|x| x == "rs").unwrap_or(false) {
            out.push(p);
        }
    }
}

/// A line of code without its trailing comment.
fn code_of(line: &str) -> &str {
    if line.trim_start().starts_with("//") {
        return "";
    }
    // `://` is an address, not a comment.
    let mut from = 0;
    while let Some(i) = line[from..].find("//") {
        let at = from + i;
        if at > 0 && line.as_bytes()[at - 1] == b':' {
            from = at + 2;
        } else {
            return &line[..at];
        }
    }
    line
}

#[test]
fn no_source_names_a_project() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    sources(&root.join("crates"), &mut files);
    assert!(files.len() > 50, "the crates' sources were not found from {}", root.display());
    let mut found = Vec::new();
    for file in files {
        let rel = file.to_string_lossy().replace('\\', "/");
        let rel = rel.split("/../../").last().unwrap_or(&rel).to_string();
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (n, line) in lines.iter().enumerate() {
            // A file's test module is its last part, by this code base's convention.
            if line.trim_start().starts_with("#[cfg(test)]") && lines.get(n + 1).map(|l| l.trim_start().starts_with("mod ")).unwrap_or(false) {
                break;
            }
            let code = code_of(line);
            let lower = code.to_ascii_lowercase();
            for word in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| PROJECTS.contains(w)) {
                if !ALLOWED.iter().any(|(f, w)| rel.ends_with(f) && *w == word) {
                    found.push(format!("{rel}:{}: `{word}`", n + 1));
                }
            }
            for p in PREFIXES.iter().filter(|p| code.contains(**p)) {
                found.push(format!("{rel}:{}: `{p}…`", n + 1));
            }
        }
    }
    assert!(found.is_empty(), "code or prompt text names a scanned or benchmarked project; state the defect class instead, and keep project names to tests, comments and documents:\n{}", found.join("\n"));
}

#[test]
fn a_comment_is_not_code_and_an_address_is_not_a_comment() {
    assert_eq!(code_of("    let x = 1; // on curl this was 3"), "    let x = 1; ");
    assert_eq!(code_of("// libxml2: 13,671 points"), "");
    assert_eq!(code_of("    let u = \"https://example.org/a\"; // note"), "    let u = \"https://example.org/a\"; ");
}
