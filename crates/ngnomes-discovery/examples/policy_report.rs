//! What a tree says about what counts as a vulnerability, as the
//! verifier is shown it: the documents taken for the project's security
//! policy and the paragraphs of them that classify.
//!
//!   cargo run -p ngnomes-discovery --example policy_report -- DIR

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: policy_report DIR");
        std::process::exit(2);
    });
    let policy = ngnomes_discovery::policy::load(std::path::Path::new(&dir));
    if policy.is_empty() {
        println!("no security policy found: no document whose name says security, vulnerability, disclosure or threat has a paragraph that classifies");
        return;
    }
    println!("documents: {}\nparagraphs: {} ({} characters)\n{}", policy.files.join(", "), policy.paragraphs.len(), policy.paragraphs.iter().map(|p| p.text.chars().count()).sum::<usize>(), policy.brief());
}
