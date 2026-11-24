//! Portable renderings of the commands a reproducer ran. Inside the
//! container the agent compiles with `$NGNOMES_CFLAGS`/`$NGNOMES_LDFLAGS`
//! (sanitizer, coverage and the coverage-flushing shim) under the harness's
//! workdir; a maintainer reading the advisory needs the same commands with
//! the flags spelled out, coverage dropped, and paths relative to the
//! project root.

use crate::sanitize::Variant;

/// Where the sandbox mounts the project.
pub const CONTAINER_WORKDIR: &str = "/work";

/// The compiler flags behind a reproducer's `sanitizer` name, without coverage.
pub fn flags_for(sanitizer: &str) -> String {
    Variant::from_name(sanitizer).unwrap_or(Variant::AddressUndefined).flags(false)
}

/// One shell command made portable: harness `echo`/coverage statements
/// dropped, the flag variables expanded, container paths made relative.
pub fn command(cmd: &str, flags: &str) -> String {
    let link: Vec<&str> = flags.split_whitespace().filter(|f| f.starts_with("-fsanitize=")).collect();
    let link = link.join(" ");
    let kept: Vec<String> = statements(cmd).into_iter().filter(|s| !(s.starts_with("echo ") || s.contains("__gcov"))).collect();
    let out = kept
        .join("; ")
        .replace("${NGNOMES_CFLAGS}", flags)
        .replace("$NGNOMES_CFLAGS", flags)
        .replace("${NGNOMES_LDFLAGS}", &link)
        .replace("$NGNOMES_LDFLAGS", &link)
        .replace(&format!("{CONTAINER_WORKDIR}/"), "$PWD/");
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The `Build:` / `Run:` block of a reproducer record, made portable line by line.
pub fn build_and_run(text: &str, flags: &str) -> String {
    text.lines()
        .map(|l| {
            for prefix in ["Build: ", "Run:   ", "build: ", "run: "] {
                if let Some(rest) = l.strip_prefix(prefix) {
                    let c = command(rest, flags);
                    return format!("{prefix}{}", if c.is_empty() { "(nothing to build)" } else { &c });
                }
            }
            l.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A record's `Build:` / `Run:` block made portable. A replay of a
/// campaign's input runs with the allocator options code gives it inside
/// the harness, which a shell outside it does not have: its run spells
/// them out, so the replay fails the same allocations there.
pub fn record_commands(rep: &ngnomes_core::domain::Reproducer, flags: &str) -> String {
    let text = build_and_run(rep.build_and_run.trim(), flags);
    if !rep.found_by_campaign() {
        return text;
    }
    text.lines()
        .map(|l| match l.strip_prefix("Run:   ") {
            Some(run) => format!("Run:   {}", crate::fuzz::portable_replay_run(run)),
            None => l.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Top-level `;`-separated statements, quotes respected.
fn statements(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in cmd.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => {
                quote = None;
                cur.push(c);
            }
            (Some(_), c) => cur.push(c),
            (None, '\'') | (None, '"') => {
                quote = Some(ch);
                cur.push(ch);
            }
            (None, ';') => {
                out.push(std::mem::take(&mut cur));
            }
            (None, c) => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: &str = "-fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1";

    #[test]
    fn harness_variables_and_paths_become_portable() {
        let c = command("cc $NGNOMES_CFLAGS -Iexpat/lib -I/work/.ngnomes/build-asan .ngnomes-repro/repro.c -o .ngnomes-repro/repro /work/.ngnomes/build-asan/libexpat.so -Wl,-rpath,/work/.ngnomes/build-asan $NGNOMES_LDFLAGS", FLAGS);
        assert_eq!(c, "cc -fsanitize=address,undefined -fno-sanitize-recover=undefined -fsanitize-recover=alignment -fno-omit-frame-pointer -g -O1 -Iexpat/lib -I$PWD/.ngnomes/build-asan .ngnomes-repro/repro.c -o .ngnomes-repro/repro $PWD/.ngnomes/build-asan/libexpat.so -Wl,-rpath,$PWD/.ngnomes/build-asan -fsanitize=address,undefined");
        let r = command("echo CFLAGS=$NGNOMES_CFLAGS; echo LDFLAGS=$NGNOMES_LDFLAGS; echo ASAN_OPTIONS=$ASAN_OPTIONS; ASAN_OPTIONS=handle_segv=1:allow_user_segv_handler=0 .ngnomes-repro/repro", FLAGS);
        assert_eq!(r, "ASAN_OPTIONS=handle_segv=1:allow_user_segv_handler=0 .ngnomes-repro/repro");
        let s = command("sed -i 's|^int main(void) {|extern void __gcov_dump(void);\\nint main(void) {|; s|x|y|' .ngnomes-repro/repro.c; cc $NGNOMES_CFLAGS -Iexpat/lib .ngnomes-repro/repro.c -o .ngnomes-repro/repro $NGNOMES_LDFLAGS", FLAGS);
        assert!(s.starts_with("cc -fsanitize=address,undefined"), "{s}");
        assert!(!s.contains("sed"), "coverage patching dropped: {s}");
        assert_eq!(command("", FLAGS), "");
    }

    #[test]
    fn the_block_keeps_its_labels() {
        let b = build_and_run("Build: cc $NGNOMES_CFLAGS a.c -o r $NGNOMES_LDFLAGS\nRun:   ./r\nExecutions: 1", FLAGS);
        assert_eq!(b, format!("Build: cc {FLAGS} a.c -o r -fsanitize=address,undefined\nRun:   ./r\nExecutions: 1"));
        assert_eq!(build_and_run("Build: \nRun:   sh run.sh", FLAGS), "Build: (nothing to build)\nRun:   sh run.sh");
        assert_eq!(flags_for("address+undefined"), FLAGS);
        assert_eq!(flags_for("thread"), "-fsanitize=thread -fno-omit-frame-pointer -g -O1");
    }

    /// A replay of a campaign's input fails the allocations the campaign
    /// failed only with code's options, which the harness gives and a
    /// maintainer's shell does not: its portable run spells them out. A
    /// driver's run is shown as it ran.
    #[test]
    fn a_replay_runs_with_its_allocator_options_spelled_out() {
        use ngnomes_core::domain::{Reproducer, RunRecord};
        let mut rep = Reproducer::new(uuid::Uuid::new_v4());
        rep.build_and_run = "Build: cc $NGNOMES_CFLAGS .ngnomes-repro/fuzz-1c9e04aa.c .ngnomes-repro/ngnomes_replay.c -o .ngnomes-repro/ngnomes_replay-1c9e04aa $NGNOMES_LDFLAGS\nRun:   .ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex\nExecutions: 1".into();
        rep.runs = vec![RunRecord { build_command: "cc".into(), run_command: ".ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex".into(), matched_expected: true, ..Default::default() }];
        assert!(record_commands(&rep, FLAGS).contains("\nRun:   .ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex\n"), "a driver's run as it ran");
        rep.runs[0].campaign = Some(0);
        let b = record_commands(&rep, FLAGS);
        assert!(b.contains("\nRun:   ASAN_OPTIONS=detect_leaks=0:allocator_may_return_null=1:max_allocation_size_mb=256 .ngnomes-repro/ngnomes_replay-1c9e04aa .ngnomes-repro/crash-3f9a1c2b7d10.hex\nExecutions: 1"), "{b}");
        assert!(b.starts_with(&format!("Build: cc {FLAGS} ")), "{b}");
    }
}
