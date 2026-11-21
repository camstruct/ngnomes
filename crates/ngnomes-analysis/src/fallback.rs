//! Macro-tolerant fallback extraction.
//!
//! Real C uses `ZEXPORT`-style decoration, K&R definitions and macros
//! that defeat tree-sitter's error recovery (zlib's `inflate.c` loses every
//! function after a mis-parsed block). This scanner finds function
//! definitions and header prototypes by brace matching and token shape, and
//! fills in whatever the grammar missed. Facts from here carry no touches
//! and no parameter types; they do carry names, spans, body hashes and
//! callee names, which is what reachability and scheduling need.

use std::collections::HashSet;

/// A definition found by the scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedDef {
    pub name: String,
    pub line_start: u32,
    pub line_end: u32,
    pub is_static: bool,
    pub signature: String,
    pub params: Vec<String>,
    pub body: String,
}

const KEYWORDS: &[&str] = &["if", "while", "for", "switch", "return", "sizeof", "case", "else", "do", "goto", "defined", "__attribute__", "typeof", "_Static_assert", "alignof", "catch"];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}
fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Strip comments and string/char literals (replaced by spaces, newlines
/// kept) so brace matching and token scans are not fooled.
pub fn blank_noise(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'/' && i + 1 < b.len() && b[i + 1] == b'*' {
            out.extend_from_slice(b"  ");
            i += 2;
            while i < b.len() && !(b[i] == b'*' && i + 1 < b.len() && b[i + 1] == b'/') {
                out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                i += 1;
            }
            if i < b.len() {
                out.extend_from_slice(b"  ");
                i += 2;
            }
        } else if c == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            while i < b.len() && b[i] != b'\n' {
                out.push(b' ');
                i += 1;
            }
        } else if c == b'"' || c == b'\'' {
            let q = c;
            out.push(b' ');
            i += 1;
            while i < b.len() && b[i] != q {
                if b[i] == b'\\' {
                    out.push(b' ');
                    i += 1;
                }
                if i < b.len() {
                    out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
            }
            out.push(b' ');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Find the matching `}` for the `{` at `open`, over blanked text.
fn match_brace(text: &[u8], open: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (i, &c) in text.iter().enumerate().skip(open) {
        match c {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn line_of(text: &str, byte: usize) -> u32 {
    text[..byte.min(text.len())].bytes().filter(|&b| b == b'\n').count() as u32 + 1
}

/// Callee names in a body: `ident(` not preceded by `.`/`->`-free access
/// (method calls still count) and not a keyword or a definition.
pub fn callees(body: &str) -> Vec<String> {
    let b = body.as_bytes();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut i = 0;
    while i < b.len() {
        if is_ident_start(b[i]) && (i == 0 || !is_ident(b[i - 1])) {
            let start = i;
            while i < b.len() && is_ident(b[i]) {
                i += 1;
            }
            let name = &body[start..i];
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' && !KEYWORDS.contains(&name) && !name.chars().all(|c| c.is_ascii_uppercase() || c == b'_' as char || c.is_ascii_digit()) && seen.insert(name.to_string()) {
                out.push(name.to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Whether a line, its comments and literals blanked, begins a
/// declaration of `name` the way `scan_definitions` finds one: a word at
/// the start of the line that opens no statement, `name` the last word
/// before the first parenthesis, nothing assigned before it, and no `;`
/// that ends the line as a statement.
pub fn opens_definition_of(line: &str, name: &str) -> bool {
    let line = line.trim_end();
    let first = line.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
    if !line.bytes().next().is_some_and(is_ident_start) || first == "typedef" || KEYWORDS.contains(&first) || line.ends_with(';') {
        return false;
    }
    let Some(paren) = line.find('(') else { return false };
    let head = &line[..paren];
    !head.contains('=') && head.trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next() == Some(name)
}

/// Scan for top-level function definitions (ANSI and K&R).
pub fn scan_definitions(src: &str) -> Vec<ScannedDef> {
    let text = blank_noise(src);
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    // Walk statements at column 0: a line starting with an identifier.
    while pos < b.len() {
        let line_end = text[pos..].find('\n').map(|n| pos + n).unwrap_or(b.len());
        let line = &text[pos..line_end];
        let first = line.bytes().next().unwrap_or(b'\n');
        if !is_ident_start(first) || line.starts_with("typedef") || line.starts_with("struct ") && !line.contains('(') || line.starts_with("return") {
            pos = line_end + 1;
            continue;
        }
        // Find `name(` on this line: the last identifier before the first '('.
        let Some(paren) = line.find('(') else { pos = line_end + 1; continue };
        let head = &line[..paren];
        let name = head.trim_end().rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("").to_string();
        if name.is_empty() || KEYWORDS.contains(&name.as_str()) || head.contains('=') {
            pos = line_end + 1;
            continue;
        }
        // The parameter list closes somewhere ahead; then either `{`
        // (ANSI) or K&R declarations ending with `;` and then `{`.
        let abs_paren = pos + paren;
        let mut depth = 0i32;
        let mut close = None;
        for (k, &c) in b.iter().enumerate().skip(abs_paren) {
            match c {
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(k);
                        break;
                    }
                }
                b';' | b'{' | b'}' if depth == 0 => break,
                _ => {}
            }
        }
        let Some(close) = close else { pos = line_end + 1; continue };
        // After ')': skip whitespace and K&R parameter declarations.
        let mut k = close + 1;
        let mut saw_semicolon_decl = false;
        loop {
            while k < b.len() && (b[k] as char).is_ascii_whitespace() {
                k += 1;
            }
            if k >= b.len() {
                break;
            }
            match b[k] {
                b'{' => break,
                b';' => {
                    // `int f(void);` — a prototype, not a definition.
                    k = usize::MAX;
                    break;
                }
                b'=' | b',' | b'(' | b')' | b'[' => {
                    k = usize::MAX;
                    break;
                }
                _ => {
                    // K&R declarations: consume up to ';' at depth 0.
                    let Some(semi) = text[k..].find(';') else { k = usize::MAX; break };
                    let decl = &text[k..k + semi];
                    if decl.contains('{') || decl.contains('}') || decl.contains('(') && !decl.contains('*') {
                        k = usize::MAX;
                        break;
                    }
                    saw_semicolon_decl = true;
                    k += semi + 1;
                }
            }
        }
        if k == usize::MAX || k >= b.len() {
            pos = line_end + 1;
            continue;
        }
        let Some(end) = match_brace(b, k) else { pos = line_end + 1; continue };
        let signature = text[pos..close + 1].split_whitespace().collect::<Vec<_>>().join(" ");
        // A project's own word for `static` is applied later, from its `#define`s.
        let is_static = head.split_whitespace().any(|w| w == "static");
        let params_text = &text[abs_paren + 1..close];
        let params: Vec<String> = params_text.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty() && p != "void").collect();
        let _ = saw_semicolon_decl;
        out.push(ScannedDef {
            name,
            line_start: line_of(&text, pos),
            line_end: line_of(&text, end),
            is_static,
            signature,
            params,
            body: src[k..=end.min(src.len() - 1)].to_string(),
        });
        pos = end + 1;
    }
    out
}

/// Prototype names in a header, tolerant of `OF((...))`, `ZEXTERN`, and
/// other decoration: a statement that ends with `;`, contains `name(` and
/// no `=` or `{`.
pub fn scan_prototypes(src: &str) -> Vec<String> {
    let text = blank_noise(src);
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for stmt in text.split(';') {
        // Drop preprocessor lines first: a `#define` often shares the
        // "statement" with the prototype that follows it.
        let s: String = stmt.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join(" ");
        let s = s.trim();
        if s.is_empty() || s.contains('{') || s.contains('=') || s.starts_with("typedef") {
            continue;
        }
        let Some(paren) = s.find('(') else { continue };
        let head = s[..paren].trim_end();
        // `name WRAP((args))`: a macro that wraps the parameter list for
        // pre-ANSI compilers, whatever the project calls it. It is known
        // by its shape (a macro-style word followed by a doubled
        // parenthesis); the identifier before it is the function.
        let mut words: Vec<&str> = head.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).filter(|w| !w.is_empty()).collect();
        let doubled = s[paren + 1..].trim_start().starts_with('(');
        if doubled && words.len() > 1 && words.first().map(|w| !w.chars().any(|c| c.is_ascii_lowercase())).unwrap_or(false) {
            words.remove(0);
        }
        let Some(name) = words.first() else { continue };
        // A macro where the name should be: the prototype is written
        // through it, and the name is found by the shape of what follows.
        let name = if !doubled && crate::parse::is_macro_like(name) {
            match through_macro(s, paren) {
                Some(inner) => inner,
                None => continue,
            }
        } else {
            name
        };
        if KEYWORDS.contains(&name) || name.chars().all(|c| c.is_ascii_uppercase() || c == '_') || name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(true) {
            continue;
        }
        if seen.insert(name.to_string()) {
            out.push(name.to_string());
        }
    }
    out
}

/// The function a prototype written through a macro declares, by its
/// shape, whatever a project calls the macro. `open` is the macro's
/// opening parenthesis. Two shapes:
///
/// - `MACRO(type) name(params)`: the macro wraps the return type (an
///   export or calling-convention marker), and the declaration goes on
///   after its closing parenthesis;
/// - `MACRO(…, name, (params), …)`: the macro takes the name and the
///   parameter list as arguments, the list in parentheses of its own.
fn through_macro(s: &str, open: usize) -> Option<&str> {
    let ident = |w: &str| !w.is_empty() && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') && !w.chars().next().unwrap().is_ascii_digit() && !crate::parse::is_macro_like(w) && !KEYWORDS.contains(&w);
    // The macro's own group, and where its arguments are split.
    let (mut depth, mut close, mut commas) = (0usize, None, vec![open]);
    for (i, c) in s[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            ',' if depth == 1 => commas.push(open + i),
            _ => {}
        }
    }
    let close = close?;
    // What follows the group: `name(`, with nothing but a type's words and stars before the name.
    let rest = &s[close + 1..];
    if let Some(next) = rest.find('(') {
        let before = rest[..next].trim();
        if before.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '*' || c.is_whitespace()) {
            if let Some(name) = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).find(|w| !w.is_empty()).filter(|w| ident(w)) {
                return Some(name);
            }
        }
    }
    // Among the macro's arguments: a name directly before a parenthesised list.
    commas.push(close);
    let args: Vec<&str> = commas.windows(2).map(|w| s[w[0] + 1..w[1]].trim()).collect();
    args.windows(2).find(|w| w[1].starts_with('(') && ident(w[0])).map(|w| w[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZLIB_LIKE: &str = r#"
/* comment with { brace */
#define NEEDBITS(n) do { while (bits < (unsigned)(n)) PULLBYTE(); } while (0)
local int check(strm)
z_streamp strm;
{
    return strm != 0;   /* "}" in a comment */
}

int ZEXPORT inflate(strm, flush)
z_streamp strm;
int flush;
{
    const char *msg = "not a { brace";
    if (!check(strm)) return -1;
    NEEDBITS(16);
    zmemcpy(state->head->extra + len, next, copy);
    return helper(flush) + sizeof(int);
}

static void helper(int x) { if (x) { return; } }
int proto_only(int a);
int ZEXPORT inflateEnd(z_streamp strm) { return check(strm); }
"#;

    #[test]
    fn scans_kr_and_ansi_definitions_through_macros_and_comments() {
        let defs = scan_definitions(ZLIB_LIKE);
        let names: Vec<_> = defs.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, vec!["check", "inflate", "helper", "inflateEnd"], "{names:?}");
        let inflate = defs.iter().find(|d| d.name == "inflate").unwrap();
        assert!(!inflate.is_static);
        assert_eq!(inflate.line_start, 10);
        assert_eq!(inflate.line_end, 19);
        assert!(inflate.body.contains("zmemcpy"));
        assert_eq!(callees(&inflate.body), vec!["check", "zmemcpy", "helper"], "ALL-CAPS macros are not callees");
        assert!(!defs.iter().find(|d| d.name == "check").unwrap().is_static, "the scanner knows `static`; a project's alias for it comes from its #defines");
        assert!(defs.iter().find(|d| d.name == "helper").unwrap().is_static);
    }

    #[test]
    fn scans_prototypes_with_of_macros() {
        let header = r#"
#define OF(args) args
ZEXTERN int ZEXPORT inflate OF((z_streamp strm, int flush));
ZEXTERN int ZEXPORT inflateGetHeader OF((z_streamp strm,
                                        gz_headerp head));
extern const char * zlibVersion(void);
#define ZLIB_VERSION "1.2"
int not_a_proto = foo(1);
typedef int (*cb)(int);
"#;
        assert_eq!(scan_prototypes(header), vec!["inflate", "inflateGetHeader", "zlibVersion"]);
        // The wrapper is known by its shape, not by a project's name for it.
        let other = "extern int tk_open _ANSI_ARGS_((const char *path));\nvoid *my_alloc MYPROTO((unsigned n));\nint plain(int (*cb)(int));\nint lower wrap((int x));\n";
        assert_eq!(scan_prototypes(other), vec!["tk_open", "my_alloc", "plain", "wrap"]);
        // A prototype written through an export macro: the macro wraps the return type, or takes the name and the parameter list.
        let exported = "XAPI(void)\nx_free(x_parser p);\nXAPI(const char *) x_name(void);\nLIB_EXPORT(1, unsigned, lib_version, (void));\nLIB_EXPORT_A(2, void, lib_read, (lib_ptr p, int n), LIB_ALLOCATED);\nSTACK_OF(X) *plain_stack(void);\nDECLARE_THINGS(a, b);\nCHECK(x > 1);\n";
        assert_eq!(scan_prototypes(exported), vec!["x_free", "x_name", "lib_version", "lib_read", "plain_stack"]);
    }

    /// The first line of a declaration of a name, as the scanner finds
    /// one, is told from the lines of a body that use the name.
    #[test]
    fn a_line_that_opens_a_definition_is_told_from_a_call() {
        for line in ["int walk(struct node *n, long d) {", "static char *walk(int d)", "walk(n, d)", "struct s *\twalk (void) {"] {
            assert!(opens_definition_of(line, "walk"), "{line}");
        }
        for line in ["  walk(n->next, d - 1);", "walk(n, d);", "return walk(n, d)", "else walk(x)", "if (walk(n))", "int x = walk(n,", "int walker(int d) {", "typedef int walk(int)"] {
            assert!(!opens_definition_of(line, "walk"), "{line}");
        }
    }

    #[test]
    fn blanking_keeps_line_structure() {
        let s = "a /* x\ny */ b // c\n\"q{\"";
        let t = blank_noise(s);
        assert_eq!(t.lines().count(), 3);
        assert!(!t.contains('{'));
    }
}
