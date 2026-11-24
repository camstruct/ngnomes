//! tree-sitter plumbing: pick a grammar, parse, walk.

use std::path::Path;

use tree_sitter::{Language, Node, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    C,
    Cpp,
}

/// Grammar by extension. Headers default to C unless clearly C++. A
/// header template (`name.h.in`) is read as the header it becomes.
pub fn lang_for(path: &Path) -> Option<Lang> {
    let ext = ngnomes_core::scope::source_extension(path)?;
    Some(match ext.as_str() {
        "c" | "h" | "inl" => Lang::C,
        "cc" | "cpp" | "cxx" | "c++" | "hh" | "hpp" | "hxx" | "h++" | "ipp" | "tcc" => Lang::Cpp,
        _ => return None,
    })
}

pub fn parse(lang: Lang, source: &[u8]) -> Option<Tree> {
    let mut parser = Parser::new();
    let language: Language = match lang {
        Lang::C => tree_sitter_c::LANGUAGE.into(),
        Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
    };
    parser.set_language(&language).ok()?;
    parser.parse(source, None)
}

/// Depth-first visit of every node under `node` (inclusive), parents
/// before children and children in source order. The callback returns
/// `false` to skip a node's children.
///
/// The nodes still to visit are kept in a list, not on the call stack:
/// a syntax tree nests as deep as its source does (a sum of thousands
/// of terms, a table of thousands of initialisers, a ladder of
/// `else if`), and a thread's stack does not.
pub fn walk<'a>(node: Node<'a>, f: &mut dyn FnMut(Node<'a>) -> bool) {
    let mut pending = vec![node];
    while let Some(n) = pending.pop() {
        if !f(n) {
            continue;
        }
        let mut cursor = n.walk();
        let from = pending.len();
        pending.extend(n.children(&mut cursor));
        pending[from..].reverse();
    }
}

pub fn text<'a>(node: Node<'a>, src: &'a [u8]) -> &'a str {
    node.utf8_text(src).unwrap_or("")
}

/// 1-based line numbers.
pub fn lines(node: Node) -> (u32, u32) {
    (node.start_position().row as u32 + 1, node.end_position().row as u32 + 1)
}

/// The identifier at the bottom of a declarator chain
/// (`*(*name)[3]`, `name(...)`, `ns::name`, `~name`).
pub fn declarator_name<'a>(node: Node<'a>, src: &'a [u8]) -> Option<String> {
    let mut cur = node;
    loop {
        match cur.kind() {
            "identifier" | "field_identifier" | "type_identifier" => return Some(text(cur, src).to_string()),
            "qualified_identifier" | "scoped_identifier" => {
                let t = text(cur, src);
                return Some(t.rsplit("::").next().unwrap_or(t).to_string());
            }
            "destructor_name" => return Some(text(cur, src).to_string()),
            "operator_name" => return Some(text(cur, src).to_string()),
            _ => {}
        }
        let next = cur
            .child_by_field_name("declarator")
            .or_else(|| cur.child_by_field_name("name"))
            .or_else(|| {
                // parenthesized_declarator and friends: first named child.
                let mut c = cur.walk();
                let kids: Vec<Node<'a>> = cur.named_children(&mut c).collect();
                kids.into_iter().find(|n| n.kind().ends_with("declarator") || n.kind().ends_with("identifier"))
            })?;
        cur = next;
    }
}

/// `NAME` spelled as a macro: upper-case letters, digits and underscores.
pub fn is_macro_like(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') && s.bytes().any(|b| b.is_ascii_uppercase())
}

/// The name a macro wraps in a call-shaped node: `PREFIX(scanComment)` →
/// `scanComment`. Projects that stamp one source out several times
/// (expat's `xmltok_impl.c`) declare and call functions this way, so the
/// grammar sees a call to `PREFIX` where the code means the inner name.
/// `node` is a `function_declarator` or `call_expression` whose callee is
/// the macro and whose only argument is a bare identifier.
pub fn macro_wrapped_name<'a>(node: Node<'a>, src: &'a [u8]) -> Option<String> {
    let (head, args) = match node.kind() {
        "function_declarator" => (node.child_by_field_name("declarator")?, node.child_by_field_name("parameters")?),
        "call_expression" => (node.child_by_field_name("function")?, node.child_by_field_name("arguments")?),
        _ => return None,
    };
    if head.kind() != "identifier" || !is_macro_like(text(head, src)) {
        return None;
    }
    let mut c = args.walk();
    let kids: Vec<Node<'a>> = args.named_children(&mut c).collect();
    if kids.len() != 1 {
        return None;
    }
    let inner = kids[0];
    let name = match inner.kind() {
        "identifier" | "type_identifier" => text(inner, src),
        "parameter_declaration" if inner.child_by_field_name("declarator").is_none() => inner.child_by_field_name("type").map(|t| text(t, src))?,
        _ => return None,
    };
    let ok = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !is_macro_like(name);
    ok.then(|| name.to_string())
}

/// The name a function declarator declares, seeing through a macro
/// wrapper around the name.
pub fn declared_name<'a>(fd: Node<'a>, src: &'a [u8]) -> Option<String> {
    let inner = fd.child_by_field_name("declarator")?;
    if inner.kind() == "function_declarator" {
        if let Some(n) = macro_wrapped_name(inner, src) {
            return Some(n);
        }
    }
    declarator_name(inner, src)
}

/// The innermost `function_declarator` in a declarator chain, if any.
pub fn function_declarator<'a>(node: Node<'a>) -> Option<Node<'a>> {
    let mut found = None;
    walk(node, &mut |n| {
        if n.kind() == "function_declarator" && found.is_none() {
            found = Some(n);
        }
        true
    });
    found
}

/// The text of a macro's replacement without its string and character
/// literals and its comments: what is left is code.
pub fn code_of(replacement: &str) -> String {
    let mut out = String::with_capacity(replacement.len());
    let mut chars = replacement.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' | '\'' => {
                while let Some(d) = chars.next() {
                    if d == '\\' {
                        chars.next();
                    } else if d == c {
                        break;
                    }
                }
                out.push(' ');
            }
            '/' if chars.peek() == Some(&'*') => {
                let mut last = ' ';
                for d in chars.by_ref() {
                    if last == '*' && d == '/' {
                        break;
                    }
                    last = d;
                }
                out.push(' ');
            }
            '/' if chars.peek() == Some(&'/') => break,
            _ => out.push(c),
        }
    }
    out
}

/// Strip qualifiers and decoration from a type-ish string: `const struct
/// foo *` → `foo`.
pub fn base_type(t: &str) -> String {
    t.split(['*', '&', '[', '('])
        .next()
        .unwrap_or("")
        .split_whitespace()
        .rfind(|w| !matches!(*w, "const" | "volatile" | "struct" | "union" | "enum" | "class" | "static" | "register" | "restrict" | "__restrict" | "unsigned" | "signed"))
        .unwrap_or("")
        .trim_end_matches(';')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_detection_and_base_types() {
        assert_eq!(lang_for(Path::new("a.c")), Some(Lang::C));
        assert_eq!(lang_for(Path::new("a.hpp")), Some(Lang::Cpp));
        assert_eq!(lang_for(Path::new("Makefile")), None);
        assert_eq!((lang_for(Path::new("include/api.h.in")), lang_for(Path::new("Makefile.in"))), (Some(Lang::C), None));
        assert_eq!(base_type("const struct pkt *"), "pkt");
        assert_eq!(base_type("pkt_t"), "pkt_t");
        assert_eq!(base_type("unsigned char *"), "char");
        assert_eq!(base_type("std::string &"), "std::string");
    }

    /// A tree nested thousands of levels deep is walked on a small
    /// stack, in the order a recursive walk would take.
    #[test]
    fn a_deeply_nested_tree_is_walked_without_recursion() {
        let terms = 20_000;
        let src = format!("int f(void) {{ return {}1; }}\nint g(void) {{ return 2; }}", "1 + ".repeat(terms));
        let facts = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let tree = parse(Lang::C, src.as_bytes()).unwrap();
                let (mut numbers, mut order) = (0usize, Vec::new());
                walk(tree.root_node(), &mut |n| {
                    match n.kind() {
                        "number_literal" => numbers += 1,
                        "function_definition" => order.push(lines(n).0),
                        _ => {}
                    }
                    true
                });
                // The whole extraction of such a file, too.
                let facts = crate::extract::extract_texts(&[(std::path::PathBuf::from("a.c"), src.into_bytes())]);
                (numbers, order, facts.functions.len())
            })
            .unwrap()
            .join()
            .expect("no stack overflow");
        assert_eq!(facts, (terms + 2, vec![1, 2], 2));
        // Children a callback declines are skipped; their siblings are not.
        let src = b"int f(void) { return 1; } int g(void) { return 2; }";
        let tree = parse(Lang::C, src).unwrap();
        let (mut seen, mut functions) = (Vec::new(), 0);
        walk(tree.root_node(), &mut |n| {
            if n.kind() == "number_literal" {
                seen.push(text(n, src).to_string());
            }
            if n.kind() == "function_definition" {
                functions += 1;
            }
            // The first function's body is declined.
            !(n.kind() == "function_definition" && functions == 1)
        });
        assert_eq!((seen, functions), (vec!["2".to_string()], 2));
    }

    #[test]
    fn parses_c_and_cpp() {
        assert!(parse(Lang::C, b"int main(void) { return 0; }").is_some());
        assert!(parse(Lang::Cpp, b"class A { public: int f() { return 1; } };").is_some());
    }
}
