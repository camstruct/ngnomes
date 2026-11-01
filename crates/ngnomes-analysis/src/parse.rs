//! tree-sitter plumbing: pick a grammar, parse, walk.

use std::path::Path;

use tree_sitter::{Language, Node, Parser, Tree};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    C,
    Cpp,
}

/// Grammar by extension. Headers default to C unless clearly C++.
pub fn lang_for(path: &Path) -> Option<Lang> {
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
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

/// Depth-first visit of every node under `node` (inclusive). The callback
/// returns `false` to skip a node's children.
pub fn walk<'a>(node: Node<'a>, f: &mut dyn FnMut(Node<'a>) -> bool) {
    if !f(node) {
        return;
    }
    let mut cursor = node.walk();
    let children: Vec<Node<'a>> = node.children(&mut cursor).collect();
    for c in children {
        walk(c, f);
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
        assert_eq!(base_type("const struct pkt *"), "pkt");
        assert_eq!(base_type("pkt_t"), "pkt_t");
        assert_eq!(base_type("unsigned char *"), "char");
        assert_eq!(base_type("std::string &"), "std::string");
    }

    #[test]
    fn parses_c_and_cpp() {
        assert!(parse(Lang::C, b"int main(void) { return 0; }").is_some());
        assert!(parse(Lang::Cpp, b"class A { public: int f() { return 1; } };").is_some());
    }
}
