//! The arms of selection statements, the calls in them, and the struct
//! members tested on the way from the head of an arm to each call.
//!
//! A dispatch on a value (a `switch`, an `if` / `else if` ladder) often
//! has two arms that end in the same call. When one arm tests a member
//! of a struct on the way to the call and a sibling arm does not, the
//! code checks something on one path to the action that it does not
//! check on the other: the shape of a check of this side's own mode,
//! role or state that a path chosen by someone else skips (CWE-841,
//! CWE-863), and as often a difference the arms mean to have.
//!
//! Model-free and per file. The tree is walked with [`walk`]; what
//! encloses a node is handed down from its parent as a shared list,
//! never found by climbing, so what a call costs is the number of tests
//! and arms around it, not the depth of the tree.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use ngnomes_core::domain::TypeRecord;
use tree_sitter::Node;

use crate::parse::{base_type, declarator_name, declared_name, function_declarator, lines, macro_wrapped_name, text, walk};

/// Links of the enclosing list read for one call: a call is not
/// compared in a selection more tests and arms away than this.
const MAX_ENCLOSING: usize = 512;
/// Nodes of one condition read for the members it tests.
const MAX_CONDITION_NODES: usize = 4096;
/// Characters of a head or a label kept for display.
const MAX_LABEL: usize = 80;

/// A struct member read in a test, or handed to a call: `s->req.sending`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Member {
    /// As written, without white space.
    pub text: String,
    /// The identifier the access starts from, when it starts from one.
    pub root: Option<String>,
    /// The type the function declares that identifier with.
    pub root_type: Option<String>,
    /// The fields the access goes through; the last one is the member.
    pub fields: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TestKind {
    /// The condition of an `if`, a nested `switch`, a `while` or `for`,
    /// a `?:`, or the left side of `&&` / `||`, with the call inside.
    Encloses,
    /// An earlier `if` of the same block whose branch leaves it
    /// (`return`, `goto`, `break`, `continue`, a C library function that
    /// does not return): the call is on the side that goes on.
    Guard,
}

#[derive(Debug, Clone)]
pub struct Test {
    pub line: u32,
    pub kind: TestKind,
    /// The struct members the condition reads, outside the function
    /// position of a call.
    pub members: Vec<Member>,
}

/// A test on the way to a call, and whether the call is where the
/// condition holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OnTheWay {
    pub test: usize,
    pub holds: bool,
}

#[derive(Debug, Clone)]
pub struct Site {
    pub callee: String,
    pub line: u32,
    /// The tests between the head of the arm and the call, innermost
    /// first: indices into [`FunctionArms::tests`].
    pub tests: Vec<OnTheWay>,
    /// Member expressions in the call's arguments.
    pub handed: Vec<Member>,
    /// The call hands over a string with a conversion specification and
    /// arguments after it: a format.
    pub formats: bool,
    /// The calls whose arguments the call is in, between it and the
    /// head of the arm, innermost first (`fail(data, "%s", strerror(e))`:
    /// `strerror` is in `fail`).
    pub within: Vec<String>,
    /// The arguments as written, without white space: two calls with
    /// the same are the same action.
    pub args: String,
}

#[derive(Debug, Clone)]
pub struct Arm {
    pub label: String,
    pub line: u32,
    /// How many of the selection's heads are tested on the way into
    /// the arm: every case is behind the one value switched on, the
    /// third branch of a ladder behind the first three conditions.
    pub heads: usize,
    pub sites: Vec<Site>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SelectionKind {
    Switch,
    /// `if` with an `else`, and every `else if` after it.
    Ladder,
}

#[derive(Debug, Clone)]
pub struct Selection {
    pub kind: SelectionKind,
    pub line: u32,
    /// The value switched on, or the first condition of a ladder.
    pub head: String,
    /// The conditions that choose the arm, in order: the value switched
    /// on, or each condition of a ladder (indices into
    /// [`FunctionArms::tests`]).
    pub heads: Vec<usize>,
    pub arms: Vec<Arm>,
}

/// A function's selections and the tests their sites refer to.
#[derive(Debug, Clone)]
pub struct FunctionArms {
    pub name: String,
    pub line_start: u32,
    pub line_end: u32,
    pub tests: Vec<Test>,
    pub selections: Vec<Selection>,
    /// Members the function assigns, steps (`++`, `--`) or hands on by
    /// address: what it keeps itself, as against state it only reads.
    pub written: Vec<Member>,
}

/// Every function definition of a parsed file, with its selections.
/// Definitions nested in others (a GNU extension) are not read.
pub fn of_file(src: &[u8], root: Node) -> Vec<FunctionArms> {
    let mut out = Vec::new();
    walk(root, &mut |n| {
        if n.kind() == "function_definition" {
            out.extend(function_arms(n, src));
            return false;
        }
        true
    });
    out
}

#[derive(Clone, Copy)]
enum Frame {
    Test(OnTheWay),
    Arm(usize, usize),
    /// The arguments of a call, by its callee's place in the function's list.
    Args(usize),
}

/// One step of what encloses a node, innermost first.
struct Link {
    frame: Frame,
    next: Option<Rc<Link>>,
    /// Arm frames in this list, this one included.
    arms: u32,
}

impl Drop for Link {
    // A list as long as a ladder of `else if` is deep: dropped one link
    // at a time, not by recursion.
    fn drop(&mut self) {
        let mut next = self.next.take();
        while let Some(rc) = next {
            match Rc::try_unwrap(rc) {
                Ok(mut link) => next = link.next.take(),
                Err(_) => break,
            }
        }
    }
}

type Enclosing = Option<Rc<Link>>;

fn push(on: &Enclosing, frame: Frame) -> Enclosing {
    let arms = on.as_ref().map_or(0, |l| l.arms) + u32::from(matches!(frame, Frame::Arm(..)));
    Some(Rc::new(Link { frame, next: on.clone(), arms }))
}

/// Text on one line, cut to `MAX_LABEL` characters.
fn label(s: &str) -> String {
    let one: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > MAX_LABEL {
        format!("{}…", one.chars().take(MAX_LABEL).collect::<String>())
    } else {
        one
    }
}

fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Named children that are not comments.
fn kids<'a>(n: Node<'a>) -> Vec<Node<'a>> {
    let mut c = n.walk();
    n.named_children(&mut c).filter(|k| k.kind() != "comment").collect()
}

/// The C library's functions that do not return: a branch that calls
/// one leaves the block as surely as a `return` does.
const NO_RETURN: &[&str] = &["abort", "exit", "_exit", "_Exit", "quick_exit", "longjmp", "siglongjmp"];

/// Whether a statement leaves the block it is in: a jump, or a block
/// that ends with one.
fn leaves(stmt: Node, src: &[u8]) -> bool {
    let mut cur = stmt;
    // A block's last statement, a few blocks down at most.
    for _ in 0..8 {
        match cur.kind() {
            "return_statement" | "goto_statement" | "break_statement" | "continue_statement" => return true,
            "expression_statement" => {
                let call = kids(cur).into_iter().next().filter(|c| c.kind() == "call_expression");
                let name = call.and_then(|c| c.child_by_field_name("function")).filter(|f| f.kind() == "identifier").map(|f| text(f, src));
                return name.is_some_and(|n| NO_RETURN.contains(&n));
            }
            "compound_statement" => match kids(cur).last() {
                Some(last) => cur = *last,
                None => return false,
            },
            _ => return false,
        }
    }
    false
}

/// An `if` without an `else` whose branch leaves the block.
fn is_guard(n: Node, src: &[u8]) -> bool {
    n.kind() == "if_statement" && n.child_by_field_name("alternative").is_none() && n.child_by_field_name("consequence").is_some_and(|c| leaves(c, src))
}

/// The name a call calls, as the facts record it: an identifier, the
/// name inside a macro wrapper, the member a pointer is called through.
fn callee_name(x: Node, src: &[u8]) -> Option<String> {
    let fun = x.child_by_field_name("function")?;
    let name = match fun.kind() {
        "identifier" => text(fun, src).to_string(),
        "call_expression" => macro_wrapped_name(fun, src).unwrap_or_default(),
        "field_expression" => fun.child_by_field_name("field").map(|f| text(f, src).to_string()).unwrap_or_default(),
        "qualified_identifier" | "scoped_identifier" => text(fun, src).rsplit("::").next().unwrap_or("").to_string(),
        "template_function" => fun.child_by_field_name("name").map(|f| text(f, src).to_string()).unwrap_or_default(),
        _ => String::new(),
    };
    (!name.is_empty()).then_some(name)
}

/// The types of a function's parameters and locals, by name.
fn local_types(fd: Node, body: Node, src: &[u8]) -> HashMap<String, String> {
    let mut env = HashMap::new();
    if let Some(pl) = fd.child_by_field_name("parameters") {
        for p in kids(pl) {
            if p.kind() == "parameter_declaration" || p.kind() == "optional_parameter_declaration" {
                let ty = p.child_by_field_name("type").map(|t| base_type(text(t, src))).unwrap_or_default();
                if let Some(nm) = p.child_by_field_name("declarator").and_then(|d| declarator_name(d, src)) {
                    env.insert(nm, ty);
                }
            }
        }
    }
    walk(body, &mut |d| {
        if d.kind() == "declaration" {
            let ty = d.child_by_field_name("type").map(|t| base_type(text(t, src))).unwrap_or_default();
            let mut c = d.walk();
            for ch in d.children_by_field_name("declarator", &mut c) {
                let target = if ch.kind() == "init_declarator" { ch.child_by_field_name("declarator") } else { Some(ch) };
                let name = target.and_then(|t| if t.kind() == "identifier" { Some(text(t, src).to_string()) } else { declarator_name(t, src) });
                if let Some(nm) = name {
                    env.entry(nm).or_insert_with(|| ty.clone());
                }
            }
        }
        true
    });
    env
}

/// The identifier a member access starts from and the fields it goes
/// through: `a->b.c[i].d` is `a` and `b`, `c`, `d`.
fn chain_of<'a>(x: Node<'a>, src: &'a [u8]) -> Option<(&'a str, Vec<String>)> {
    let mut fields = Vec::new();
    let mut cur = x;
    loop {
        match cur.kind() {
            "field_expression" => {
                fields.push(text(cur.child_by_field_name("field")?, src).to_string());
                cur = cur.child_by_field_name("argument")?;
            }
            "subscript_expression" => cur = cur.child_by_field_name("argument")?,
            "parenthesized_expression" => cur = cur.named_child(0)?,
            "identifier" => {
                fields.reverse();
                return (!fields.is_empty()).then(|| (text(cur, src), fields));
            }
            _ => return None,
        }
    }
}

/// The nodes a member access is made of below `x`, the identifier it
/// starts from included: they are part of it, not reads of their own.
fn mark_below(x: Node, inner: &mut HashSet<usize>) {
    let mut cur = x.child_by_field_name("argument");
    while let Some(n) = cur {
        match n.kind() {
            "field_expression" => {
                inner.insert(n.id());
                cur = n.child_by_field_name("argument");
            }
            "subscript_expression" => cur = n.child_by_field_name("argument"),
            "parenthesized_expression" => cur = n.named_child(0),
            "identifier" => {
                inner.insert(n.id());
                break;
            }
            _ => break,
        }
    }
}

/// The struct members an expression reads, each access once, its
/// longest form only; and, as members without fields, the function's
/// own parameters and locals it reads outside a member access. What a
/// call is called through is no read.
fn members_of(expr: Node, src: &[u8], env: &HashMap<String, String>) -> Vec<Member> {
    let mut out = Vec::new();
    let mut inner: HashSet<usize> = HashSet::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut visited = 0usize;
    walk(expr, &mut |x| {
        visited += 1;
        if visited > MAX_CONDITION_NODES {
            return false;
        }
        match x.kind() {
            "call_expression" => {
                if let Some(f) = x.child_by_field_name("function").filter(|f| f.kind() == "field_expression" || f.kind() == "identifier") {
                    inner.insert(f.id());
                }
            }
            "field_expression" => {
                let part = inner.contains(&x.id());
                mark_below(x, &mut inner);
                if !part {
                    let m = member(x, src, env);
                    if seen.insert(m.text.clone()) {
                        out.push(m);
                    }
                }
            }
            "identifier" if !inner.contains(&x.id()) => {
                let name = text(x, src);
                if env.contains_key(name) && !crate::parse::is_macro_like(name) && seen.insert(name.to_string()) {
                    out.push(Member { text: name.to_string(), root: Some(name.to_string()), root_type: env.get(name).cloned().filter(|t| !t.is_empty()), fields: Vec::new() });
                }
            }
            _ => {}
        }
        true
    });
    out
}

/// The member a field expression reads or writes.
fn member(x: Node, src: &[u8], env: &HashMap<String, String>) -> Member {
    let written = compact(text(x, src));
    match chain_of(x, src) {
        Some((root, fields)) => Member { text: written, root: Some(root.to_string()), root_type: env.get(root).cloned().filter(|t| !t.is_empty()), fields },
        None => Member { text: written, root: None, root_type: None, fields: x.child_by_field_name("field").map(|f| vec![text(f, src).to_string()]).unwrap_or_default() },
    }
}

/// The member or variable an assignment, a step or an address lands on:
/// `p->a[i]` and `(p->a)` are `p->a`.
fn target<'a>(x: Node<'a>) -> Option<Node<'a>> {
    let mut cur = x;
    for _ in 0..16 {
        match cur.kind() {
            "field_expression" | "identifier" => return Some(cur),
            "subscript_expression" => cur = cur.child_by_field_name("argument")?,
            "parenthesized_expression" => cur = kids(cur).into_iter().next()?,
            _ => return None,
        }
    }
    None
}

/// Whether a string holds a conversion specification that takes an
/// argument (`%d`, `%-*.*s`, `%zu`; not `%%`).
fn has_conversion(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i < b.len() && b[i] == b'%' {
            i += 1;
            continue;
        }
        while i < b.len() && b"-+ #0'I123456789*.$".contains(&b[i]) {
            i += 1;
        }
        while i < b.len() && b"hlLqjzt".contains(&b[i]) {
            i += 1;
        }
        if i < b.len() && b"diouxXeEfFgGaAcspnCSm".contains(&b[i]) {
            return true;
        }
    }
    false
}

/// A string argument read as a format: the pieces of a concatenation
/// joined, a macro between them (`"%" PRIu64`) read as the conversion
/// it stands for.
fn format_text(a: Node, src: &[u8]) -> Option<String> {
    match a.kind() {
        "string_literal" => Some(text(a, src).to_string()),
        "concatenated_string" => Some(kids(a).into_iter().map(|p| if p.kind() == "identifier" { "d".to_string() } else { text(p, src).trim_matches('"').to_string() }).collect()),
        _ => None,
    }
}

/// Whether a call hands over a format and arguments after it.
fn passes_format(call: Node, src: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else { return false };
    let args = kids(args);
    args.iter().enumerate().any(|(i, a)| i + 1 < args.len() && format_text(*a, src).is_some_and(|t| has_conversion(&t)))
}

fn function_arms<'a>(n: Node<'a>, src: &'a [u8]) -> Option<FunctionArms> {
    let body = n.child_by_field_name("body")?;
    let fd = function_declarator(n.child_by_field_name("declarator")?)?;
    let name = declared_name(fd, src)?;
    let env = local_types(fd, body, src);
    let (line_start, line_end) = lines(n);

    let mut conditions: Vec<(u32, TestKind, Node<'a>)> = Vec::new();
    let mut selections: Vec<Selection> = Vec::new();
    let mut enclosing: HashMap<usize, Enclosing> = HashMap::new();
    // Arm roots by node: a case, a branch of a ladder.
    let mut arm_of: HashMap<usize, (usize, usize)> = HashMap::new();
    // An `else if` by node: the ladder it continues and the arm it opens.
    let mut ladder_next: HashMap<usize, (usize, usize)> = HashMap::new();
    let mut wrappers: HashSet<usize> = HashSet::new();
    let mut callees: Vec<String> = Vec::new();
    let mut writes: Vec<Node<'a>> = Vec::new();

    walk(body, &mut |x| {
        let mut here = enclosing.remove(&x.id()).unwrap_or_default();
        if let Some(&(s, k)) = arm_of.get(&x.id()) {
            here = push(&here, Frame::Arm(s, k));
        }
        let lands = match x.kind() {
            "assignment_expression" => x.child_by_field_name("left"),
            "update_expression" => x.child_by_field_name("argument"),
            "pointer_expression" if x.child_by_field_name("operator").is_some_and(|o| o.kind() == "&") => x.child_by_field_name("argument"),
            _ => None,
        };
        writes.extend(lands.and_then(target));
        // The arguments of a call are in it.
        let mut args_of: Option<usize> = None;
        if x.kind() == "call_expression" {
            if let Some(f) = x.child_by_field_name("function").filter(|f| f.kind() == "call_expression") {
                wrappers.insert(f.id());
            }
            if let Some(callee) = callee_name(x, src).filter(|_| !wrappers.contains(&x.id())) {
                if here.as_ref().is_some_and(|l| l.arms > 0) {
                    let handed = x.child_by_field_name("arguments").map(|a| members_of(a, src, &env)).unwrap_or_default();
                    let args = x.child_by_field_name("arguments").map(|a| compact(text(a, src))).unwrap_or_default();
                    let formats = passes_format(x, src);
                    let line = lines(x).0;
                    let (mut tests, mut within) = (Vec::new(), Vec::new());
                    let mut cur = here.as_ref();
                    let mut steps = 0;
                    while let Some(link) = cur {
                        if link.arms == 0 || steps >= MAX_ENCLOSING {
                            break;
                        }
                        steps += 1;
                        match link.frame {
                            Frame::Test(t) => tests.push(t),
                            Frame::Args(c) => within.push(callees[c].clone()),
                            Frame::Arm(s, k) => selections[s].arms[k].sites.push(Site { callee: callee.clone(), line, tests: tests.clone(), handed: handed.clone(), formats, within: within.clone(), args: args.clone() }),
                        }
                        cur = link.next.as_ref();
                    }
                }
                callees.push(callee);
                args_of = Some(callees.len() - 1);
            }
        }
        let mut test = |node: Node<'a>, kind: TestKind| -> usize {
            conditions.push((lines(node).0, kind, node));
            conditions.len() - 1
        };
        let children = kids(x);
        // What each child is under, by node; a child not named here is
        // under what `x` is.
        let mut under: Vec<(usize, Enclosing)> = Vec::new();
        match x.kind() {
            "call_expression" => {
                if let (Some(c), Some(a)) = (args_of, x.child_by_field_name("arguments")) {
                    under.push((a.id(), push(&here, Frame::Args(c))));
                }
            }
            "if_statement" => {
                let cond = x.child_by_field_name("condition");
                let cons = x.child_by_field_name("consequence");
                let alt = x.child_by_field_name("alternative");
                let t = cond.map(|c| test(c, TestKind::Encloses));
                let ladder = ladder_next.remove(&x.id()).or_else(|| {
                    alt.map(|_| {
                        selections.push(Selection { kind: SelectionKind::Ladder, line: lines(x).0, head: cond.map(|c| label(text(c, src))).unwrap_or_default(), heads: Vec::new(), arms: Vec::new() });
                        (selections.len() - 1, 0)
                    })
                });
                if let Some((l, k)) = ladder {
                    selections[l].heads.extend(t);
                    let heads = selections[l].heads.len();
                    if let Some(c) = cons {
                        let head = cond.map(|c| label(text(c, src))).unwrap_or_default();
                        selections[l].arms.push(Arm { label: format!("{}{head}", if k == 0 { "if " } else { "else if " }), line: lines(c).0, heads, sites: Vec::new() });
                        arm_of.insert(c.id(), (l, selections[l].arms.len() - 1));
                    }
                    if let Some(stmt) = alt.and_then(|a| kids(a).into_iter().next()) {
                        if stmt.kind() == "if_statement" {
                            ladder_next.insert(stmt.id(), (l, k + 1));
                        } else {
                            selections[l].arms.push(Arm { label: "else".into(), line: lines(stmt).0, heads, sites: Vec::new() });
                            arm_of.insert(stmt.id(), (l, selections[l].arms.len() - 1));
                        }
                    }
                }
                if let Some(t) = t {
                    if let Some(c) = cons {
                        under.push((c.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: true }))));
                    }
                    if let Some(a) = alt {
                        under.push((a.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: false }))));
                    }
                }
            }
            "switch_statement" => {
                let cond = x.child_by_field_name("condition");
                if let Some(b) = x.child_by_field_name("body") {
                    let t = cond.map(|c| test(c, TestKind::Encloses));
                    selections.push(Selection { kind: SelectionKind::Switch, line: lines(x).0, head: cond.map(|c| label(text(c, src))).unwrap_or_default(), heads: t.into_iter().collect(), arms: Vec::new() });
                    let s = selections.len() - 1;
                    // The cases in source order, through the conditional
                    // compilation around some of them.
                    let mut cases = Vec::new();
                    let mut pending: Vec<Node> = kids(b).into_iter().rev().collect();
                    while let Some(c) = pending.pop() {
                        match c.kind() {
                            "case_statement" => cases.push(c),
                            k if k.starts_with("preproc_") => pending.extend(kids(c).into_iter().rev()),
                            _ => {}
                        }
                    }
                    // Labels with no statement of their own share the arm
                    // of the statements that follow them.
                    let mut group: Vec<Node> = Vec::new();
                    let flush = |group: &mut Vec<Node<'a>>, selections: &mut Vec<Selection>, arm_of: &mut HashMap<usize, (usize, usize)>| {
                        if group.is_empty() {
                            return;
                        }
                        let names: Vec<String> = group.iter().map(|c| c.child_by_field_name("value").map(|v| format!("case {}", label(text(v, src)))).unwrap_or_else(|| "default".into())).collect();
                        let heads = selections[s].heads.len();
                        selections[s].arms.push(Arm { label: label(&names.join(", ")), line: lines(group[0]).0, heads, sites: Vec::new() });
                        let k = selections[s].arms.len() - 1;
                        for c in group.drain(..) {
                            arm_of.insert(c.id(), (s, k));
                        }
                    };
                    for c in cases {
                        let value = c.child_by_field_name("value").map(|v| v.id());
                        let has_statements = kids(c).iter().any(|k| Some(k.id()) != value);
                        group.push(c);
                        if has_statements {
                            flush(&mut group, &mut selections, &mut arm_of);
                        }
                    }
                    flush(&mut group, &mut selections, &mut arm_of);
                    if let Some(t) = t {
                        under.push((b.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: true }))));
                    }
                }
            }
            "while_statement" | "for_statement" => {
                if let (Some(cond), Some(b)) = (x.child_by_field_name("condition"), x.child_by_field_name("body")) {
                    let t = test(cond, TestKind::Encloses);
                    under.push((b.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: true }))));
                }
            }
            "conditional_expression" => {
                if let Some(cond) = x.child_by_field_name("condition") {
                    let t = test(cond, TestKind::Encloses);
                    for (field, holds) in [("consequence", true), ("alternative", false)] {
                        if let Some(c) = x.child_by_field_name(field) {
                            under.push((c.id(), push(&here, Frame::Test(OnTheWay { test: t, holds }))));
                        }
                    }
                }
            }
            "binary_expression" => {
                let op = x.child_by_field_name("operator").map(|o| o.kind());
                if let (Some(op @ ("&&" | "||")), Some(left), Some(right)) = (op, x.child_by_field_name("left"), x.child_by_field_name("right")) {
                    let t = test(left, TestKind::Encloses);
                    under.push((right.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: op == "&&" }))));
                }
            }
            "compound_statement" | "case_statement" => {
                // A statement is under every guard before it in its block.
                let mut running = here.clone();
                for c in &children {
                    under.push((c.id(), running.clone()));
                    if is_guard(*c, src) {
                        if let Some(cond) = c.child_by_field_name("condition") {
                            let t = test(cond, TestKind::Guard);
                            running = push(&running, Frame::Test(OnTheWay { test: t, holds: false }));
                        }
                    }
                }
            }
            _ => {}
        }
        let named: HashMap<usize, Enclosing> = under.into_iter().collect();
        for c in children {
            let e = named.get(&c.id()).cloned().unwrap_or_else(|| here.clone());
            if e.is_some() {
                enclosing.insert(c.id(), e);
            }
        }
        true
    });

    // The members of the conditions some call is under and of the heads
    // of selections, each condition read once.
    let mut used: BTreeSet<usize> = selections.iter().flat_map(|s| s.arms.iter()).flat_map(|a| a.sites.iter()).flat_map(|s| s.tests.iter().map(|t| t.test)).collect();
    used.extend(selections.iter().filter(|s| s.arms.iter().any(|a| !a.sites.is_empty())).flat_map(|s| s.heads.iter().copied()));
    let mut read: HashMap<usize, Vec<Member>> = HashMap::new();
    let tests = conditions
        .iter()
        .enumerate()
        .map(|(i, (line, kind, node))| {
            let members = if used.contains(&i) { read.entry(node.id()).or_insert_with(|| members_of(*node, src, &env)).clone() } else { Vec::new() };
            Test { line: *line, kind: *kind, members }
        })
        .collect();
    let mut seen = HashSet::new();
    let written = writes.into_iter().map(|w| member(w, src, &env)).filter(|m| seen.insert(m.text.clone())).collect();
    Some(FunctionArms { name, line_start, line_end, tests, selections, written })
}

/// What to count as a test, and what to leave out.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Count an earlier `if` that leaves the block as a test.
    pub guards: bool,
    /// Keep the test of a value the call is handed itself (`if(p->buf)
    /// use(p->buf)`).
    pub handed: bool,
    /// Keep callees that take a format and a variable argument list.
    pub formats: bool,
    /// Only members the function reads and never writes: state decided
    /// elsewhere (a mode, a role, what was asked for), not a counter the
    /// function keeps itself.
    pub read_only: bool,
    /// Only the same call on both sides: a call with and a call without
    /// the test hand over the same arguments, as written.
    pub same_call: bool,
    /// Count tests of the function's own parameters and locals beside
    /// those of struct members (`if(len >= 8)` before a read of 8 bytes).
    pub values: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { guards: true, handed: false, formats: false, read_only: false, same_call: false, values: false }
    }
}

/// A call in one arm of a selection made under a test of a member, and
/// the same call in a sibling arm without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uneven {
    pub callee: String,
    /// The member, as `key` names it.
    pub member: String,
    /// As the first arm that tests it writes it.
    pub written: String,
    /// Arm, line of the call, line of the test.
    pub with: Vec<(usize, u32, u32)>,
    /// Arm, line of the call.
    pub without: Vec<(usize, u32)>,
}

/// One test of a member on the way to one call.
struct Seen {
    on: OnTheWay,
    test_line: u32,
    written: String,
    call_line: u32,
}

/// Whether the value tested is handed to the call: the same member, or
/// a member of it.
fn handed_on(tested: &Member, tested_key: &str, site: &Site, keys: &HashSet<String>) -> bool {
    keys.contains(tested_key) || site.handed.iter().any(|h| h.text == tested.text || h.text.strip_prefix(&tested.text).is_some_and(|rest| rest.starts_with("->") || rest.starts_with('.') || rest.starts_with('[')))
}

/// The pairs of a selection, by callee, where an arm tests a member on
/// the way to every call of the callee in it, and a sibling arm calls
/// the callee without a test of that member anywhere on the way. A
/// member an arm tests on both sides of one condition (`if(m) f(a);
/// else f(b);`) does not decide the call there, and that arm is on
/// neither side. What chooses the arm (the value switched on, the
/// conditions of a ladder up to the arm's own) is a test on the way
/// that keeps an arm off the side without, and puts none on the side
/// with: in a ladder each branch is chosen by more conditions than the
/// one before. With `read_only`, a member the function writes is none
/// of the differences; with `same_call`, a pair stands only where a call
/// with the test and one without hand over the same arguments; with
/// `values`, the function's parameters and locals count as members. `key`
/// names a member for comparison across arms; `takes_format` says which
/// callees take a format and a variable argument list.
pub fn uneven(f: &FunctionArms, s: &Selection, opts: &Options, key: &dyn Fn(&Member) -> String, takes_format: &dyn Fn(&str) -> bool) -> Vec<Uneven> {
    // A call that formats a message, or that is part of one, is left out.
    let formatting = |site: &Site| takes_format(&site.callee) || site.formats || site.within.iter().any(|w| takes_format(w));
    let mut by_callee: BTreeMap<&str, BTreeMap<usize, Vec<&Site>>> = BTreeMap::new();
    for (k, arm) in s.arms.iter().enumerate() {
        for site in arm.sites.iter().filter(|site| opts.formats || !formatting(site)) {
            by_callee.entry(site.callee.as_str()).or_default().entry(k).or_default().push(site);
        }
    }
    // A parameter or a local counts only when asked for.
    let counted = |m: &Member| opts.values || !m.fields.is_empty();
    // The first head each member is tested in.
    let mut first_head: HashMap<String, usize> = HashMap::new();
    for (j, t) in s.heads.iter().enumerate() {
        for mem in f.tests[*t].members.iter().filter(|m| counted(m)) {
            first_head.entry(key(mem)).or_insert(j);
        }
    }
    let chosen_by = |k: usize, kk: &str| first_head.get(kk).is_some_and(|j| *j < s.arms[k].heads);
    // What the function keeps itself.
    let kept: HashSet<String> = if opts.read_only { f.written.iter().map(key).collect() } else { HashSet::new() };
    let mut out = Vec::new();
    for (callee, arms) in by_callee {
        if arms.len() < 2 {
            continue;
        }
        // Per arm: the members that decide every call (with the written
        // form, the call's line and the test's line), and every member
        // tested on the way to some call.
        let mut gating: BTreeMap<usize, BTreeMap<String, (String, u32, u32)>> = BTreeMap::new();
        let mut tested: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for (&k, sites) in &arms {
            let mut per_site: Vec<HashMap<String, Vec<Seen>>> = Vec::new();
            for site in sites {
                let keys: HashSet<String> = site.handed.iter().map(key).collect();
                let mut m: HashMap<String, Vec<Seen>> = HashMap::new();
                for on in &site.tests {
                    let t = &f.tests[on.test];
                    if !opts.guards && t.kind == TestKind::Guard {
                        continue;
                    }
                    for mem in t.members.iter().filter(|m| counted(m)) {
                        let kk = key(mem);
                        if !opts.handed && handed_on(mem, &kk, site, &keys) {
                            continue;
                        }
                        m.entry(kk).or_default().push(Seen { on: *on, test_line: t.line, written: mem.text.clone(), call_line: site.line });
                    }
                }
                per_site.push(m);
            }
            let any: BTreeSet<String> = per_site.iter().flat_map(|m| m.keys().cloned()).collect();
            let mut decides: BTreeMap<String, (String, u32, u32)> = BTreeMap::new();
            for kk in &any {
                if !per_site.iter().all(|m| m.contains_key(kk)) {
                    continue;
                }
                let ways: Vec<&Seen> = per_site.iter().flat_map(|m| m[kk].iter()).collect();
                let both = ways.iter().any(|a| ways.iter().any(|b| a.on.test == b.on.test && a.on.holds != b.on.holds));
                if !both {
                    let first = ways[0];
                    decides.insert(kk.clone(), (first.written.clone(), first.call_line, first.test_line));
                }
            }
            gating.insert(k, decides);
            tested.insert(k, any);
        }
        let members: BTreeSet<&String> = gating.values().flat_map(|g| g.keys()).filter(|kk| !kept.contains(*kk)).collect();
        for kk in members {
            let with: Vec<(usize, u32, u32)> = gating.iter().filter_map(|(k, g)| g.get(kk).map(|(_, call, test)| (*k, *call, *test))).collect();
            let without: Vec<(usize, u32)> = tested.iter().filter(|(k, t)| !t.contains(kk) && !chosen_by(**k, kk)).map(|(k, _)| (*k, arms[k][0].line)).collect();
            if with.is_empty() || without.is_empty() {
                continue;
            }
            if opts.same_call {
                let args = |ks: Vec<usize>| -> HashSet<&str> { ks.into_iter().flat_map(|k| arms[&k].iter().map(|s| s.args.as_str())).collect() };
                let (a, b) = (args(with.iter().map(|w| w.0).collect()), args(without.iter().map(|w| w.0).collect()));
                if a.is_disjoint(&b) {
                    continue;
                }
            }
            let written = gating[&with[0].0][kk].0.clone();
            out.push(Uneven { callee: callee.to_string(), member: kk.clone(), written, with, without });
        }
    }
    out
}

/// The members of the tree's structs, for naming a member by the struct
/// it belongs to: `s->req.sending` and `c->sess->req.sending` are both
/// `request.sending`.
#[derive(Debug, Default, Clone)]
pub struct MemberTypes {
    members: HashMap<String, HashMap<String, String>>,
    aliases: HashMap<String, String>,
}

impl MemberTypes {
    pub fn new(types: &[TypeRecord], typedef_aliases: &HashMap<String, String>) -> Self {
        let mut members: HashMap<String, HashMap<String, String>> = HashMap::new();
        for t in types {
            let fields = members.entry(t.name.clone()).or_default();
            for f in &t.fields {
                fields.entry(f.name.clone()).or_insert_with(|| base_type(f.type_text.split('{').next().unwrap_or("")));
            }
        }
        Self { members, aliases: typedef_aliases.clone() }
    }

    fn canonical(&self, name: &str) -> String {
        let mut cur = name.to_string();
        for _ in 0..8 {
            if self.members.contains_key(&cur) {
                break;
            }
            match self.aliases.get(&cur) {
                Some(next) if *next != cur => cur = next.clone(),
                _ => break,
            }
        }
        cur
    }

    /// `Struct.member` where the tree's types say which struct the
    /// member is of; otherwise the declared type of the root and the
    /// fields as written; otherwise the text.
    pub fn key(&self, m: &Member) -> String {
        let Some((last, through)) = m.fields.split_last() else { return m.text.clone() };
        let Some(root_type) = &m.root_type else {
            return match &m.root {
                Some(root) => format!("{root}.{}", m.fields.join(".")),
                None => m.text.clone(),
            };
        };
        let mut owner = self.canonical(root_type);
        for field in through {
            match self.members.get(&owner).and_then(|fs| fs.get(field)) {
                Some(next) if !next.is_empty() => owner = self.canonical(next),
                _ => return format!("{root_type}.{}", m.fields.join(".")),
            }
        }
        if self.members.get(&owner).is_some_and(|fs| fs.contains_key(last)) {
            format!("{owner}.{last}")
        } else {
            format!("{root_type}.{}", m.fields.join("."))
        }
    }
}

/// The C library's functions that take a format and a variable argument
/// list (or a `va_list`).
const LIBC_FORMATS: &[&str] = &[
    "printf", "fprintf", "sprintf", "snprintf", "dprintf", "asprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf", "vdprintf", "vasprintf", "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf", "wprintf", "fwprintf", "swprintf", "vwprintf", "vfwprintf", "vswprintf", "wscanf", "fwscanf", "swscanf", "syslog", "vsyslog", "err", "errx", "warn", "warnx", "verr", "verrx", "vwarn", "vwarnx", "error", "error_at_line",
];

/// The names of a tree that take a format and a variable argument list:
/// functions declared with a character pointer before `...` or a
/// `va_list`, names defined as another such name, and callees that at
/// most of their calls in the tree are handed a string with a conversion
/// and arguments after it (one call that copies the text `"%s"` makes no
/// formatter); and the macros whose replacement calls one, which format
/// a message whatever they take (`#define check() log("at %d", __LINE__)`).
#[derive(Debug, Clone)]
pub struct Formats {
    names: HashSet<String>,
    macros: HashMap<String, Vec<String>>,
    aliases: HashMap<String, String>,
    /// Per callee: its calls, and those handed a format.
    calls: HashMap<String, (u32, u32)>,
}

impl Default for Formats {
    fn default() -> Self {
        Self { names: LIBC_FORMATS.iter().map(|s| s.to_string()).collect(), macros: HashMap::new(), aliases: HashMap::new(), calls: HashMap::new() }
    }
}

/// Identifiers followed by `(` in a macro's replacement text.
fn called_in(replacement: &str) -> Vec<String> {
    let b = replacement.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let mut j = i;
            while j < b.len() && (b[j] == b' ' || b[j] == b'\t') {
                j += 1;
            }
            if j < b.len() && b[j] == b'(' {
                out.push(replacement[start..i].to_string());
            }
        } else {
            i += 1;
        }
    }
    out
}

impl Formats {
    pub fn read(&mut self, src: &[u8], root: Node) {
        walk(root, &mut |n| {
            match n.kind() {
                "function_declarator" => {
                    if let Some(params) = n.child_by_field_name("parameters") {
                        let ps = kids(params);
                        let n_ps = ps.len();
                        let char_pointer = |p: &Node| p.kind() == "parameter_declaration" && p.child_by_field_name("type").is_some_and(|t| matches!(base_type(text(t, src)).as_str(), "char" | "wchar_t")) && p.child_by_field_name("declarator").is_some_and(|d| text(d, src).contains('*'));
                        let va_list = |p: &Node| p.kind() == "parameter_declaration" && p.child_by_field_name("type").is_some_and(|t| text(t, src).trim() == "va_list");
                        let variadic = n_ps >= 2 && (ps[n_ps - 1].kind() == "variadic_parameter" || va_list(&ps[n_ps - 1])) && char_pointer(&ps[n_ps - 2]);
                        if variadic {
                            if let Some(name) = macro_wrapped_name(n, src).or_else(|| n.child_by_field_name("declarator").and_then(|d| declarator_name(d, src))) {
                                self.names.insert(name);
                            }
                        }
                    }
                }
                "preproc_function_def" => {
                    if let (Some(name), Some(value)) = (n.child_by_field_name("name"), n.child_by_field_name("value")) {
                        self.macros.entry(text(name, src).to_string()).or_default().extend(called_in(text(value, src)));
                    }
                }
                "preproc_def" => {
                    if let (Some(name), Some(value)) = (n.child_by_field_name("name"), n.child_by_field_name("value")) {
                        let v = text(value, src).trim();
                        if !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !v.as_bytes()[0].is_ascii_digit() {
                            self.aliases.insert(text(name, src).to_string(), v.to_string());
                        }
                    }
                }
                "call_expression" => {
                    if let Some(c) = callee_name(n, src) {
                        let seen = self.calls.entry(c).or_default();
                        seen.0 += 1;
                        seen.1 += u32::from(passes_format(n, src));
                    }
                }
                _ => {}
            }
            true
        });
    }

    /// Take the callees used as formatters, then follow macros and
    /// aliases to what they call, until nothing changes.
    pub fn settle(&mut self) {
        for (c, (all, formatted)) in &self.calls {
            if *formatted * 2 > *all {
                self.names.insert(c.clone());
            }
        }
        loop {
            let mut grew = false;
            for (m, calls) in &self.macros {
                if !self.names.contains(m) && calls.iter().any(|c| self.names.contains(c)) {
                    self.names.insert(m.clone());
                    grew = true;
                }
            }
            for (a, target) in &self.aliases {
                if !self.names.contains(a) && self.names.contains(target) {
                    self.names.insert(a.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
    }

    pub fn takes_format(&self, name: &str) -> bool {
        self.names.contains(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{parse, Lang};
    use std::path::PathBuf;

    fn arms_of(src: &str) -> Vec<FunctionArms> {
        let tree = parse(Lang::C, src.as_bytes()).unwrap();
        of_file(src.as_bytes(), tree.root_node())
    }

    fn formats_of(src: &str) -> Formats {
        let tree = parse(Lang::C, src.as_bytes()).unwrap();
        let mut f = Formats::default();
        f.read(src.as_bytes(), tree.root_node());
        f.settle();
        f
    }

    /// (callee, member, arms with, arms without) for every uneven pair of a source.
    fn pairs(src: &str, opts: Options) -> Vec<(String, String, Vec<String>, Vec<String>)> {
        let facts = crate::extract::extract_texts(&[(PathBuf::from("a.c"), src.as_bytes().to_vec())]);
        let types = MemberTypes::new(&facts.types, &facts.typedef_aliases);
        let formats = formats_of(src);
        let mut out = Vec::new();
        for f in arms_of(src) {
            for s in &f.selections {
                for u in uneven(&f, s, &opts, &|m| types.key(m), &|c| formats.takes_format(c)) {
                    let names = |ks: Vec<usize>| ks.into_iter().map(|k| s.arms[k].label.clone()).collect::<Vec<_>>();
                    out.push((u.callee.clone(), u.member.clone(), names(u.with.iter().map(|w| w.0).collect()), names(u.without.iter().map(|w| w.0).collect())));
                }
            }
        }
        out
    }

    /// A client that dispatches on the kind of the peer's reply: one arm
    /// checks which way this side asked to go before it starts, the arms
    /// for the replies that each imply a direction do not.
    const DISPATCH: &str = r#"
struct request { int sending; int text_mode; };
struct session { struct request req; };
struct conn { struct session *sess; int retries; int retry_max; int state; };
void report(struct session *s, const char *fmt, ...);
#define fail report
int start_send(struct conn *c, int reply);
int start_receive(struct conn *c, int reply);
int on_first_reply(struct conn *c, int reply)
{
  struct session *s = c->sess;
  int result = 0;
  switch(reply) {
  case R_NONE:
  case R_TIMEOUT:
    c->retries++;
    if(c->retries > c->retry_max) {
      fail(s, "too many");
      return 1;
    }
    break;
  case R_OPTIONS:
    if(s->req.sending) {
      result = start_send(c, reply);
    }
    else {
      result = start_receive(c, reply);
    }
    break;
  case R_ACK: /* go on sending */
    result = start_send(c, reply);
    break;
  case R_DATA:
    result = start_receive(c, reply);
    break;
  default:
    fail(s, "internal error");
    return 1;
  }
  return result;
}
"#;

    /// The two calls that one arm makes under a test of the direction
    /// and its siblings make without one; the report call in two arms is
    /// left out, as a callee that takes a format.
    #[test]
    fn a_call_one_arm_makes_under_a_test_and_a_sibling_without_is_found() {
        let found = pairs(DISPATCH, Options::default());
        assert_eq!(
            found,
            vec![
                ("start_receive".to_string(), "request.sending".to_string(), vec!["case R_OPTIONS".to_string()], vec!["case R_DATA".to_string()]),
                ("start_send".to_string(), "request.sending".to_string(), vec!["case R_OPTIONS".to_string()], vec!["case R_ACK".to_string()]),
            ]
        );
        // The labels that share statements are one arm.
        let f = &arms_of(DISPATCH)[0];
        assert_eq!(f.selections.len(), 2, "the switch and the if/else in one of its arms");
        let switch = f.selections.iter().find(|s| s.kind == SelectionKind::Switch).unwrap();
        assert_eq!(switch.arms.iter().map(|a| a.label.as_str()).collect::<Vec<_>>(), vec!["case R_NONE, case R_TIMEOUT", "case R_OPTIONS", "case R_ACK", "case R_DATA", "default"]);
        // With the format callee kept, it is one more pair: tested on the way in one arm, not in the default.
        let kept = pairs(DISPATCH, Options { formats: true, ..Options::default() });
        assert!(kept.iter().any(|p| p.0 == "fail" && p.1 == "conn.retries"), "{kept:?}");
        assert!(formats_of(DISPATCH).takes_format("fail") && formats_of(DISPATCH).takes_format("report"));
    }

    /// The fix of such a dispatch: a test that leaves the arm before the
    /// call is a test on the way to it. Counted only by enclosing
    /// conditions, the fixed arms would still read as untested.
    #[test]
    fn a_guard_that_leaves_the_arm_is_a_test_on_the_way() {
        let fixed = DISPATCH.replace("case R_ACK: /* go on sending */\n", "case R_ACK:\n    if(!s->req.sending)\n      return 2;\n").replace("case R_DATA:\n", "case R_DATA:\n    if(s->req.sending) {\n      fail(s, \"wrong way\");\n      return 2;\n    }\n");
        assert_eq!(pairs(&fixed, Options::default()), vec![]);
        let loose = pairs(&fixed, Options { guards: false, ..Options::default() });
        assert_eq!(loose.len(), 2, "{loose:?}");
    }

    /// A test of the value the call is handed is a test of the argument,
    /// not of the state the arm is in; a member tested on both sides of
    /// one condition does not decide the call.
    #[test]
    fn tests_of_the_argument_and_tests_on_both_sides_decide_nothing() {
        let src = r#"
struct buf { char *data; int len; int mode; };
void release(char *p);
void put(struct buf *b, int n);
void step(struct buf *b, int kind)
{
  switch(kind) {
  case 1:
    if(b->data)
      release(b->data);
    if(b->mode)
      put(b, 1);
    else
      put(b, 2);
    break;
  case 2:
    release(b->data);
    put(b, 3);
    break;
  }
}
"#;
        assert_eq!(pairs(src, Options::default()), vec![]);
        let kept = pairs(src, Options { handed: true, ..Options::default() });
        assert_eq!(kept, vec![("release".to_string(), "buf.data".to_string(), vec!["case 1".to_string()], vec!["case 2".to_string()])]);
    }

    /// A ladder of `else if` is a selection, and so is an `if` with an
    /// `else`; a nested switch on a member is a test of it; an arm that
    /// calls the callee once under the test and once without is on
    /// neither side.
    #[test]
    fn ladders_and_nested_tests_are_read() {
        let src = r#"
struct sess { int role; int ready; int state; };
void go(struct sess *s);
void stop(struct sess *s);
void on_msg(struct sess *s, int type)
{
  if(type == 1) {
    if(s->ready)
      go(s);
  }
  else if(type == 2) {
    go(s);
  }
  else if(type == 3) {
    switch(s->state) {
    case 0: stop(s); break;
    default: break;
    }
  }
  else if(type == 4) {
    if(s->ready)
      go(s);
    go(s);
  }
  else {
    stop(s);
  }
}
"#;
        let found = pairs(src, Options::default());
        assert_eq!(
            found,
            vec![
                ("go".to_string(), "sess.ready".to_string(), vec!["if (type == 1)".to_string()], vec!["else if (type == 2)".to_string()]),
                ("stop".to_string(), "sess.state".to_string(), vec!["else if (type == 3)".to_string()], vec!["else".to_string()]),
            ]
        );
        let f = &arms_of(src)[0];
        let ladder = f.selections.iter().find(|s| s.kind == SelectionKind::Ladder).unwrap();
        assert_eq!(ladder.arms.len(), 5);
        assert_eq!(ladder.head, "(type == 1)");
    }

    /// A ladder's branch is chosen by every condition up to its own: a
    /// member one of them tests is tested on the way into the branch. A
    /// call made to build a message (in the arguments of a formatting
    /// call) is part of the message.
    #[test]
    fn what_chooses_a_branch_and_what_builds_a_message_are_not_differences() {
        let src = r#"
struct conn { int ntlm; int creds; };
struct match { int want_ntlm; struct conn *found; };
int same(int a, int b);
const char *why(int e);
void note(struct conn *c, const char *fmt, ...);
int reuse(struct conn *conn, struct match *m, int e)
{
  if(conn->ntlm) {
    if(!m->want_ntlm || !same(conn->creds, 1))
      return 0;
  }
  else if(m->want_ntlm) {
    if(!same(conn->creds, 2))
      return 0;
  }
  switch(e) {
  case 1:
    if(conn->creds > 3)
      note(conn, "failed: %s", why(e));
    break;
  case 2:
    note(conn, "failed: %s", why(e));
    break;
  }
  return 1;
}
"#;
        assert_eq!(pairs(src, Options::default()), vec![]);
        // Kept, the message's own call shows; the ladder still does not.
        let kept: Vec<String> = pairs(src, Options { formats: true, ..Options::default() }).into_iter().map(|p| format!("{} {}", p.0, p.1)).collect();
        assert_eq!(kept, vec!["note conn.creds", "why conn.creds"]);
    }

    /// A counter the function keeps itself is no state decided
    /// elsewhere; calls that hand over other arguments are other actions.
    #[test]
    fn what_the_function_keeps_and_other_actions_can_be_set_apart() {
        let src = r#"
struct mode { int sending; };
struct conn { struct mode *m; int retries; int retry_max; int block; };
int send_block(struct conn *c, int n);
int go_state(struct conn *c, int next);
int step(struct conn *c, int event)
{
  switch(event) {
  case 1:
    if(c->m->sending)
      send_block(c, c->block);
    go_state(c, 2);
    break;
  case 2:
    c->retries++;
    if(c->retries < c->retry_max)
      send_block(c, c->block);
    if(c->m->sending)
      go_state(c, 3);
    break;
  case 3:
    send_block(c, c->block);
    break;
  }
  return 0;
}
"#;
        let names = |opts: Options| -> Vec<String> { pairs(src, opts).into_iter().map(|p| format!("{} {} {:?} {:?}", p.0, p.1, p.2, p.3)).collect() };
        assert_eq!(
            names(Options::default()),
            vec![
                r#"go_state mode.sending ["case 2"] ["case 1"]"#,
                r#"send_block conn.retries ["case 2"] ["case 1", "case 3"]"#,
                r#"send_block conn.retry_max ["case 2"] ["case 1", "case 3"]"#,
                r#"send_block mode.sending ["case 1"] ["case 2", "case 3"]"#,
            ]
        );
        // The counter goes, its limit (only read here) stays.
        assert_eq!(
            names(Options { read_only: true, ..Options::default() }),
            vec![r#"go_state mode.sending ["case 2"] ["case 1"]"#, r#"send_block conn.retry_max ["case 2"] ["case 1", "case 3"]"#, r#"send_block mode.sending ["case 1"] ["case 2", "case 3"]"#]
        );
        // Moving to another state is another action.
        assert_eq!(names(Options { same_call: true, ..Options::default() }), vec![r#"send_block conn.retries ["case 2"] ["case 1", "case 3"]"#, r#"send_block conn.retry_max ["case 2"] ["case 1", "case 3"]"#, r#"send_block mode.sending ["case 1"] ["case 2", "case 3"]"#]);
    }

    /// Sibling arms of a parser that check the length they are handed
    /// before a read, and one that checks something else: a test of a
    /// parameter is a difference only when asked for.
    #[test]
    fn tests_of_parameters_count_when_asked_for() {
        let src = r#"
struct blk { int kind; };
int option(struct blk *b, const unsigned char *value, unsigned length, int type)
{
  unsigned char tmp[8];
  switch(type) {
  case 1:
    if(length == 4)
      memcpy(tmp, value, 4);
    break;
  case 2:
    if(b->kind == 3)
      memcpy(tmp, value, 8);
    break;
  case 3:
    if(length == 8)
      memcpy(tmp, value, 8);
    break;
  }
  return 0;
}
"#;
        let names = |opts: Options| -> Vec<String> { pairs(src, opts).into_iter().map(|p| format!("{} {} {:?} {:?}", p.0, p.1, p.2, p.3)).collect() };
        assert_eq!(names(Options::default()), vec![r#"memcpy blk.kind ["case 2"] ["case 1", "case 3"]"#]);
        assert_eq!(names(Options { values: true, ..Options::default() }), vec![r#"memcpy blk.kind ["case 2"] ["case 1", "case 3"]"#, r#"memcpy length ["case 1", "case 3"] ["case 2"]"#]);
    }

    /// The left side of `&&` and the condition of `?:` are tests of what
    /// is on their right; a call in a condition is not under it.
    #[test]
    fn short_circuits_and_conditional_expressions_are_tests() {
        let src = r#"
struct s { int on; int n; };
int f(struct s *p);
int g(struct s *p, int k)
{
  switch(k) {
  case 1: return p->on && f(p);
  case 2: return p->n ? f(p) : 0;
  case 3: if(f(p)) return 1; return f(p);
  }
  return 0;
}
"#;
        // Each test is one arm's: the other two are without it. The
        // guard in the third arm tests a call, no member.
        let found = pairs(src, Options::default());
        assert_eq!(
            found,
            vec![
                ("f".to_string(), "s.n".to_string(), vec!["case 2".to_string()], vec!["case 1".to_string(), "case 3".to_string()]),
                ("f".to_string(), "s.on".to_string(), vec!["case 1".to_string()], vec!["case 2".to_string(), "case 3".to_string()]),
            ]
        );
    }

    #[test]
    fn conversions_and_format_takers_are_known() {
        assert!(has_conversion("\"%s\"") && has_conversion("\"%-*.*s\"") && has_conversion("\"%zu items\"") && has_conversion("\"a%lld\""));
        assert!(!has_conversion("\"100%%\"") && !has_conversion("\"plain\"") && !has_conversion("\"%\""));
        let src = "int logv(int level, const char *fmt, va_list ap);\nvoid trace(void *ctx, const char *fmt, ...);\nint opener(const char *path, int flags, ...);\n#define TRACE(ctx, ...) do { if(ctx) trace(ctx, __VA_ARGS__); } while(0)\n#define LOGV logv\n#define WRAP(x, ...) other(x)\n#define here() TRACE(0, \"at %d\", __LINE__)\nvoid use(char *b) { show(\"%d items\", 3); show2(\"%d\"); copy(b, \"%s\", 3); copy(b, b + 4, 4); copy(b, b + 8, 4); }\n";
        let f = formats_of(src);
        let yes: Vec<&str> = ["logv", "trace", "TRACE", "LOGV", "show", "printf", "here"].into_iter().filter(|n| f.takes_format(n)).collect();
        assert_eq!(yes, vec!["logv", "trace", "TRACE", "LOGV", "show", "printf", "here"]);
        // One call of three that copies the text of a conversion makes no formatter.
        assert!(!f.takes_format("opener") && !f.takes_format("WRAP") && !f.takes_format("show2") && !f.takes_format("copy"));
    }

    /// A ladder thousands of arms long, with a call in every arm, is
    /// read on a small stack and in time linear in its length.
    #[test]
    fn a_long_ladder_is_read_without_recursion() {
        let arms = 5_000;
        let mut src = String::from("struct s { int on; };\nvoid f(struct s *p);\nvoid g(struct s *p, int k)\n{\n  if(k == 0) { if(p->on) f(p); }\n");
        for i in 1..arms {
            src.push_str(&format!("  else if(k == {i}) f(p);\n"));
        }
        src.push_str("}\n");
        let found = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || {
                let tree = parse(Lang::C, src.as_bytes()).unwrap();
                let fs = of_file(src.as_bytes(), tree.root_node());
                let s = &fs[0].selections[0];
                let u = uneven(&fs[0], s, &Options::default(), &|m| m.text.clone(), &|_| false);
                (s.arms.len(), u.len(), u.first().map(|u| u.without.len()))
            })
            .unwrap()
            .join()
            .expect("no stack overflow");
        assert_eq!(found, (arms, 1, Some(arms - 1)));
    }
}
