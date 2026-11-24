//! The arms of selection statements, the calls in them, and the struct
//! members tested on the way from the head of an arm to each call.
//!
//! A dispatch on a value (a `switch`, an `if` / `else if` chain) often
//! has two arms that end in the same call. When one arm tests a member
//! of a struct on the way to the call and a sibling arm does not, the
//! code checks something on one path to the action that it does not
//! check on the other: the shape of a check of this side's own mode,
//! role or state that a path chosen by someone else skips (CWE-841,
//! CWE-863), and as often a difference the arms mean to have.
//!
//! Model-free. Extraction reads each definition's selections from the
//! tree it has already parsed ([`of_definition`]), and from every file
//! what it says of the names it calls ([`Callees::read`]). Once every file
//! is read and the tree's types are known, [`record`] turns them into each
//! function's [`ArmDifference`]s. The tree is walked with [`walk`]; what
//! encloses a node is handed down from its parent as a shared list, never
//! found by climbing, so what a call costs is the number of tests and arms
//! around it, not the depth of the tree.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use ngnomes_core::domain::{ArmCall, ArmDifference, TypeRecord};
use tree_sitter::Node;

use crate::parse::{base_type, code_of, declarator_name, declared_name, function_declarator, lines, macro_wrapped_name, text, walk};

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
    /// The local the member was read through: `len`, where the code tests
    /// `len` after `size_t len = h->len;`.
    pub through: Option<String>,
}

impl Member {
    /// The local a member was read through, as a value of its own.
    fn as_local(&self) -> Option<Member> {
        self.through.as_ref().map(|l| Member { text: l.clone(), root: Some(l.clone()), root_type: None, fields: Vec::new(), through: None })
    }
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
}

#[derive(Debug, Clone)]
pub struct Arm {
    pub label: String,
    pub line: u32,
    /// How many of the selection's heads are tested on the way into
    /// the arm: every case is behind the one value switched on, the
    /// third branch of a chain behind the first three conditions.
    pub heads: usize,
    /// The calls in the arm of callees that another arm of the selection
    /// calls too: no other call can differ between arms.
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

impl Selection {
    /// A dispatch: a `switch`, or a chain of `else if` with two
    /// conditions or more, where a value chooses which handler runs. An
    /// `if` with an `else` is one decision with two sides, and its halves
    /// are expected to differ.
    pub fn dispatch(&self) -> bool {
        self.kind == SelectionKind::Switch || self.heads.len() >= 2
    }

    /// Whether some callee is called from two of its arms.
    fn shares_a_callee(&self) -> bool {
        let mut first: HashMap<&str, usize> = HashMap::new();
        for (k, arm) in self.arms.iter().enumerate() {
            for site in &arm.sites {
                if *first.entry(site.callee.as_str()).or_insert(k) != k {
                    return true;
                }
            }
        }
        false
    }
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
    /// Read from a definition the grammar lost in its file and the facts
    /// pass parsed again on its own.
    pub recovered: bool,
}

impl FunctionArms {
    /// Move every line down by `by`: a definition parsed on its own,
    /// from the line of the file it begins on, is numbered from one.
    pub fn shift(&mut self, by: u32) {
        self.line_start += by;
        self.line_end += by;
        self.tests.iter_mut().for_each(|t| t.line += by);
        for s in &mut self.selections {
            s.line += by;
            for a in &mut s.arms {
                a.line += by;
                a.sites.iter_mut().for_each(|site| site.line += by);
            }
        }
    }
}

/// Every function definition of a parsed file, with its selections.
/// Definitions nested in others (a GNU extension) are not read.
pub fn of_file(src: &[u8], root: Node) -> Vec<FunctionArms> {
    let mut out = Vec::new();
    walk(root, &mut |n| {
        if n.kind() == "function_definition" {
            out.extend(function_arms(n, src, &|_| true));
            return false;
        }
        true
    });
    out
}

/// What the facts pass keeps of one definition: its dispatches in which
/// some callee is called from two arms, the only ones that can hold an
/// arm difference. None when there is no such dispatch. A body without
/// the word `switch` or `else` has none, and is not walked.
pub fn of_definition(n: Node, src: &[u8]) -> Option<FunctionArms> {
    let body = text(n.child_by_field_name("body")?, src);
    if !body.contains("switch") && !body.contains("else") {
        return None;
    }
    let f = function_arms(n, src, &|s| s.dispatch() && s.shares_a_callee())?;
    (!f.selections.is_empty()).then_some(f)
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

/// The member expression a value is, through casts and parentheses.
fn member_node(v: Node) -> Option<Node> {
    let mut cur = v;
    for _ in 0..16 {
        match cur.kind() {
            "field_expression" => return Some(cur),
            "cast_expression" => cur = cur.child_by_field_name("value")?,
            "parenthesized_expression" => cur = kids(cur).into_iter().next()?,
            _ => return None,
        }
    }
    None
}

/// The identifier an assignment, a step or an address lands on, through
/// parentheses.
fn local_target<'a>(x: Node<'a>, src: &'a [u8]) -> Option<&'a str> {
    let mut cur = x;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" => return Some(text(cur, src)),
            "parenthesized_expression" => cur = kids(cur).into_iter().next()?,
            _ => return None,
        }
    }
    None
}

/// The types of a function's parameters and locals, by name; and the
/// locals that hold a copy of one struct member (`size_t len = h->len;`,
/// or `len = h->len;` later): every write of such a local is the same
/// member, and nothing steps it, adds to it or takes its address. A test
/// of the local is a test of the member. A name declared more than once
/// is more than one variable, and a parameter holds its argument first.
fn locals<'a>(fd: Node<'a>, body: Node<'a>, src: &'a [u8]) -> (HashMap<String, String>, HashMap<String, Member>) {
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
    let params: HashSet<String> = env.keys().cloned().collect();
    // Per local: the member expressions it is given; spoiled once it is
    // given anything else, or stepped, or its address taken.
    let mut given: HashMap<String, Vec<Node<'a>>> = HashMap::new();
    let mut spoiled: HashSet<String> = HashSet::new();
    let mut declared: HashMap<String, u32> = HashMap::new();
    walk(body, &mut |d| {
        match d.kind() {
            "declaration" => {
                let ty = d.child_by_field_name("type").map(|t| base_type(text(t, src))).unwrap_or_default();
                let mut c = d.walk();
                for ch in d.children_by_field_name("declarator", &mut c) {
                    let target = if ch.kind() == "init_declarator" { ch.child_by_field_name("declarator") } else { Some(ch) };
                    let name = target.and_then(|t| if t.kind() == "identifier" { Some(text(t, src).to_string()) } else { declarator_name(t, src) });
                    let Some(nm) = name else { continue };
                    env.entry(nm.clone()).or_insert_with(|| ty.clone());
                    *declared.entry(nm.clone()).or_insert(0) += 1;
                    if let Some(v) = (ch.kind() == "init_declarator").then(|| ch.child_by_field_name("value")).flatten() {
                        match member_node(v) {
                            Some(m) => given.entry(nm).or_default().push(m),
                            None => {
                                spoiled.insert(nm);
                            }
                        }
                    }
                }
            }
            "assignment_expression" => {
                if let Some(nm) = d.child_by_field_name("left").and_then(|l| local_target(l, src)) {
                    let plain = d.child_by_field_name("operator").is_some_and(|o| o.kind() == "=");
                    match d.child_by_field_name("right").and_then(member_node).filter(|_| plain) {
                        Some(m) => given.entry(nm.to_string()).or_default().push(m),
                        None => {
                            spoiled.insert(nm.to_string());
                        }
                    }
                }
            }
            "update_expression" => {
                if let Some(nm) = d.child_by_field_name("argument").and_then(|a| local_target(a, src)) {
                    spoiled.insert(nm.to_string());
                }
            }
            "pointer_expression" if d.child_by_field_name("operator").is_some_and(|o| o.kind() == "&") => {
                if let Some(nm) = d.child_by_field_name("argument").and_then(|a| local_target(a, src)) {
                    spoiled.insert(nm.to_string());
                }
            }
            _ => {}
        }
        true
    });
    let mut copies = HashMap::new();
    for (nm, nodes) in given {
        if spoiled.contains(&nm) || params.contains(&nm) || declared.get(&nm) != Some(&1) {
            continue;
        }
        let first = compact(text(nodes[0], src));
        if nodes.iter().all(|n| compact(text(*n, src)) == first) {
            let mut m = member(nodes[0], src, &env);
            if !m.fields.is_empty() {
                m.through = Some(nm.clone());
                copies.insert(nm, m);
            }
        }
    }
    (env, copies)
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
/// longest form only, a local copy of a member as that member; and, as
/// members without fields, the function's own parameters and locals it
/// reads outside a member access. What a call is called through is no
/// read.
fn members_of(expr: Node, src: &[u8], env: &HashMap<String, String>, copies: &HashMap<String, Member>) -> Vec<Member> {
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
                // Under the local's own name: a condition may read the copy and the member both.
                if !seen.insert(name.to_string()) {
                    return true;
                }
                if let Some(copy) = copies.get(name) {
                    out.push(copy.clone());
                } else if env.contains_key(name) && !crate::parse::is_macro_like(name) {
                    out.push(Member { text: name.to_string(), root: Some(name.to_string()), root_type: env.get(name).cloned().filter(|t| !t.is_empty()), fields: Vec::new(), through: None });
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
        Some((root, fields)) => Member { text: written, root: Some(root.to_string()), root_type: env.get(root).cloned().filter(|t| !t.is_empty()), fields, through: None },
        None => Member { text: written, root: None, root_type: None, fields: x.child_by_field_name("field").map(|f| vec![text(f, src).to_string()]).unwrap_or_default(), through: None },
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

/// One definition's selections, those `keep` takes, with the members of
/// the tests their calls are under.
fn function_arms<'a>(n: Node<'a>, src: &'a [u8], keep: &dyn Fn(&Selection) -> bool) -> Option<FunctionArms> {
    let body = n.child_by_field_name("body")?;
    let fd = function_declarator(n.child_by_field_name("declarator")?)?;
    let name = declared_name(fd, src)?;
    let (env, copies) = locals(fd, body, src);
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
        // A token encloses nothing.
        if !x.is_named() {
            return false;
        }
        let mut here = enclosing.remove(&x.id()).unwrap_or_default();
        if let Some(&(s, k)) = arm_of.get(&x.id()) {
            here = push(&here, Frame::Arm(s, k));
        }
        // Inside an arm. A call reads what encloses it out to its
        // outermost arm, never further: outside every arm no test or
        // call is kept on the list, and nothing is.
        let live = here.as_ref().is_some_and(|l| l.arms > 0);
        let kind = x.kind();
        let lands = match kind {
            "assignment_expression" => x.child_by_field_name("left"),
            "update_expression" => x.child_by_field_name("argument"),
            "pointer_expression" if x.child_by_field_name("operator").is_some_and(|o| o.kind() == "&") => x.child_by_field_name("argument"),
            _ => None,
        };
        writes.extend(lands.and_then(target));
        // The arguments of a call are in it. Outside every arm a call is
        // no site and encloses none.
        let mut args_of: Option<usize> = None;
        if kind == "call_expression" && live {
            if let Some(f) = x.child_by_field_name("function").filter(|f| f.kind() == "call_expression") {
                wrappers.insert(f.id());
            }
            if let Some(callee) = callee_name(x, src).filter(|_| !wrappers.contains(&x.id())) {
                let handed = x.child_by_field_name("arguments").map(|a| members_of(a, src, &env, &copies)).unwrap_or_default();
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
                        Frame::Arm(s, k) => selections[s].arms[k].sites.push(Site { callee: callee.clone(), line, tests: tests.clone(), handed: handed.clone(), formats, within: within.clone() }),
                    }
                    cur = link.next.as_ref();
                }
                callees.push(callee);
                args_of = Some(callees.len() - 1);
            }
        }
        let mut test = |node: Node<'a>, kind: TestKind| -> usize {
            conditions.push((lines(node).0, kind, node));
            conditions.len() - 1
        };
        // Outside every arm a child is under nothing, so only inside one
        // are the children listed.
        let children = if live { kids(x) } else { Vec::new() };
        // What each child is under, by node; a child not named here is
        // under what `x` is.
        let mut under: Vec<(usize, Enclosing)> = Vec::new();
        match kind {
            "call_expression" if live => {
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
                if let Some(t) = t.filter(|_| live) {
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
                    if let Some(t) = t.filter(|_| live) {
                        under.push((b.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: true }))));
                    }
                }
            }
            "while_statement" | "for_statement" if live => {
                if let (Some(cond), Some(b)) = (x.child_by_field_name("condition"), x.child_by_field_name("body")) {
                    let t = test(cond, TestKind::Encloses);
                    under.push((b.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: true }))));
                }
            }
            "conditional_expression" if live => {
                if let Some(cond) = x.child_by_field_name("condition") {
                    let t = test(cond, TestKind::Encloses);
                    for (field, holds) in [("consequence", true), ("alternative", false)] {
                        if let Some(c) = x.child_by_field_name(field) {
                            under.push((c.id(), push(&here, Frame::Test(OnTheWay { test: t, holds }))));
                        }
                    }
                }
            }
            "binary_expression" if live => {
                let op = x.child_by_field_name("operator").map(|o| o.kind());
                if let (Some(op @ ("&&" | "||")), Some(left), Some(right)) = (op, x.child_by_field_name("left"), x.child_by_field_name("right")) {
                    let t = test(left, TestKind::Encloses);
                    under.push((right.id(), push(&here, Frame::Test(OnTheWay { test: t, holds: op == "&&" }))));
                }
            }
            "compound_statement" | "case_statement" if live => {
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
        if under.is_empty() {
            for c in children {
                enclosing.insert(c.id(), here.clone());
            }
            return true;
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

    // Only a callee two arms of a selection call can differ between them:
    // the calls of a callee one arm alone makes are not kept.
    selections.retain(|s| keep(s));
    for s in &mut selections {
        let mut arms_calling: HashMap<String, usize> = HashMap::new();
        for arm in &s.arms {
            let callees: HashSet<&str> = arm.sites.iter().map(|site| site.callee.as_str()).collect();
            for c in callees {
                *arms_calling.entry(c.to_string()).or_default() += 1;
            }
        }
        for arm in &mut s.arms {
            arm.sites.retain(|site| arms_calling.get(&site.callee).is_some_and(|n| *n >= 2));
        }
    }
    // The members of the conditions some kept call is under and of the
    // heads of selections that keep one, each condition read once.
    let mut used: BTreeSet<usize> = selections.iter().flat_map(|s| s.arms.iter()).flat_map(|a| a.sites.iter()).flat_map(|s| s.tests.iter().map(|t| t.test)).collect();
    used.extend(selections.iter().filter(|s| s.arms.iter().any(|a| !a.sites.is_empty())).flat_map(|s| s.heads.iter().copied()));
    let mut read: HashMap<usize, Vec<Member>> = HashMap::new();
    let tests = conditions
        .iter()
        .enumerate()
        .map(|(i, (line, kind, node))| {
            let members = if used.contains(&i) { read.entry(node.id()).or_insert_with(|| members_of(*node, src, &env, &copies)).clone() } else { Vec::new() };
            Test { line: *line, kind: *kind, members }
        })
        .collect();
    let mut seen = HashSet::new();
    let written = writes.into_iter().map(|w| member(w, src, &env)).filter(|m| seen.insert(m.text.clone())).collect();
    Some(FunctionArms { name, line_start, line_end, tests, selections, written, recovered: false })
}

/// What to count as a test, and what to leave out. The default is the
/// reading the facts pass records.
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
    /// Count tests of the function's own parameters and locals beside
    /// those of struct members (`if(len >= 8)` before a read of 8 bytes).
    pub values: bool,
    /// Count a test through a local copy of a member as a test of the
    /// member; off, the local is a value of its own.
    pub copies: bool,
    /// Leave out function-like macros whose replacement calls nothing:
    /// what they stand for makes no call (`ERRCODE(e)` computes a value, a
    /// swap assigns two), as an expression written out in the arm makes
    /// none.
    pub inert: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self { guards: true, handed: false, formats: false, read_only: true, values: false, copies: true, inert: true }
    }
}

/// A call in one arm of a selection made under a test of a member, and
/// the same call in a sibling arm without one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uneven {
    pub callee: String,
    /// The member, as `key` names it.
    pub key: String,
    /// The member as the first arm that tests it reads it.
    pub member: Member,
    /// Arm, line of the call, line of the test.
    pub with: Vec<(usize, u32, u32)>,
    /// Arm, line of the call.
    pub without: Vec<(usize, u32)>,
}

/// One test of a member on the way to one call.
struct Seen {
    on: OnTheWay,
    test_line: u32,
    member: Member,
    call_line: u32,
}

/// Whether the value tested is handed to the call: the same member, or
/// a member of it.
fn handed_on(tested: &Member, tested_key: &str, handed: &[Cow<Member>], keys: &HashSet<String>) -> bool {
    keys.contains(tested_key) || handed.iter().any(|h| h.text == tested.text || h.text.strip_prefix(&tested.text).is_some_and(|rest| rest.starts_with("->") || rest.starts_with('.') || rest.starts_with('[')))
}

/// A member as a reading takes it: read through a local copy, it is the
/// member where copies count, and the local otherwise.
fn view(m: &Member, copies: bool) -> Cow<'_, Member> {
    match (copies, m.as_local()) {
        (false, Some(local)) => Cow::Owned(local),
        _ => Cow::Borrowed(m),
    }
}

/// The pairs of a selection, by callee, where an arm tests a member on
/// the way to every call of the callee in it, and a sibling arm calls
/// the callee without a test of that member anywhere on the way. A
/// member an arm tests on both sides of one condition (`if(m) f(a);
/// else f(b);`) does not decide the call there, and that arm is on
/// neither side; nor is an arm that tests only the value it hands the
/// call (`if(m->len) put(m->buf, m->len);`), unless `handed` keeps such
/// tests as deciding ones. What chooses the arm (the value switched on, the
/// conditions of a ladder up to the arm's own) is a test on the way
/// that keeps an arm off the side without, and puts none on the side
/// with: in a ladder each branch is chosen by more conditions than the
/// one before. With `read_only`, a member the function writes is none
/// of the differences; with `values`, the function's parameters and
/// locals count as members. `key` names a member for comparison across
/// arms; `callees` says which callees take a format and a variable
/// argument list, and which are macros that compute a value.
pub fn uneven(f: &FunctionArms, s: &Selection, opts: &Options, key: &dyn Fn(&Member) -> String, callees: &Callees) -> Vec<Uneven> {
    // A call that formats a message, or that is part of one, is left out,
    // and so is a macro that only computes a value.
    let formatting = |site: &Site| callees.takes_format(&site.callee) || site.formats || site.within.iter().any(|w| callees.takes_format(w));
    let computing = |site: &Site| opts.inert && !callees.acts(&site.callee);
    let mut by_callee: BTreeMap<&str, BTreeMap<usize, Vec<&Site>>> = BTreeMap::new();
    for (k, arm) in s.arms.iter().enumerate() {
        for site in arm.sites.iter().filter(|site| (opts.formats || !formatting(site)) && !computing(site)) {
            by_callee.entry(site.callee.as_str()).or_default().entry(k).or_default().push(site);
        }
    }
    // A parameter or a local counts only when asked for.
    let counted = |m: &Member| opts.values || !m.fields.is_empty();
    // The first head each member is tested in.
    let mut first_head: HashMap<String, usize> = HashMap::new();
    for (j, t) in s.heads.iter().enumerate() {
        for mem in f.tests[*t].members.iter().map(|m| view(m, opts.copies)).filter(|m| counted(m)) {
            first_head.entry(key(&mem)).or_insert(j);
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
        // Per arm: the members that decide every call (with the member as
        // read, the call's line and the test's line), and every member
        // tested on the way to some call. A test of the value a call is
        // handed decides nothing, and it is a test all the same: the arm
        // that makes it is not one without.
        let mut gating: BTreeMap<usize, BTreeMap<String, (Member, u32, u32)>> = BTreeMap::new();
        let mut tested: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        for (&k, sites) in &arms {
            let mut per_site: Vec<HashMap<String, Vec<Seen>>> = Vec::new();
            let mut any: BTreeSet<String> = BTreeSet::new();
            for site in sites {
                let handed: Vec<Cow<Member>> = site.handed.iter().map(|h| view(h, opts.copies)).collect();
                let keys: HashSet<String> = handed.iter().map(|h| key(h)).collect();
                let mut m: HashMap<String, Vec<Seen>> = HashMap::new();
                for on in &site.tests {
                    let t = &f.tests[on.test];
                    if !opts.guards && t.kind == TestKind::Guard {
                        continue;
                    }
                    for mem in t.members.iter().map(|m| view(m, opts.copies)).filter(|m| counted(m)) {
                        let kk = key(&mem);
                        any.insert(kk.clone());
                        if !opts.handed && handed_on(&mem, &kk, &handed, &keys) {
                            continue;
                        }
                        m.entry(kk).or_default().push(Seen { on: *on, test_line: t.line, member: mem.into_owned(), call_line: site.line });
                    }
                }
                per_site.push(m);
            }
            let candidates: BTreeSet<&String> = per_site.iter().flat_map(|m| m.keys()).collect();
            let mut decides: BTreeMap<String, (Member, u32, u32)> = BTreeMap::new();
            for kk in candidates {
                if !per_site.iter().all(|m| m.contains_key(kk)) {
                    continue;
                }
                let ways: Vec<&Seen> = per_site.iter().flat_map(|m| m[kk].iter()).collect();
                let both = ways.iter().any(|a| ways.iter().any(|b| a.on.test == b.on.test && a.on.holds != b.on.holds));
                if !both {
                    let first = ways[0];
                    decides.insert(kk.clone(), (first.member.clone(), first.call_line, first.test_line));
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
            let member = gating[&with[0].0][kk].0.clone();
            out.push(Uneven { callee: callee.to_string(), key: kk.clone(), member, with, without });
        }
    }
    out
}

/// The arm differences of one function in a reading: its dispatches
/// only (a `switch`, a chain of `else if`), each member named by the
/// struct it belongs to.
pub fn differences(f: &FunctionArms, types: &MemberTypes, callees: &Callees, opts: &Options) -> Vec<ArmDifference> {
    let mut out = Vec::new();
    for s in f.selections.iter().filter(|s| s.dispatch()) {
        for u in uneven(f, s, opts, &|m| types.key(m), callees) {
            let (type_name, field) = types.resolve(&u.member);
            out.push(ArmDifference {
                callee: u.callee,
                type_name,
                field,
                written: u.member.text.clone(),
                through: u.member.through.clone(),
                selection_line: s.line,
                with: u.with.iter().map(|&(k, call, test)| ArmCall { arm: s.arms[k].label.clone(), call_line: call, test_line: Some(test) }).collect(),
                without: u.without.iter().map(|&(k, call)| ArmCall { arm: s.arms[k].label.clone(), call_line: call, test_line: None }).collect(),
            });
        }
    }
    out
}

/// Turn what extraction read of each definition's selections into its
/// arm differences, now that every file's types, formats and macros are
/// known; what was read is then dropped.
pub fn record(facts: &mut crate::Facts) {
    let (arms, mut callees) = (std::mem::take(&mut facts.arms), std::mem::take(&mut facts.callees));
    if arms.is_empty() {
        return;
    }
    callees.settle();
    let types = MemberTypes::new(&facts.types, &facts.typedef_aliases);
    let opts = Options::default();
    for f in &mut facts.functions {
        if let Some(a) = arms.get(&f.id) {
            f.arm_differences = differences(a, &types, &callees, &opts);
        }
    }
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

    /// The struct a member belongs to and its field, where the tree's
    /// types say which struct that is: (`UrlState`, `upload`) for
    /// `data->state.upload`, under the name the struct's record carries,
    /// as touches are filed. Otherwise the type the access starts from,
    /// under that name too where it is a typedef of a struct of the tree,
    /// and the fields as written (`Curl_easy`, `state.upload`); with no
    /// declared type, no type at all.
    pub fn resolve(&self, m: &Member) -> (String, String) {
        let Some((last, through)) = m.fields.split_last() else { return (String::new(), m.text.clone()) };
        let Some(root_type) = &m.root_type else { return (String::new(), m.fields.join(".")) };
        let as_written = || (self.canonical(root_type), m.fields.join("."));
        let mut owner = self.canonical(root_type);
        for field in through {
            match self.members.get(&owner).and_then(|fs| fs.get(field)) {
                Some(next) if !next.is_empty() => owner = self.canonical(next),
                _ => return as_written(),
            }
        }
        if self.members.get(&owner).is_some_and(|fs| fs.contains_key(last)) {
            (owner, last.clone())
        } else {
            as_written()
        }
    }

    /// `Struct.member` where the tree's types say which struct the
    /// member is of; otherwise the declared type of the root and the
    /// fields as written; otherwise the text.
    pub fn key(&self, m: &Member) -> String {
        match self.resolve(m) {
            (t, f) if !t.is_empty() => format!("{t}.{f}"),
            _ => match &m.root {
                Some(root) if !m.fields.is_empty() => format!("{root}.{}", m.fields.join(".")),
                _ => m.text.clone(),
            },
        }
    }
}

/// The C library's functions that take a format and a variable argument
/// list (or a `va_list`).
const LIBC_FORMATS: &[&str] = &[
    "printf", "fprintf", "sprintf", "snprintf", "dprintf", "asprintf", "vprintf", "vfprintf", "vsprintf", "vsnprintf", "vdprintf", "vasprintf", "scanf", "fscanf", "sscanf", "vscanf", "vfscanf", "vsscanf", "wprintf", "fwprintf", "swprintf", "vwprintf", "vfwprintf", "vswprintf", "wscanf", "fwscanf", "swscanf", "syslog", "vsyslog", "err", "errx", "warn", "warnx", "verr", "verrx", "vwarn", "vwarnx", "error", "error_at_line",
];

/// Words of C that are followed by a parenthesis and call nothing: the
/// operators that take one (`sizeof`, `_Alignof`, `_Generic`, `typeof`),
/// statements (`if`, `while`, `return`), the preprocessor's `defined`,
/// attributes, the C library's `offsetof`, and the compiler builtins that
/// only compute a value from their arguments.
const NOT_CALLS: &[&str] = &[
    "sizeof", "_Alignof", "alignof", "__alignof__", "__alignof", "typeof", "__typeof__", "__typeof", "typeof_unqual", "_Generic", "defined", "__attribute__", "__attribute", "__extension__", "_Static_assert", "static_assert", "offsetof", "__builtin_offsetof", "__builtin_expect", "__builtin_expect_with_probability", "__builtin_constant_p", "__builtin_types_compatible_p", "__builtin_choose_expr", "if", "while", "for", "switch", "return", "do", "else", "case",
];

/// The words a cast's type may begin with.
const TYPE_WORDS: &[&str] = &["const", "volatile", "struct", "union", "enum", "signed", "unsigned", "char", "short", "int", "long", "float", "double", "void", "_Bool", "bool"];

/// Words of C after which a name or a value stands on its own: a
/// parameter written after one is no argument list (`return v`, `goto
/// out`, `static t`).
const NAME_TAKERS: &[&str] = &["return", "goto", "case", "else", "do", "typedef", "static", "extern", "register", "auto", "inline", "__inline", "__inline__", "restrict", "__restrict", "_Thread_local", "thread_local"];

/// A function-like macro's replacement as the preprocessor reads it:
/// from the end of its parameter list to the first newline that no
/// backslash continues and no block comment holds. The grammar's own
/// `value` ends where a comment inside the replacement begins, and what
/// follows the comment is read as code of the file.
fn replacement(n: Node, src: &[u8]) -> String {
    #[derive(Clone, Copy, PartialEq)]
    enum In {
        Code,
        Block,
        Line,
        Quote(u8),
    }
    let Some(params) = n.child_by_field_name("parameters") else { return String::new() };
    let from = params.end_byte();
    // A newline a backslash before it continues.
    let continued = |i: usize| (i >= 1 && src[i - 1] == b'\\') || (i >= 2 && src[i - 1] == b'\r' && src[i - 2] == b'\\');
    let (mut state, mut i) = (In::Code, from);
    while i < src.len() {
        let (c, next) = (src[i], src.get(i + 1).copied());
        match state {
            In::Block => {
                if c == b'*' && next == Some(b'/') {
                    state = In::Code;
                    i += 1;
                }
            }
            In::Quote(q) => {
                if c == b'\\' {
                    i += if next == Some(b'\r') && src.get(i + 2) == Some(&b'\n') { 2 } else { 1 };
                } else if c == q {
                    state = In::Code;
                } else if c == b'\n' {
                    break;
                }
            }
            In::Code | In::Line => {
                if c == b'\n' {
                    if !continued(i) {
                        break;
                    }
                } else if state == In::Code {
                    match c {
                        b'/' if next == Some(b'*') => {
                            state = In::Block;
                            i += 1;
                        }
                        b'/' if next == Some(b'/') => {
                            state = In::Line;
                            i += 1;
                        }
                        b'"' | b'\'' => state = In::Quote(c),
                        _ => {}
                    }
                }
            }
        }
        i += 1;
    }
    String::from_utf8_lossy(&src[from..i.min(src.len())]).into_owned()
}

/// The names a function-like macro's parameters have in its replacement;
/// `...` is `__VA_ARGS__`.
fn macro_params(n: Node, src: &[u8]) -> Vec<String> {
    let Some(params) = n.child_by_field_name("parameters") else { return Vec::new() };
    let mut c = params.walk();
    params
        .children(&mut c)
        .filter_map(|p| match p.kind() {
            "identifier" => Some(text(p, src).to_string()),
            "..." => Some("__VA_ARGS__".to_string()),
            _ => None,
        })
        .collect()
}

/// What a macro's replacement calls: identifiers followed by `(`, other
/// than the words of C that are not calls; a name followed by one of the
/// macro's parameters (`report args`, which a use writes `MACRO((fmt,
/// x))`), a parameter so followed as `(name)`; and what a parenthesised
/// expression followed by `(` calls (`(f)(x)`, `(*p)(x)`), as that
/// expression's text. A parenthesised type followed by `(` is a cast
/// (`(int)(x)`, `(uint8_t)(c)`, `(char *)(p)`); a name in parentheses
/// that may be a type or a function is taken for a call.
fn calls_in(replacement: &str, params: &[String]) -> Vec<String> {
    let code = code_of(replacement);
    let b = code.as_bytes();
    let mut out = Vec::new();
    let skip_space = |from: usize| {
        let mut j = from;
        while j < b.len() && (b[j] == b' ' || b[j] == b'\t' || b[j] == b'\\' || b[j] == b'\n' || b[j] == b'\r') {
            j += 1;
        }
        j
    };
    let next_open = |from: usize| {
        let j = skip_space(from);
        j < b.len() && b[j] == b'('
    };
    // The identifier that comes next, if one does.
    let next_word = |from: usize| {
        let j = skip_space(from);
        let mut k = j;
        while k < b.len() && (b[k].is_ascii_alphanumeric() || b[k] == b'_') {
            k += 1;
        }
        (k > j && !b[j].is_ascii_digit()).then(|| &code[j..k])
    };
    let is_param = |w: &str| params.iter().any(|p| p == w);
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_alphabetic() || b[i] == b'_' {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let word = &code[start..i];
            if next_open(i) {
                if !NOT_CALLS.contains(&word) {
                    out.push(word.to_string());
                }
            } else if next_word(i).is_some_and(is_param) {
                if is_param(word) {
                    out.push(format!("({word})"));
                } else if ![NOT_CALLS, TYPE_WORDS, NAME_TAKERS].iter().any(|l| l.contains(&word)) {
                    out.push(word.to_string());
                }
            }
        } else if b[i] == b')' && next_open(i + 1) {
            // The group this parenthesis closes.
            let mut depth = 0usize;
            let mut open = None;
            for j in (0..i).rev() {
                match b[j] {
                    b')' => depth += 1,
                    b'(' if depth == 0 => {
                        open = Some(j);
                        break;
                    }
                    b'(' => depth -= 1,
                    _ => {}
                }
            }
            let inner = open.map(|o| code[o + 1..i].trim()).unwrap_or("");
            let word = |w: &str| !w.is_empty() && w.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
            let first = inner.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
            let cast = inner.ends_with('*') || TYPE_WORDS.contains(&first) || (word(inner) && inner.ends_with("_t"));
            // A group after a name is that name's arguments, a call already
            // counted (`f(a)(b)`), or a statement's condition (`if (x)
            // (void)0`); after a word that takes an expression it is one.
            let before = open.map(|o| code[..o].trim_end()).unwrap_or("");
            let word_before = before.rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).next().unwrap_or("");
            let arguments = !word_before.is_empty() && !matches!(word_before, "return" | "case" | "do" | "else");
            if !cast && !arguments {
                out.push(format!("({inner})"));
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

/// What the tree says of the names it calls. Which names take a format
/// and a variable argument list: functions declared with a character
/// pointer before `...` or a `va_list`, names defined as another such
/// name, callees that at most of their calls in the tree are handed a
/// string with a conversion and arguments after it (one call that copies
/// the text `"%s"` makes no formatter), and the macros whose replacement
/// calls one, which format a message whatever they take (`#define
/// check() log("at %d", __LINE__)`). And which names are function-like
/// macros that call nothing: their replacement computes or assigns a value
/// from the arguments (`#define ERRCODE(e) (-(e))`) or is empty, directly
/// or through other such macros, and no definition or prototype of the
/// tree outside a body has the name.
#[derive(Debug, Clone)]
pub struct Callees {
    formats: HashSet<String>,
    /// Per function-like macro: what its replacements call, every
    /// definition of the name together.
    macros: HashMap<String, Vec<String>>,
    aliases: HashMap<String, String>,
    /// Per callee: its calls, and those handed a format.
    calls: HashMap<String, (u32, u32)>,
    /// Names the tree declares or defines as functions.
    declared: HashSet<String>,
    /// Function-like macros that call nothing (`settle`).
    inert: HashSet<String>,
}

impl Default for Callees {
    fn default() -> Self {
        Self { formats: LIBC_FORMATS.iter().map(|s| s.to_string()).collect(), macros: HashMap::new(), aliases: HashMap::new(), calls: HashMap::new(), declared: HashSet::new(), inert: HashSet::new() }
    }
}

impl Callees {
    /// Read one parsed file. A function body, and what error recovery
    /// could not place, is read for its calls and its macros only: a
    /// declarator there declares nothing (`else return ERRCODE(EINVAL);`
    /// after a directive inside an `else if` chain reads as a declaration
    /// of `ERRCODE`).
    pub fn read(&mut self, src: &[u8], root: Node) {
        let mut bodies: HashSet<usize> = HashSet::new();
        walk(root, &mut |n| {
            if bodies.contains(&n.id()) || n.kind() == "ERROR" {
                walk(n, &mut |x| {
                    self.read_use(x, src);
                    true
                });
                return false;
            }
            match n.kind() {
                "function_definition" => {
                    bodies.extend(n.child_by_field_name("body").map(|b| b.id()));
                }
                "function_declarator" => self.read_declarator(n, src),
                _ => self.read_use(n, src),
            }
            true
        });
    }

    /// A function the tree declares or defines: whether it takes a format
    /// and a variable argument list.
    fn read_declarator(&mut self, n: Node, src: &[u8]) {
        let name = macro_wrapped_name(n, src).or_else(|| n.child_by_field_name("declarator").and_then(|d| declarator_name(d, src)));
        if let (Some(name), Some(params)) = (name, n.child_by_field_name("parameters")) {
            let ps = kids(params);
            let n_ps = ps.len();
            let char_pointer = |p: &Node| p.kind() == "parameter_declaration" && p.child_by_field_name("type").is_some_and(|t| matches!(base_type(text(t, src)).as_str(), "char" | "wchar_t")) && p.child_by_field_name("declarator").is_some_and(|d| text(d, src).contains('*'));
            let va_list = |p: &Node| p.kind() == "parameter_declaration" && p.child_by_field_name("type").is_some_and(|t| text(t, src).trim() == "va_list");
            let variadic = n_ps >= 2 && (ps[n_ps - 1].kind() == "variadic_parameter" || va_list(&ps[n_ps - 1])) && char_pointer(&ps[n_ps - 2]);
            if variadic {
                self.formats.insert(name.clone());
            }
            self.declared.insert(name);
        }
    }

    /// A macro's definition, or a call.
    fn read_use(&mut self, n: Node, src: &[u8]) {
        match n.kind() {
            "preproc_function_def" => {
                if let Some(name) = n.child_by_field_name("name") {
                    // A macro with nothing after its parameters calls nothing.
                    let calls = calls_in(&replacement(n, src), &macro_params(n, src));
                    self.macros.entry(text(name, src).to_string()).or_default().extend(calls);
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
    }

    /// Take the callees used as formatters, then follow macros and
    /// aliases to what they call, until nothing changes; then find the
    /// macros that call nothing.
    pub fn settle(&mut self) {
        for (c, (all, formatted)) in &self.calls {
            if *formatted * 2 > *all {
                self.formats.insert(c.clone());
            }
        }
        loop {
            let mut grew = false;
            for (m, calls) in &self.macros {
                if !self.formats.contains(m) && calls.iter().any(|c| self.formats.contains(c)) {
                    self.formats.insert(m.clone());
                    grew = true;
                }
            }
            for (a, target) in &self.aliases {
                if !self.formats.contains(a) && self.formats.contains(target) {
                    self.formats.insert(a.clone());
                    grew = true;
                }
            }
            if !grew {
                break;
            }
        }
        self.inert.clear();
        loop {
            let more: Vec<String> = self.macros.iter().filter(|(m, calls)| !self.inert.contains(*m) && !self.declared.contains(*m) && calls.iter().all(|c| self.inert.contains(c))).map(|(m, _)| m.clone()).collect();
            if more.is_empty() {
                break;
            }
            self.inert.extend(more);
        }
    }

    pub fn takes_format(&self, name: &str) -> bool {
        self.formats.contains(name)
    }

    /// Whether a call of the name does something: anything but a macro
    /// that only computes a value.
    pub fn acts(&self, name: &str) -> bool {
        !self.inert.contains(name)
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

    fn callees_of(src: &str) -> Callees {
        let tree = parse(Lang::C, src.as_bytes()).unwrap();
        let mut f = Callees::default();
        f.read(src.as_bytes(), tree.root_node());
        f.settle();
        f
    }

    /// (callee, member, arms with, arms without) for every uneven pair of
    /// a source, in every selection.
    fn pairs(src: &str, opts: Options) -> Vec<(String, String, Vec<String>, Vec<String>)> {
        let facts = crate::extract::extract_texts(&[(PathBuf::from("a.c"), src.as_bytes().to_vec())]);
        let types = MemberTypes::new(&facts.types, &facts.typedef_aliases);
        let callees = callees_of(src);
        let mut out = Vec::new();
        for f in arms_of(src) {
            for s in &f.selections {
                for u in uneven(&f, s, &opts, &|m| types.key(m), &callees) {
                    let names = |ks: Vec<usize>| ks.into_iter().map(|k| s.arms[k].label.clone()).collect::<Vec<_>>();
                    out.push((u.callee.clone(), u.key.clone(), names(u.with.iter().map(|w| w.0).collect()), names(u.without.iter().map(|w| w.0).collect())));
                }
            }
        }
        out
    }

    fn named(found: Vec<(String, String, Vec<String>, Vec<String>)>) -> Vec<String> {
        found.into_iter().map(|p| format!("{} {} {:?} {:?}", p.0, p.1, p.2, p.3)).collect()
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
        // With the format callee kept, and the members the function writes, it is one more pair: tested on the way in one arm, not in the default.
        let kept = pairs(DISPATCH, Options { formats: true, read_only: false, ..Options::default() });
        assert!(kept.iter().any(|p| p.0 == "fail" && p.1 == "conn.retries"), "{kept:?}");
        assert!(callees_of(DISPATCH).takes_format("fail") && callees_of(DISPATCH).takes_format("report"));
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

    /// An arm that tests the value it hands the call does not decide the
    /// call by it, and it does test it: it is on neither side, and only
    /// the arm with no test at all is without one.
    #[test]
    fn an_arm_that_tests_what_it_hands_on_is_not_without_the_test() {
        let src = r#"
struct msg { char *buf; char *other; unsigned len; };
void put(char *p, unsigned n);
void step(struct msg *m, int kind)
{
  switch(kind) {
  case 1:
    if(m->len > 0)
      put(m->buf, m->len);
    break;
  case 2:
    if(m->len > 0)
      put(m->other, 4);
    break;
  case 3:
    put(m->other, 8);
    break;
  }
}
"#;
        assert_eq!(named(pairs(src, Options::default())), vec![r#"put msg.len ["case 2"] ["case 3"]"#]);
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
        assert!(ladder.dispatch(), "a chain of conditions is a dispatch");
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
    /// elsewhere, and the facts' reading leaves it out.
    #[test]
    fn what_the_function_keeps_is_left_out() {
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
        assert_eq!(
            named(pairs(src, Options { read_only: false, ..Options::default() })),
            vec![
                r#"go_state mode.sending ["case 2"] ["case 1"]"#,
                r#"send_block conn.retries ["case 2"] ["case 1", "case 3"]"#,
                r#"send_block conn.retry_max ["case 2"] ["case 1", "case 3"]"#,
                r#"send_block mode.sending ["case 1"] ["case 2", "case 3"]"#,
            ]
        );
        // The counter goes, its limit (only read here) stays.
        assert_eq!(named(pairs(src, Options::default())), vec![r#"go_state mode.sending ["case 2"] ["case 1"]"#, r#"send_block conn.retry_max ["case 2"] ["case 1", "case 3"]"#, r#"send_block mode.sending ["case 1"] ["case 2", "case 3"]"#]);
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
        assert_eq!(named(pairs(src, Options::default())), vec![r#"memcpy blk.kind ["case 2"] ["case 1", "case 3"]"#]);
        assert_eq!(named(pairs(src, Options { values: true, ..Options::default() })), vec![r#"memcpy blk.kind ["case 2"] ["case 1", "case 3"]"#, r#"memcpy length ["case 1", "case 3"] ["case 2"]"#]);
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

    /// A local that holds a copy of a member is that member wherever it
    /// is tested: an arm that tests the copy tests the member, on both
    /// sides of a pair. A local given anything else, stepped, added to or
    /// declared twice is a value of its own.
    #[test]
    fn a_test_through_a_local_copy_of_a_member_is_a_test_of_the_member() {
        let src = r#"
struct req { int upload; int mode; int size; };
struct conn { struct req *req; int n; };
int start_tx(struct conn *c);
int start_rx(struct conn *c);
int on_reply(struct conn *c, int event)
{
  int upload = (int)c->req->upload;
  switch(event) {
  case R_OACK:
    if(upload)
      return start_tx(c);
    return start_rx(c);
  case R_ACK:
    if(!c->req->upload)
      return 1;
    return start_tx(c);
  case R_DATA:
    return start_rx(c);
  }
  return 0;
}
"#;
        // The arm that tests the copy is the one that checks the direction.
        assert_eq!(named(pairs(src, Options::default())), vec![r#"start_rx req.upload ["case R_OACK"] ["case R_DATA"]"#]);
        // Counted as a value of its own, the copy hid the check where it
        // is made and made the arm that checks it look like the one that does not.
        assert_eq!(named(pairs(src, Options { copies: false, ..Options::default() })), vec![r#"start_tx req.upload ["case R_ACK"] ["case R_OACK"]"#]);
        let f = &arms_of(src)[0];
        let tested: Vec<(&str, Option<&str>)> = f.tests.iter().flat_map(|t| t.members.iter()).map(|m| (m.text.as_str(), m.through.as_deref())).collect();
        assert!(tested.contains(&("c->req->upload", Some("upload"))) && tested.contains(&("c->req->upload", None)), "{tested:?}");

        // Assigned later, it is a copy as well; given something else, stepped, or declared twice, it is not.
        let later = src.replace("int upload = (int)c->req->upload;", "int upload;\n  upload = c->req->upload;");
        assert_eq!(named(pairs(&later, Options::default())), vec![r#"start_rx req.upload ["case R_OACK"] ["case R_DATA"]"#]);
        for spoil in ["upload = c->n;", "upload++;", "upload += 1;", "use(&upload);", "{ int upload = 2; use(upload); }"] {
            let spoiled = src.replace("  switch(event) {", &format!("  {spoil}\n  switch(event) {{"));
            assert_eq!(named(pairs(&spoiled, Options::default())), vec![r#"start_tx req.upload ["case R_ACK"] ["case R_OACK"]"#], "{spoil}");
        }
    }

    /// A function-like macro whose replacement calls nothing computes a
    /// value: it is no action, and two arms that return it differ in
    /// nothing they do. A macro that calls something, a name the tree
    /// defines as a function too, and a call through a parenthesised
    /// expression stay actions. The replacement is read as the
    /// preprocessor reads it, past the comments in it, and a call through
    /// a parameter (`report args`, used as `DPRINT(("%d", n))`) is a call.
    #[test]
    fn a_macro_that_calls_nothing_is_no_action() {
        let src = r#"
#define AVERROR(e) (-(e))
#define FFMIN(a, b) ((a) > (b) ? (b) : (a))
#define STRCONST(x) x, sizeof(x) - 1
#define MKTAG(a, b) ((unsigned)(a) | ((b) << 8))
#define UNUSED(x)
#define ERR_OF(e) AVERROR(FFMIN(e, 4)) /* calls nothing: see AVERROR() */
#define CHECKED(x) do { if (!(x)) fail_now(); } while (0)
#define CALL(f, x) (f)(x)
#define TWICE(x) helper(x)
#define helper(x) ((x) * 2)
struct ctx { int width; int max; };
int helper(int x);
int fail_now(void);
int decode(struct ctx *c, int type)
{
  switch(type) {
  case 1:
    if(c->width > c->max)
      return AVERROR(22);
    return ERR_OF(5);
  case 2:
    return AVERROR(38);
  case 3:
    return ERR_OF(1);
  }
  return 0;
}
#define STEP(r) do { \
    if ((r) < 0) { /* not fatal here */ \
        return (r); \
    } \
    fail_now(); \
} while (0)
#define DPRINT(args) if (verbose) report args
#define WIDE(x) /* a comment that
   runs on */ helper(x)
#define TRACED(x) helper(x) // it's traced
#define RET(v) return v
#define JUMP(l) goto l
int report(const char *fmt, ...);
"#;
        let callees = callees_of(src);
        let more: Vec<&str> = ["STEP", "DPRINT", "WIDE", "TRACED", "RET", "JUMP"].into_iter().filter(|n| callees.acts(n)).collect();
        assert_eq!(more, vec!["STEP", "DPRINT", "WIDE", "TRACED"]);
        assert!(callees.takes_format("DPRINT"), "a debug print of the C89 idiom formats through its call");
        let acts: Vec<&str> = ["AVERROR", "FFMIN", "STRCONST", "MKTAG", "UNUSED", "ERR_OF", "CHECKED", "CALL", "TWICE", "helper", "fail_now", "memcpy"].into_iter().filter(|n| callees.acts(n)).collect();
        assert_eq!(acts, vec!["CHECKED", "CALL", "TWICE", "helper", "fail_now", "memcpy"]);
        assert_eq!(pairs(src, Options::default()), vec![]);
        assert_eq!(
            named(pairs(src, Options { inert: false, ..Options::default() })),
            vec![r#"AVERROR ctx.max ["case 1"] ["case 2"]"#, r#"AVERROR ctx.width ["case 1"] ["case 2"]"#, r#"ERR_OF ctx.max ["case 1"] ["case 3"]"#, r#"ERR_OF ctx.width ["case 1"] ["case 3"]"#]
        );
        assert_eq!(calls_in("((int)(x) + (uint8_t)(y) + (char *)(z) + (struct s *)(p))", &[]), Vec::<String>::new());
        assert_eq!(calls_in("(f)(x) + (*fp)(y) + (s->cb)(z) + g(1)(2)", &[]), vec!["(f)", "(*fp)", "(s->cb)", "g"]);
        assert_eq!(calls_in("do { return (f)(x); } while (0)", &[]), vec!["(f)"]);
        assert_eq!(calls_in("do { if (x) (void)0; } while (0) /* f(x) */ \"g(y)\"", &[]), Vec::<String>::new());
    }

    /// A name is a function of the tree where a definition or a prototype
    /// declares it, not where error recovery reads a declarator in a body:
    /// a directive that splits an `else if` chain leaves the last `else`
    /// on its own, and `return INERT(EINVAL);` after it reads as a
    /// declaration of `INERT`.
    #[test]
    fn a_declarator_read_in_a_body_declares_no_function() {
        let src = "#define INERT(e) (-(e))\nstruct ctx { int a; };\nint pick(struct ctx *c, int k)\n{\n    if (k)\n        c->a = 2;\n#ifdef TWO\n    else if (k > 2)\n        c->a = 3;\n#endif\n    else\n        return INERT(EINVAL);\n    return 0;\n}\n";
        let tree = parse(Lang::C, src.as_bytes()).unwrap();
        let mut in_body = 0;
        walk(tree.root_node(), &mut |n| {
            in_body += usize::from(n.kind() == "function_declarator" && text(n, src.as_bytes()) == "INERT(EINVAL)");
            true
        });
        assert_eq!(in_body, 1, "the grammar reads the call as a declarator");
        assert!(!callees_of(src).acts("INERT"));
        assert!(callees_of(&format!("{src}int INERT(int e);\n")).acts("INERT"), "a prototype at file scope declares a function of the name");
    }

    #[test]
    fn conversions_and_format_takers_are_known() {
        assert!(has_conversion("\"%s\"") && has_conversion("\"%-*.*s\"") && has_conversion("\"%zu items\"") && has_conversion("\"a%lld\""));
        assert!(!has_conversion("\"100%%\"") && !has_conversion("\"plain\"") && !has_conversion("\"%\""));
        let src = "int logv(int level, const char *fmt, va_list ap);\nvoid trace(void *ctx, const char *fmt, ...);\nint opener(const char *path, int flags, ...);\n#define TRACE(ctx, ...) do { if(ctx) trace(ctx, __VA_ARGS__); } while(0)\n#define LOGV logv\n#define WRAP(x, ...) other(x)\n#define here() TRACE(0, \"at %d\", __LINE__)\nvoid use(char *b) { show(\"%d items\", 3); show2(\"%d\"); copy(b, \"%s\", 3); copy(b, b + 4, 4); copy(b, b + 8, 4); }\n";
        let f = callees_of(src);
        let yes: Vec<&str> = ["logv", "trace", "TRACE", "LOGV", "show", "printf", "here"].into_iter().filter(|n| f.takes_format(n)).collect();
        assert_eq!(yes, vec!["logv", "trace", "TRACE", "LOGV", "show", "printf", "here"]);
        // One call of three that copies the text of a conversion makes no formatter.
        assert!(!f.takes_format("opener") && !f.takes_format("WRAP") && !f.takes_format("show2") && !f.takes_format("copy"));
    }

    /// What the facts pass keeps of a definition: its dispatches in which
    /// two arms share a callee. An `if` with an `else` is one decision with
    /// two sides, and a switch whose arms call different things holds no
    /// difference.
    #[test]
    fn the_facts_pass_keeps_the_dispatches_that_can_differ() {
        let src = "struct s { int on; };\nvoid f(struct s *p);\nvoid g(struct s *p);\nvoid two(struct s *p, int k) { if(k) { if(p->on) f(p); } else f(p); }\nvoid apart(struct s *p, int k) { switch(k) { case 1: if(p->on) f(p); break; case 2: g(p); break; } }\nvoid shared(struct s *p, int k) { if(k) { f(p); } switch(k) { case 1: if(p->on) f(p); break; case 2: f(p); break; } }\n";
        let tree = parse(Lang::C, src.as_bytes()).unwrap();
        let mut kept = Vec::new();
        walk(tree.root_node(), &mut |n| {
            if n.kind() == "function_definition" {
                kept.extend(of_definition(n, src.as_bytes()).map(|f| (f.name.clone(), f.selections.len(), f.selections[0].kind)));
                return false;
            }
            true
        });
        assert_eq!(kept, vec![("shared".to_string(), 1, SelectionKind::Switch)]);
    }

    /// Through the facts pass: the differences are recorded with the
    /// function, the member under the name its struct's record carries
    /// (through a typedef), the arms by their labels and lines; and what
    /// extraction read is dropped. A definition the grammar loses is read
    /// again on its own and has its differences on the lines of its file.
    #[test]
    fn the_facts_pass_records_each_functions_differences() {
        let src = DISPATCH.replace("struct session { struct request req; };", "typedef struct request request_t;\nstruct session { request_t req; };");
        let path = PathBuf::from("lib/a.c");
        let mut facts = crate::extract::extract_texts(&[(path.clone(), src.as_bytes().to_vec())]);
        assert_eq!(facts.arms.len(), 1, "only the function with a dispatch that can differ is kept");
        crate::finalize(&mut facts, &ngnomes_core::domain::SourceInventory { sources: vec![path], ..Default::default() }, &crate::FactsOptions::default());
        assert!(facts.arms.is_empty());
        let f = facts.functions.iter().find(|f| f.name == "on_first_reply").unwrap();
        let line = |needle: &str| src.lines().position(|l| l.contains(needle)).unwrap() as u32 + 1;
        assert_eq!(
            f.arm_differences,
            vec![
                ArmDifference { callee: "start_receive".into(), type_name: "request".into(), field: "sending".into(), written: "s->req.sending".into(), through: None, selection_line: line("switch(reply)"), with: vec![ArmCall { arm: "case R_OPTIONS".into(), call_line: line("result = start_receive"), test_line: Some(line("if(s->req.sending)")) }], without: vec![ArmCall { arm: "case R_DATA".into(), call_line: line("result = start_receive") + 7, test_line: None }] },
                ArmDifference { callee: "start_send".into(), type_name: "request".into(), field: "sending".into(), written: "s->req.sending".into(), through: None, selection_line: line("switch(reply)"), with: vec![ArmCall { arm: "case R_OPTIONS".into(), call_line: line("result = start_send"), test_line: Some(line("if(s->req.sending)")) }], without: vec![ArmCall { arm: "case R_ACK".into(), call_line: line("result = start_send") + 7, test_line: None }] },
            ]
        );
        assert!(facts.functions.iter().filter(|g| g.name != "on_first_reply").all(|g| g.arm_differences.is_empty()));

        // Braces that balance only branch by branch: the grammar gives up, and the function is read again on its own.
        let lost = "struct mode { int sending; };\nstruct conn { struct mode *m; };\nint go(struct conn *c);\nint step(struct conn *c, int event, int m)\n{\n#ifdef A\n  if(m) {\n#else\n  if(!m) {\n#endif\n    switch(event) {\n    case 1:\n      if(c->m->sending)\n        go(c);\n      break;\n    case 2:\n      go(c);\n      break;\n    }\n  }\n  return 0;\n}\n";
        let path = PathBuf::from("lib/b.c");
        let mut facts = crate::extract::extract_texts(&[(path.clone(), lost.as_bytes().to_vec())]);
        assert!(facts.recovered_functions > 0 && facts.arms.values().all(|a| a.recovered));
        crate::finalize(&mut facts, &ngnomes_core::domain::SourceInventory { sources: vec![path], ..Default::default() }, &crate::FactsOptions::default());
        let step = facts.functions.iter().find(|f| f.name == "step").unwrap();
        assert_eq!(step.arm_differences.iter().map(|d| (d.callee.as_str(), d.member(), d.selection_line, d.with[0].test_line, d.without[0].call_line)).collect::<Vec<_>>(), vec![("go", "mode.sending".to_string(), 11, Some(13), 17)]);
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
                let u = uneven(&fs[0], s, &Options::default(), &|m| m.text.clone(), &Callees::default());
                (s.arms.len(), u.len(), u.first().map(|u| u.without.len()))
            })
            .unwrap()
            .join()
            .expect("no stack overflow");
        assert_eq!(found, (arms, 1, Some(arms - 1)));
    }
}
