//! A shell text read the way a shell reads it, as far as where a
//! program's output goes depends on it (`super::output_taken`): words
//! with their quotes and escapes, comments, here-documents, command and
//! process substitutions, pipelines and lists, groups and subshells, `if`,
//! `while`, `until`, `for`, `case` and functions, and every redirection
//! with the descriptor it names, in the order the shell applies them.
//! Nothing is expanded: a word is its text with the quotes gone, and a
//! substitution is the text it runs. The reading keeps its own count of
//! how deep it is, and a text nested deeper than `MAX_DEPTH` is not read:
//! the screen says so rather than passing what it did not read.

use std::collections::HashMap;

use crate::tools::REPRO_DIR;

/// How deep the reading goes: groups, loops, substitutions, and the texts
/// that `sh -c`, `eval`, scripts and functions hand on.
const MAX_DEPTH: usize = 32;

/// How many commands the walk visits, a loop's twice: nested loops would
/// otherwise cost the screen twice as much at each level.
const MAX_STEPS: usize = 100_000;

/// The work directory of the containers runs are made in.
const WORKDIR: &str = crate::portable::CONTAINER_WORKDIR;

/// Programs that run the shell text or the script they are given.
const SHELLS: &[&str] = &["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "posh"];

/// A word that only starts the command after it: its options that take
/// the next word as their argument, and how many words it takes before
/// the command (a duration, a CPU mask, a priority, an architecture).
struct Prefix {
    name: &'static str,
    takes: &'static [&'static str],
    before: usize,
}

const fn prefix(name: &'static str, takes: &'static [&'static str], before: usize) -> Prefix {
    Prefix { name, takes, before }
}

/// The words that start the command after them: the shell's own, and the
/// programs that run a command as it is, under a time bound, a scheduling
/// policy, a memory placement, a limit, a personality, a tracer or a
/// debugger. The program they start writes to their own output.
const PREFIXES: &[Prefix] = &[
    prefix("exec", &["-a"], 0),
    prefix("env", &["-u", "-C", "-S", "--unset", "--chdir", "--split-string"], 0),
    prefix("time", &["-f", "-o", "--format", "--output"], 0),
    prefix("timeout", &["-s", "-k", "--signal", "--kill-after"], 1),
    prefix("stdbuf", &["-i", "-o", "-e", "--input", "--output", "--error"], 0),
    prefix("setsid", &[], 0),
    prefix("nice", &["-n", "--adjustment"], 0),
    prefix("nohup", &[], 0),
    prefix("xargs", &["-I", "-n", "-P", "-d", "-a", "-L", "-s", "-E", "--max-args", "--max-procs", "--delimiter", "--arg-file", "--max-lines", "--max-chars", "--replace"], 0),
    prefix("command", &[], 0),
    prefix("builtin", &[], 0),
    prefix("!", &[], 0),
    prefix("taskset", &[], 1),
    prefix("chrt", &["-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"], 1),
    prefix("ionice", &["-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"], 0),
    prefix("numactl", &["-i", "-p", "-m", "-N", "-C", "-S", "-f", "-L", "-o", "-M", "-I", "--interleave", "--preferred", "--membind", "--cpunodebind", "--physcpubind", "--shm", "--file", "--length", "--offset", "--shmmode", "--shmid"], 0),
    prefix("prlimit", &["-p", "-o", "--pid", "--output"], 0),
    prefix("setarch", &[], 1),
    prefix("linux32", &[], 0),
    prefix("linux64", &[], 0),
    prefix("unbuffer", &[], 0),
    prefix("strace", &["-o", "-e", "-p", "-s", "-u", "-E", "-a", "-b", "-I", "-O", "-S", "-P", "-X", "-U", "--output"], 0),
    prefix("ltrace", &["-o", "-e", "-p", "-s", "-u", "-a", "-n", "-A", "-D", "-F", "-l", "-x", "-w", "--output"], 0),
    prefix("valgrind", &[], 0),
    prefix("gdb", &["-ex", "-iex", "-x", "-ix", "-eix", "-eiex", "-p", "-c", "-d", "-cd", "-s", "-e", "-se", "-tty", "-D", "--eval-command", "--init-eval-command", "--command", "--init-command", "--pid", "--core", "--directory", "--cd", "--symbols", "--exec", "--tty", "--data-directory"], 0),
    prefix("lldb", &["-o", "-O", "-s", "-S", "-k", "-K", "-a", "-c", "-p", "-n", "--one-line", "--one-line-before-file", "--source", "--source-before-file", "--arch", "--core", "--attach-pid", "--attach-name"], 0),
];

/// The dynamic loader, run as a program (`/lib64/ld-linux-x86-64.so.2 ./r`),
/// starts the program it is given.
const LOADER: Prefix = prefix("ld.so", &["--library-path", "--preload", "--audit", "--argv0", "--inhibit-rpath", "--glibc-hwcaps-prepend", "--glibc-hwcaps-mask"], 0);

/// The prefix a command word is, by its name.
fn prefix_of(word: &str) -> Option<&'static Prefix> {
    let name = base(word);
    let loader = name == "ld.so" || name.starts_with("ld-linux") || name.starts_with("ld-musl-") || name.starts_with("ld64.so");
    PREFIXES.iter().find(|p| p.name == name).or(loader.then_some(&LOADER))
}

/// Whether a command word starts another program or runs a shell's text:
/// a shell, or a word that starts the command after it.
pub(super) fn starts_another(word: &str) -> bool {
    SHELLS.contains(&base(word)) || prefix_of(word).is_some()
}

/// A word as the shell reads it.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Word {
    /// The text with quotes and backslashes gone; a substitution as written.
    pub text: String,
    /// What the word runs as it is expanded.
    pub subs: Vec<Sub>,
}

/// A command a word runs as it is expanded.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Sub {
    /// `$(…)` or `` `…` ``: its output becomes the word's text.
    Capture(String),
    /// `<(…)`: the command reads its output from the path the word becomes.
    Feeds(String),
    /// `>(…)`: it reads what the command writes to the path the word becomes.
    Takes(String),
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(Word),
    /// `;` `&` `&&` `||` `|` `|&` `(` `)` `;;` `;&` `;;&`, and a line's end.
    Op(&'static str),
    /// A redirection, with the descriptor written before it.
    Redir(Option<usize>, &'static str),
}

/// A command.
#[derive(Debug, Clone)]
pub(super) enum Node {
    Simple { words: Vec<Word>, redirs: Vec<Redir> },
    /// A subshell, a group, `if`, a loop or `case`: what it says it is,
    /// the lists inside, the words it expands (`for`'s list, `case`'s
    /// subject), the redirections after it, and whether it runs its
    /// lists more than once.
    Compound { kind: &'static str, lists: Vec<List>, words: Vec<Word>, redirs: Vec<Redir>, looped: bool },
    Function { name: String, body: Box<Node> },
}

#[derive(Debug, Clone)]
pub(super) struct Redir {
    pub fd: Option<usize>,
    pub op: &'static str,
    pub target: Word,
}

/// Commands joined by pipes; `both[k]` when the pipe after the `k`th is
/// `|&`, which hands on its errors too.
#[derive(Debug, Clone, Default)]
pub(super) struct Pipeline {
    pub nodes: Vec<Node>,
    pub both: Vec<bool>,
}

pub(super) type List = Vec<Pipeline>;

// ---- words ---------------------------------------------------------------

struct Lexer {
    s: Vec<char>,
    i: usize,
    toks: Vec<Tok>,
    /// Here-documents whose bodies start at the next line: the token of
    /// the delimiter, the delimiter, whether leading tabs are stripped,
    /// and whether the delimiter was quoted (a quoted one's body is data).
    pending: Vec<(usize, String, bool, bool)>,
}

fn lex(text: &str) -> Vec<Tok> {
    let mut l = Lexer { s: text.chars().collect(), i: 0, toks: Vec::new(), pending: Vec::new() };
    l.run();
    l.toks
}

impl Lexer {
    fn at(&self, k: usize) -> Option<char> {
        self.s.get(self.i + k).copied()
    }

    fn starts(&self, p: &str) -> bool {
        p.chars().enumerate().all(|(k, c)| self.at(k) == Some(c))
    }

    fn text(&self, from: usize, to: usize) -> String {
        self.s[from.min(self.s.len())..to.min(self.s.len())].iter().collect()
    }

    fn run(&mut self) {
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' | '\r' => self.i += 1,
                '\\' if self.at(1) == Some('\n') => self.i += 2,
                '\n' => {
                    self.i += 1;
                    self.toks.push(Tok::Op("\n"));
                    self.heredocs();
                }
                // A comment, at the start of a word.
                '#' => {
                    while self.at(0).is_some_and(|c| c != '\n') {
                        self.i += 1;
                    }
                }
                '<' | '>' if self.at(1) == Some('(') => {
                    let w = self.word();
                    self.toks.push(Tok::Word(w));
                }
                '<' | '>' => self.redirection(None),
                ';' | '&' | '|' | '(' | ')' => self.operator(),
                d if d.is_ascii_digit() && self.fd_redirection() => {}
                _ => {
                    let w = self.word();
                    self.toks.push(Tok::Word(w));
                }
            }
        }
    }

    fn operator(&mut self) {
        for op in ["&>>", "&>"] {
            if self.starts(op) {
                self.i += op.len();
                self.toks.push(Tok::Redir(None, op));
                return;
            }
        }
        // An arithmetic command runs nothing.
        if self.starts("((") {
            if let Some(end) = self.arithmetic_end(0) {
                let text = self.text(self.i, end);
                self.i = end;
                self.toks.push(Tok::Word(Word { text, subs: Vec::new() }));
                return;
            }
        }
        for op in [";;&", ";;", ";&", "&&", "||", "|&", ";", "&", "|", "(", ")"] {
            if self.starts(op) {
                self.i += op.len();
                self.toks.push(Tok::Op(op));
                return;
            }
        }
    }

    /// A redirection with the descriptor written before it (`2>&1`).
    fn fd_redirection(&mut self) -> bool {
        let mut k = 0;
        while self.at(k).is_some_and(|c| c.is_ascii_digit()) {
            k += 1;
        }
        if !matches!(self.at(k), Some('<' | '>')) || self.at(k + 1) == Some('(') {
            return false;
        }
        let fd = self.text(self.i, self.i + k).parse().unwrap_or(usize::MAX);
        self.i += k;
        self.redirection(Some(fd));
        true
    }

    fn redirection(&mut self, fd: Option<usize>) {
        let Some(op) = ["<<<", "<<-", "<<", ">>", ">|", ">&", "<&", "<>", "<", ">"].into_iter().find(|o| self.starts(o)) else {
            self.i += 1;
            return;
        };
        self.i += op.len();
        self.toks.push(Tok::Redir(fd, op));
        if op == "<<" || op == "<<-" {
            // The delimiter, read now: the body starts at the next line.
            while matches!(self.at(0), Some(' ' | '\t')) {
                self.i += 1;
            }
            let start = self.i;
            let w = self.word();
            let quoted = self.text(start, self.i).contains(['\'', '"', '\\']);
            self.pending.push((self.toks.len(), w.text.clone(), op == "<<-", quoted));
            self.toks.push(Tok::Word(w));
        }
    }

    /// The bodies of the here-documents the line just ended opened. An
    /// unquoted delimiter's body is expanded: what it substitutes runs.
    fn heredocs(&mut self) {
        for (tok, delimiter, strip, quoted) in std::mem::take(&mut self.pending) {
            let mut body = String::new();
            while self.i < self.s.len() {
                let end = (self.i..self.s.len()).find(|&k| self.s[k] == '\n').unwrap_or(self.s.len());
                let line = self.text(self.i, end);
                self.i = (end + 1).min(self.s.len());
                if (if strip { line.trim_start_matches('\t') } else { line.as_str() }) == delimiter {
                    break;
                }
                body.push_str(&line);
                body.push('\n');
            }
            if !quoted {
                let mut inner = Lexer { s: body.chars().collect(), i: 0, toks: Vec::new(), pending: Vec::new() };
                let mut w = Word::default();
                inner.quoted(None, &mut w);
                if let Some(Tok::Word(target)) = self.toks.get_mut(tok) {
                    target.subs.extend(w.subs);
                }
            }
        }
    }

    fn word(&mut self) -> Word {
        let mut w = Word::default();
        // A process substitution.
        if let (Some(c @ ('<' | '>')), Some('(')) = (self.at(0), self.at(1)) {
            let inner = self.group(1);
            w.text = format!("{c}({inner})");
            w.subs.push(if c == '<' { Sub::Feeds(inner) } else { Sub::Takes(inner) });
            return w;
        }
        while let Some(c) = self.at(0) {
            match c {
                ' ' | '\t' | '\r' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' => break,
                '\\' => {
                    if let Some(n) = self.at(1).filter(|n| *n != '\n') {
                        w.text.push(n);
                    }
                    self.i += 2;
                }
                '\'' => {
                    self.i += 1;
                    while let Some(c) = self.at(0) {
                        self.i += 1;
                        if c == '\'' {
                            break;
                        }
                        w.text.push(c);
                    }
                }
                '"' => {
                    self.i += 1;
                    self.quoted(Some('"'), &mut w);
                }
                '$' | '`' => self.expansion(&mut w),
                _ => {
                    w.text.push(c);
                    self.i += 1;
                }
            }
        }
        w
    }

    /// Inside double quotes, or a here-document's body (`end` none):
    /// only a backslash, `$` and a backquote are special.
    fn quoted(&mut self, end: Option<char>, w: &mut Word) {
        while let Some(c) = self.at(0) {
            if Some(c) == end {
                self.i += 1;
                return;
            }
            match c {
                '\\' => match self.at(1) {
                    Some(n @ ('$' | '`' | '"' | '\\')) => {
                        w.text.push(n);
                        self.i += 2;
                    }
                    Some('\n') => self.i += 2,
                    _ => {
                        w.text.push('\\');
                        self.i += 1;
                    }
                },
                '$' | '`' => self.expansion(w),
                _ => {
                    w.text.push(c);
                    self.i += 1;
                }
            }
        }
    }

    /// `$(…)`, `` `…` ``, `$((…))`, `${…}` or a plain `$`.
    fn expansion(&mut self, w: &mut Word) {
        if self.at(0) == Some('`') {
            self.i += 1;
            let mut inner = String::new();
            while let Some(c) = self.at(0) {
                self.i += 1;
                match c {
                    '`' => break,
                    '\\' if matches!(self.at(0), Some('`' | '\\' | '$')) => {
                        inner.push(self.at(0).unwrap_or('\\'));
                        self.i += 1;
                    }
                    _ => inner.push(c),
                }
            }
            w.text.push_str(&format!("`{inner}`"));
            w.subs.push(Sub::Capture(inner));
        } else if self.starts("$((") && self.arithmetic_end(1).is_some() {
            let end = self.arithmetic_end(1).unwrap_or(self.s.len());
            w.text.push_str(&self.text(self.i, end));
            self.i = end;
        } else if self.starts("$(") {
            let inner = self.group(1);
            w.text.push_str(&format!("$({inner})"));
            w.subs.push(Sub::Capture(inner));
        } else if self.starts("${") {
            let start = self.i;
            self.i += 2;
            let mut depth = 1;
            while let Some(c) = self.at(0) {
                self.i += 1;
                match c {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            w.text.push_str(&self.text(start, self.i));
        } else {
            w.text.push('$');
            self.i += 1;
        }
    }

    /// The text between the parenthesis `offset` characters on and the one
    /// that closes it, quotes and escapes kept; past the closing one.
    fn group(&mut self, offset: usize) -> String {
        self.i += offset + 1;
        let start = self.i;
        let mut depth = 1;
        while let Some(c) = self.at(0) {
            match c {
                '\\' => self.i += 2,
                '\'' => {
                    self.i += 1;
                    while self.at(0).is_some_and(|c| c != '\'') {
                        self.i += 1;
                    }
                    self.i += 1;
                }
                '"' => {
                    self.i += 1;
                    while let Some(c) = self.at(0) {
                        self.i += if c == '\\' { 2 } else { 1 };
                        if c == '"' {
                            break;
                        }
                    }
                }
                '(' => {
                    depth += 1;
                    self.i += 1;
                }
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        let inner = self.text(start, self.i);
                        self.i += 1;
                        return inner;
                    }
                    self.i += 1;
                }
                _ => self.i += 1,
            }
        }
        self.i = self.i.min(self.s.len());
        self.text(start, self.i)
    }

    /// Where an arithmetic `((…))` that starts `offset` characters on ends.
    fn arithmetic_end(&self, offset: usize) -> Option<usize> {
        let mut k = self.i + offset + 2;
        let mut depth = 0usize;
        while k < self.s.len() {
            match self.s[k] {
                '(' => depth += 1,
                ')' if depth == 0 => return (self.s.get(k + 1) == Some(&')')).then_some(k + 2),
                ')' => depth -= 1,
                _ => {}
            }
            k += 1;
        }
        None
    }
}

// ---- commands ------------------------------------------------------------

struct Parser {
    toks: Vec<Tok>,
    k: usize,
    depth: usize,
    /// Nested deeper than the reading goes: the rest was not read.
    deep: bool,
}

/// The commands of a text, and whether it was read whole.
pub(super) fn parse(text: &str) -> (List, bool) {
    let mut p = Parser { toks: lex(text), k: 0, depth: 0, deep: false };
    let list = p.list(&[]);
    (list, !p.deep)
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.k)
    }

    /// A reserved word: an unquoted word of this text, in command position.
    fn word_is(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(x)) if x.text == w && x.subs.is_empty())
    }

    fn op_is(&self, o: &str) -> bool {
        matches!(self.peek(), Some(Tok::Op(x)) if *x == o)
    }

    fn stops(&self, stop: &[&str]) -> bool {
        stop.iter().any(|s| self.word_is(s) || self.op_is(s))
    }

    fn separators(&mut self) {
        while matches!(self.peek(), Some(Tok::Op(";" | "&" | "&&" | "||" | "\n"))) {
            self.k += 1;
        }
    }

    fn newlines(&mut self) {
        while self.op_is("\n") {
            self.k += 1;
        }
    }

    fn expect(&mut self, w: &str) {
        if self.word_is(w) || self.op_is(w) {
            self.k += 1;
        }
    }

    fn take_word(&mut self) -> Word {
        match self.peek() {
            Some(Tok::Word(w)) => {
                let w = w.clone();
                self.k += 1;
                w
            }
            _ => Word::default(),
        }
    }

    /// Pipelines up to one of `stop` (a reserved word in command position,
    /// or an operator), or the end.
    fn list(&mut self, stop: &[&str]) -> List {
        let mut out = Vec::new();
        if self.depth >= MAX_DEPTH {
            self.deep = true;
            self.k = self.toks.len();
            return out;
        }
        self.depth += 1;
        loop {
            self.separators();
            if self.peek().is_none() || self.stops(stop) {
                break;
            }
            // An operator no command starts with, outside what it closes.
            if matches!(self.peek(), Some(Tok::Op(")" | ";;" | ";&" | ";;&" | "|" | "|&"))) {
                self.k += 1;
                continue;
            }
            let before = self.k;
            out.push(self.pipeline(stop));
            if self.k == before {
                self.k += 1;
            }
        }
        self.depth -= 1;
        out
    }

    fn pipeline(&mut self, stop: &[&str]) -> Pipeline {
        let mut p = Pipeline::default();
        while self.word_is("!") || self.word_is("time") {
            self.k += 1;
        }
        p.nodes.push(self.command(stop));
        while let Some(Tok::Op(o @ ("|" | "|&"))) = self.peek() {
            let both = *o == "|&";
            self.k += 1;
            self.newlines();
            p.both.push(both);
            p.nodes.push(self.command(stop));
        }
        p
    }

    fn command(&mut self, stop: &[&str]) -> Node {
        if self.op_is("(") {
            self.k += 1;
            let body = self.list(&[")"]);
            self.expect(")");
            return self.compound("a subshell", vec![body], Vec::new(), false);
        }
        if self.word_is("{") {
            self.k += 1;
            let body = self.list(&["}"]);
            self.expect("}");
            return self.compound("a group", vec![body], Vec::new(), false);
        }
        if self.word_is("if") {
            self.k += 1;
            let mut lists = vec![self.list(&["then"])];
            self.expect("then");
            lists.push(self.list(&["elif", "else", "fi"]));
            loop {
                if self.word_is("elif") {
                    self.k += 1;
                    lists.push(self.list(&["then"]));
                    self.expect("then");
                    lists.push(self.list(&["elif", "else", "fi"]));
                } else if self.word_is("else") {
                    self.k += 1;
                    lists.push(self.list(&["fi"]));
                } else {
                    break;
                }
            }
            self.expect("fi");
            return self.compound("an `if`", lists, Vec::new(), false);
        }
        if self.word_is("while") || self.word_is("until") {
            let kind = if self.word_is("while") { "a `while` loop" } else { "an `until` loop" };
            self.k += 1;
            let test = self.list(&["do"]);
            self.expect("do");
            let body = self.list(&["done"]);
            self.expect("done");
            return self.compound(kind, vec![test, body], Vec::new(), true);
        }
        if self.word_is("for") || self.word_is("select") {
            self.k += 1;
            self.take_word();
            self.newlines();
            let mut words = Vec::new();
            if self.word_is("in") {
                self.k += 1;
                while let Some(Tok::Word(w)) = self.peek() {
                    words.push(w.clone());
                    self.k += 1;
                }
            }
            self.separators();
            self.expect("do");
            let body = self.list(&["done"]);
            self.expect("done");
            return self.compound("a `for` loop", vec![body], words, true);
        }
        if self.word_is("case") {
            self.k += 1;
            let subject = self.take_word();
            self.newlines();
            self.expect("in");
            let mut lists = Vec::new();
            loop {
                self.separators();
                if self.peek().is_none() || self.word_is("esac") {
                    break;
                }
                // The patterns, up to the parenthesis that closes them.
                while self.peek().is_some() && !self.op_is(")") {
                    self.k += 1;
                }
                self.k += 1;
                lists.push(self.list(&[";;", ";&", ";;&", "esac"]));
                if matches!(self.peek(), Some(Tok::Op(";;" | ";&" | ";;&"))) {
                    self.k += 1;
                }
            }
            self.expect("esac");
            return self.compound("a `case`", lists, vec![subject], false);
        }
        if self.word_is("function") {
            self.k += 1;
            let name = self.take_word().text;
            if self.op_is("(") {
                self.k += 1;
                self.expect(")");
            }
            return self.function(name, stop);
        }
        if let (Some(Tok::Word(w)), Some(Tok::Op("(")), Some(Tok::Op(")"))) = (self.toks.get(self.k), self.toks.get(self.k + 1), self.toks.get(self.k + 2)) {
            let name = w.text.clone();
            self.k += 3;
            return self.function(name, stop);
        }
        let (mut words, mut redirs) = (Vec::new(), Vec::new());
        loop {
            match self.peek() {
                Some(Tok::Word(_)) => words.push(self.take_word()),
                Some(Tok::Redir(..)) => redirs.push(self.redir()),
                _ => break,
            }
        }
        Node::Simple { words, redirs }
    }

    /// A function's body, as deep as a list's.
    fn function(&mut self, name: String, stop: &[&str]) -> Node {
        self.newlines();
        if self.depth >= MAX_DEPTH {
            self.deep = true;
            self.k = self.toks.len();
            return Node::Simple { words: Vec::new(), redirs: Vec::new() };
        }
        self.depth += 1;
        let body = self.command(stop);
        self.depth -= 1;
        Node::Function { name, body: Box::new(body) }
    }

    fn compound(&mut self, kind: &'static str, lists: Vec<List>, words: Vec<Word>, looped: bool) -> Node {
        let mut redirs = Vec::new();
        while matches!(self.peek(), Some(Tok::Redir(..))) {
            redirs.push(self.redir());
        }
        Node::Compound { kind, lists, words, redirs, looped }
    }

    fn redir(&mut self) -> Redir {
        let (fd, op) = match self.peek() {
            Some(Tok::Redir(fd, op)) => (*fd, *op),
            _ => (None, ">"),
        };
        self.k += 1;
        Redir { fd, op, target: self.take_word() }
    }
}

// ---- where the output goes -----------------------------------------------

/// Where an output descriptor of a command goes.
#[derive(Debug, Clone, PartialEq)]
enum Sink {
    /// The run's own output, which the harness reads.
    Run,
    /// Nowhere a command reads: `/dev/null`, a closed descriptor, a device.
    Null,
    /// Another command, as the refusal names it.
    Into(String),
    /// A pipe that ends in a program of the run: what goes into it is that
    /// program's input, as the refusal names it should a report go there.
    Feeds(String),
    /// A file, which another command may read.
    File(String),
}

/// What descriptors 0 to 9 of a command are.
type Fds = Vec<Sink>;

/// How the output of a program a run starts goes into another command, if
/// it does: `run` read as the shell reads it, with the reproducer's
/// scripts it runs (`files`, by path) and the functions it defines.
/// `built` are the outputs the build names (`-o`).
pub(super) fn taken(run: &str, files: &[(String, String)], built: &[String]) -> Option<String> {
    let mut walk = Walk { files, built, functions: HashMap::new(), calling: Vec::new(), written: Vec::new(), depth: 0, steps: 0, found: None, deep: false };
    let mut fds = vec![Sink::Null; 10];
    fds[1] = Sink::Run;
    fds[2] = Sink::Run;
    walk.text(run, &fds);
    walk.found.or_else(|| walk.deep.then(|| format!("the run nests commands more than {MAX_DEPTH} deep, or has more than {MAX_STEPS} to read with its loops (groups, loops, substitutions, `sh -c` and `eval` texts, scripts and functions), more than the screen reads, so where the output of the programs it runs goes cannot be told")))
}

struct Walk<'a> {
    files: &'a [(String, String)],
    built: &'a [String],
    functions: HashMap<String, Node>,
    /// The functions being called: one that calls itself runs nothing
    /// the first call did not.
    calling: Vec<String>,
    /// Files a program's output went to, with the program.
    written: Vec<(String, String)>,
    depth: usize,
    steps: usize,
    found: Option<String>,
    deep: bool,
}

impl Walk<'_> {
    fn text(&mut self, text: &str, fds: &Fds) {
        if self.found.is_some() {
            return;
        }
        if self.depth >= MAX_DEPTH {
            self.deep = true;
            return;
        }
        let (list, whole) = parse(text);
        self.deep |= !whole;
        self.depth += 1;
        self.list(&list, fds);
        self.depth -= 1;
    }

    fn list(&mut self, list: &List, fds: &Fds) {
        let mut current = fds.clone();
        for p in list {
            if self.found.is_some() || self.deep {
                return;
            }
            if let Some(after) = self.pipeline(p, &current) {
                current = after;
            }
        }
    }

    /// A pipeline; what `exec` alone leaves the commands after it with.
    /// A pipeline that ends in a program of the run hands that program its
    /// input, and its exit status is the program's; one that ends in a
    /// tool makes the tool's status the run's.
    fn pipeline(&mut self, p: &Pipeline, fds: &Fds) -> Option<Fds> {
        let n = p.nodes.len();
        let fed = p.nodes.last().is_some_and(|last| self.is_program(last));
        let mut after = None;
        for (k, node) in p.nodes.iter().enumerate() {
            let mut f = fds.clone();
            let piped = k + 1 < n;
            let both = piped && p.both.get(k).copied().unwrap_or(false);
            if piped {
                let what = format!("a pipe{} to `{}`", if both { " (`|&`, which takes its errors too)" } else { "" }, shown(&p.nodes[k + 1]));
                f[1] = if fed { Sink::Feeds(what) } else { Sink::Into(what) };
            }
            let exec = self.node(node, f, both);
            if n == 1 {
                after = exec;
            }
        }
        after
    }

    fn node(&mut self, node: &Node, fds: Fds, both: bool) -> Option<Fds> {
        self.steps += 1;
        if self.depth >= MAX_DEPTH || self.steps > MAX_STEPS {
            self.deep = true;
            return None;
        }
        match node {
            Node::Simple { words, redirs } => self.simple(words, redirs, fds, both),
            Node::Compound { kind, lists, words, redirs, looped } => {
                for w in words {
                    self.expand(w, &fds);
                }
                let mut f = self.redirect(redirs, fds);
                // `|&` hands on the errors after the command's own redirections.
                if both {
                    f[2] = f[1].clone();
                }
                // What its input redirection opens, every command inside it
                // reads (`while read l; do …; done < F`), a function's body
                // each time it is called.
                if let Some((file, program)) = self.read_back(&[], redirs) {
                    self.found.get_or_insert_with(|| format!("the output of `{program}` goes into `{file}`, which {kind} then reads from its input"));
                }
                self.depth += 1;
                // A loop's second round reads what its first wrote.
                for _ in 0..if *looped { 2 } else { 1 } {
                    for l in lists {
                        self.list(l, &f);
                    }
                }
                self.depth -= 1;
                None
            }
            Node::Function { name, body } => {
                self.functions.insert(name.clone(), (**body).clone());
                None
            }
        }
    }

    fn simple(&mut self, words: &[Word], redirs: &[Redir], fds: Fds, both: bool) -> Option<Fds> {
        for w in words {
            self.expand(w, &fds);
        }
        let mut f = self.redirect(redirs, fds);
        if both {
            f[2] = f[1].clone();
        }
        if let Some((file, program)) = self.read_back(words, redirs) {
            let reader = words.iter().take(4).map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
            self.found.get_or_insert_with(|| format!("the output of `{program}` goes into `{file}`, which another command, `{}`, then reads", clipped(&reader)));
        }
        let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        let Some(k) = command_at(&texts) else {
            // `exec` with nothing to run: its redirections hold for the
            // commands after it.
            return texts.iter().any(|t| base(t) == "exec").then_some(f);
        };
        let command = texts[k];
        let rest = &words[k + 1..];
        match base(command) {
            "eval" => {
                let text = rest.iter().map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ");
                self.text(&text, &f);
            }
            "." | "source" => {
                if let Some(s) = rest.first() {
                    self.script(&s.text, &f);
                }
            }
            b if SHELLS.contains(&b) => self.shell(rest, &f),
            _ if self.functions.contains_key(command) => {
                if !self.calling.iter().any(|c| c == command) {
                    let body = self.functions[command].clone();
                    self.calling.push(command.to_string());
                    self.depth += 1;
                    self.node(&body, f, false);
                    self.depth -= 1;
                    self.calling.pop();
                }
            }
            _ if runs_program(command, self.built) => match self.reproducer_file(command) {
                // A script of the reproducer's that a shell runs.
                Some((text, true)) => self.text(&text, &f),
                // One in another language: the screen keeps it from
                // starting a program, so what it writes is its own.
                Some((_, false)) => {}
                None => self.program(command, &f),
            },
            _ => {}
        }
        None
    }

    /// A shell's words after its name: `-c` and the text it runs, or the
    /// script it is given; with `-s`, or nothing, it reads its commands
    /// from its input.
    fn shell(&mut self, rest: &[Word], f: &Fds) {
        let mut j = 0;
        let (mut command, mut input) = (false, false);
        while let Some(t) = rest.get(j).map(|w| w.text.as_str()) {
            if t == "--" {
                j += 1;
                break;
            }
            if !(t.starts_with('-') || t.starts_with('+')) || t == "-" {
                break;
            }
            if matches!(t, "-o" | "+o" | "-O" | "+O") {
                j += 1;
            } else if t.starts_with('-') && !t.starts_with("--") {
                command |= t.contains('c');
                input |= t.contains('s');
            }
            j += 1;
        }
        match rest.get(j) {
            Some(w) if command => self.text(&w.text, f),
            Some(w) if !input => self.script(&w.text, f),
            _ => {}
        }
    }

    /// A script handed to a shell: one of the reproducer's is read, as a
    /// shell reads it; any other file of the tree runs what it runs, which
    /// writes where the script does.
    fn script(&mut self, path: &str, f: &Fds) {
        if let Some((text, _)) = self.reproducer_file(path) {
            self.text(&text, f);
        } else if path.starts_with('$') || !path.starts_with('/') || path.starts_with(&format!("{WORKDIR}/")) {
            self.program(path, f);
        }
    }

    /// One of the reproducer's files that is not C, by a path a command
    /// names it with: its text, and whether a shell runs it when it is
    /// run itself (it names one on its `#!` line, or none).
    fn reproducer_file(&self, path: &str) -> Option<(String, bool)> {
        let p = normalized(path);
        let alt = format!("{REPRO_DIR}/{p}");
        let (_, text) = self.files.iter().find(|(f, _)| (normalized(f) == p || normalized(f) == alt) && !super::is_c_file(f))?;
        let shell = match text.lines().next().and_then(|l| l.strip_prefix("#!")) {
            Some(line) => {
                let mut words = line.split_whitespace();
                let first = words.next().map(base).unwrap_or("");
                let interpreter = if first == "env" { words.find(|w| !w.starts_with('-')).map(base).unwrap_or("") } else { first };
                SHELLS.contains(&interpreter)
            }
            None => true,
        };
        Some((text.clone(), shell))
    }

    /// A program the run starts writes where its descriptors 1 and 2 go.
    /// A report goes to standard error, so that descriptor goes to the
    /// run's own output, or nowhere. Its standard output is data: it may
    /// feed another program of the run, through a pipe that ends in one, or
    /// go to a file, though never into a tool that the run then ends on.
    fn program(&mut self, program: &str, f: &Fds) {
        for fd in [1, 2] {
            match &f[fd] {
                Sink::Into(what) => {
                    self.found.get_or_insert_with(|| format!("the output of `{program}` goes into {what}"));
                    return;
                }
                Sink::Feeds(what) if fd == 2 => {
                    self.found.get_or_insert_with(|| format!("the errors of `{program}`, where its report goes, go into {what}"));
                    return;
                }
                Sink::File(p) if fd == 2 => self.written.push((p.clone(), program.to_string())),
                Sink::Feeds(_) | Sink::File(_) | Sink::Run | Sink::Null => {}
            }
        }
    }

    /// Whether a command starts a program of the run's (`runs_program`):
    /// not a tool, a shell, a script, a compound command or a function.
    fn is_program(&self, node: &Node) -> bool {
        let Node::Simple { words, .. } = node else { return false };
        let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
        let Some(k) = command_at(&texts) else { return false };
        let command = texts[k];
        !SHELLS.contains(&base(command)) && !self.functions.contains_key(command) && runs_program(command, self.built) && self.reproducer_file(command).is_none()
    }

    /// The commands a word runs as it is expanded, with the descriptors of
    /// the command it is a word of.
    fn expand(&mut self, w: &Word, fds: &Fds) {
        for s in &w.subs {
            match s {
                Sub::Capture(t) => {
                    let mut f = fds.clone();
                    f[1] = Sink::Into("a command substitution (`$(…)`), whose text another command is given".into());
                    self.text(t, &f);
                }
                Sub::Feeds(t) => {
                    let mut f = fds.clone();
                    f[1] = Sink::Into("a process substitution (`<(…)`), which another command reads".into());
                    self.text(t, &f);
                }
                Sub::Takes(t) => self.text(t, fds),
            }
        }
    }

    /// The descriptors after a command's redirections, applied in order.
    fn redirect(&mut self, redirs: &[Redir], fds: Fds) -> Fds {
        let mut f = fds;
        for r in redirs {
            self.expand(&r.target, &f);
            let target = r.target.text.as_str();
            let number = target.parse::<usize>().ok().filter(|n| *n < 10);
            match r.op {
                ">" | ">>" | ">|" | "<>" => {
                    let fd = r.fd.unwrap_or(if r.op == "<>" { 0 } else { 1 });
                    if fd < 10 {
                        f[fd] = sink(&r.target, &f);
                    }
                }
                "&>" | "&>>" => {
                    let s = sink(&r.target, &f);
                    f[1] = s.clone();
                    f[2] = s;
                }
                ">&" | "<&" => {
                    let fd = r.fd.unwrap_or(if r.op == ">&" { 1 } else { 0 });
                    match (number, target) {
                        (Some(m), _) if fd < 10 => f[fd] = f[m].clone(),
                        (_, "-") if fd < 10 => f[fd] = Sink::Null,
                        // `>&file` without a descriptor is `&>file`.
                        _ if r.op == ">&" && r.fd.is_none() => {
                            let s = sink(&r.target, &f);
                            f[1] = s.clone();
                            f[2] = s;
                        }
                        _ if fd < 10 => f[fd] = sink(&r.target, &f),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        f
    }

    /// A file a program's errors were written to that a command reads,
    /// named by a word, a word's value (`--log=F`) or an input
    /// redirection, with the program.
    fn read_back(&self, words: &[Word], redirs: &[Redir]) -> Option<(String, String)> {
        if self.found.is_some() || self.written.is_empty() {
            return None;
        }
        let inputs = redirs.iter().filter(|r| matches!(r.op, "<" | "<>")).map(|r| &r.target);
        for w in words.iter().chain(inputs) {
            for part in std::iter::once(w.text.as_str()).chain(w.text.split_once('=').map(|(_, v)| v)).filter(|p| !p.is_empty()) {
                let p = normalized(part);
                if let Some(found) = self.written.iter().find(|(file, _)| glob(&p, file)) {
                    return Some(found.clone());
                }
            }
        }
        None
    }
}

/// Where a redirection to `target` sends a descriptor.
fn sink(target: &Word, f: &Fds) -> Sink {
    if target.subs.iter().any(|s| matches!(s, Sub::Takes(_))) {
        return Sink::Into("a process substitution (`>(…)`), which another command reads".into());
    }
    let t = target.text.as_str();
    let fd = t.strip_prefix("/dev/fd/").or_else(|| t.strip_prefix("/proc/self/fd/")).and_then(|n| n.parse::<usize>().ok()).filter(|n| *n < 10);
    match t {
        "/dev/stdout" => f[1].clone(),
        "/dev/stderr" => f[2].clone(),
        _ if fd.is_some() => fd.map(|n| f[n].clone()).unwrap_or(Sink::Null),
        _ if t.starts_with("/dev/") || t.is_empty() => Sink::Null,
        _ => Sink::File(normalized(t)),
    }
}

/// Where the command word of a simple command's words is: past the
/// assignments and the words that only start the command after them
/// (`env A=1 timeout -s KILL 10 ./r`), with their options.
fn command_at(texts: &[&str]) -> Option<usize> {
    let mut k = 0;
    loop {
        while texts.get(k).is_some_and(|t| super::assignment(t).is_some()) {
            k += 1;
        }
        let word = *texts.get(k)?;
        let Some(p) = prefix_of(word) else { return Some(k) };
        k += 1;
        let mut left = p.before;
        loop {
            while let Some(t) = texts.get(k).filter(|t| t.starts_with('-') && t.len() > 1) {
                k += if p.takes.contains(t) { 2 } else { 1 };
            }
            // `timeout`'s is a duration; it runs a command named so otherwise.
            match texts.get(k) {
                Some(t) if left > 0 && (p.name != "timeout" || duration(t)) => {
                    k += 1;
                    left -= 1;
                }
                _ => break,
            }
        }
    }
}

/// `10`, `2.5`, `30s`, `1m`.
fn duration(t: &str) -> bool {
    let digits = t.trim_end_matches(['s', 'm', 'h', 'd']);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Whether a command word starts a program of the run's: a file of the
/// tree or the reproducer's (a path, relative or under the work
/// directory), one the build names as its output, or a name a variable
/// holds. A bare name is found on `PATH`: a tool of the system.
fn runs_program(command: &str, built: &[String]) -> bool {
    if command.starts_with('$') {
        return true;
    }
    if !command.contains('/') {
        return false;
    }
    !command.starts_with('/') || command.starts_with(&format!("{WORKDIR}/")) || built.iter().any(|b| normalized(b) == normalized(command))
}

fn base(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// A path as the work directory reads it: without `./`, `$PWD/` or the
/// work directory before it.
fn normalized(path: &str) -> String {
    let mut p = path.trim();
    for prefix in ["$PWD/", "${PWD}/"] {
        p = p.strip_prefix(prefix).unwrap_or(p);
    }
    p = p.strip_prefix(&format!("{WORKDIR}/")).unwrap_or(p);
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    let mut s = p.replace("/./", "/");
    while s.contains("//") {
        s = s.replace("//", "/");
    }
    s
}

/// Whether a word a command is given names a file: the same path, or a
/// pattern (`*`, `?`) the shell expands to it.
fn glob(pattern: &str, file: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return pattern == file;
    }
    let (p, f): (Vec<char>, Vec<char>) = (pattern.chars().collect(), file.chars().collect());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while j < f.len() {
        if i < p.len() && (p[i] == '?' || p[i] == f[j]) {
            i += 1;
            j += 1;
        } else if i < p.len() && p[i] == '*' {
            star = Some((i, j));
            i += 1;
        } else if let Some((si, sj)) = star {
            i = si + 1;
            j = sj + 1;
            star = Some((si, sj + 1));
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// A command as a refusal names it.
fn shown(node: &Node) -> String {
    match node {
        Node::Simple { words, .. } => clipped(&words.iter().take(6).map(|w| w.text.as_str()).collect::<Vec<_>>().join(" ")),
        Node::Compound { kind, .. } => kind.to_string(),
        Node::Function { name, .. } => format!("{name}()"),
    }
}

fn clipped(s: &str) -> String {
    let s = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if s.chars().count() > 60 {
        format!("{}…", s.chars().take(60).collect::<String>())
    } else {
        s
    }
}
