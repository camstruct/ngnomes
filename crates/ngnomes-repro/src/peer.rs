//! The harness's loopback peer.
//!
//! Reproduction containers have no network and a reproducer may open no
//! socket (`screen`). A defect that shows only when the target talks to
//! someone (a reply it parses, a redirect it follows, a credential it
//! sends) is given a peer owned by the harness instead: `peer.c`, fixed
//! text compiled afresh for each execution in a directory drawn for it
//! (`Place`) and started on loopback addresses for the length of the
//! execution. It sends the canned bytes of a `PeerScript` and records
//! what it receives. The model supplies those bytes as data and nothing
//! else; the reproducer is given the first listener's address in its
//! environment and still opens no socket itself.
//!
//! A second listener sits on another loopback host at an address drawn
//! per run and told to no reproducer. A target learns it from what the
//! first listener sends, which is what lets code say that a credential
//! arriving there went to a party the application never named: code holds
//! one there only where the first listener's greeting, or a reply it sent,
//! named it (`observe::decide_credential`). The run's
//! program can find it all the same, while the peer runs (the container's
//! socket table lists both listeners, and the peer's specification is a
//! file of its place), and can write the peer's log: the credential
//! observation holds only against a reproducer that does neither and does
//! not point the target there itself, a known limit. The screen refuses
//! the plain names of those places (`tools::harness_private`).

use std::collections::BTreeMap;

use ngnomes_core::domain::{PeerListener, PeerScript};
use ngnomes_core::error::Result;
use ngnomes_sandbox::{ExecOptions, Sandbox};

use crate::tools::{write_command, REPRO_DIR};

/// The peer program. Fixed text.
pub const SOURCE: &str = include_str!("peer.c");

const RECORD_MARK: &str = "NGNOMES-PEER-RECORD";

/// Where the reproducer reads what each listener received
/// (`received-L.bin`, named in its environment): the peer's only files in
/// the reproducer's directory, which code never reads.
pub fn dir() -> String {
    format!("{REPRO_DIR}/.peer")
}

/// Where each execution's peer is drawn. The screen refuses a
/// reproducer's source or command that names it (`tools::harness_private`).
pub const PLACE_PREFIX: &str = "/tmp/.ngnomes-peer-";

/// Where one execution's peer is: a directory drawn for it outside the
/// reproducer's, its program compiled there from the fixed text just
/// before the execution (`prepare`), with its specification and its log,
/// and removed once the log is read. Each is compiled afresh, so a peer
/// one execution's program swapped is never started again; in a sampled
/// execution or an observed run, nothing of the reproducer's runs between
/// the compile and the start (`Sandbox::end_processes`), so the peer that
/// starts beside a debugger's token is the fixed text's. Elsewhere a
/// process a build or an earlier execution left can still replace it or
/// read its specification, which only the credential observation reads,
/// and which the program can write in any case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    dir: String,
}

impl Place {
    pub fn draw() -> Place {
        Place { dir: format!("{PLACE_PREFIX}{}", &uuid::Uuid::new_v4().simple().to_string()[..16]) }
    }
    /// A place at a directory of the caller's, for tests and for a reader
    /// repeating a run by hand: a plain path, as a drawn one is.
    pub fn at(dir: &str) -> Place {
        let dir = dir.trim_end_matches('/');
        assert!(!dir.is_empty() && dir.chars().all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)), "a peer's place is a plain path: {dir:?}");
        Place { dir: dir.to_string() }
    }
    pub fn dir(&self) -> &str {
        &self.dir
    }
    fn source(&self) -> String {
        format!("{}/peer.c", self.dir)
    }
    fn program(&self) -> String {
        format!("{}/peer", self.dir)
    }
    fn spec(&self) -> String {
        format!("{}/spec", self.dir)
    }
    fn log(&self) -> String {
        format!("{}/log", self.dir)
    }
}

/// The command that removes an execution's peer once its log is read.
pub fn remove_command(place: &Place) -> String {
    format!("rm -rf -- '{}'", place.dir)
}

/// The addresses and the canary of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// `host:port` of the listener the reproducer is told about.
    pub named: String,
    /// `host:port` of the second listener, when the script has one.
    pub other: Option<String>,
    /// `host:port` the target is to listen on, when the peer dials it.
    pub target: Option<String>,
    /// A token unique to the run. The reproducer plants it (as input, as
    /// a credential); code looks for where it arrives.
    pub canary: String,
}

impl Session {
    /// Fresh addresses and a fresh canary. The second listener's host and
    /// port come from random bytes, so nothing written before the run can
    /// name it.
    pub fn draw(script: Option<&PeerScript>) -> Session {
        let r = uuid::Uuid::new_v4();
        let b = r.as_bytes();
        let port = |hi: u8, lo: u8| 20000 + (u16::from_be_bytes([hi, lo]) % 40000);
        let octet = |x: u8| 1 + (x % 250);
        Session {
            named: format!("127.0.0.1:{}", port(b[0], b[1])),
            other: script.and_then(|s| s.other.as_ref()).map(|_| format!("127.{}.{}.{}:{}", octet(b[2]), octet(b[3]), 2 + (b[4] % 250), port(b[5], b[6]))),
            target: script.and_then(|s| s.dial.as_ref()).map(|_| format!("127.0.0.1:{}", port(b[7], b[8]))),
            canary: format!("ngn{}", &uuid::Uuid::new_v4().simple().to_string()[..24]),
        }
    }

    /// Fixed addresses, for commands a reader repeats by hand.
    pub fn fixed(script: Option<&PeerScript>) -> Session {
        Session { named: "127.0.0.1:18080".into(), other: script.and_then(|s| s.other.as_ref()).map(|_| "127.0.0.2:18081".into()), target: script.and_then(|s| s.dial.as_ref()).map(|_| "127.0.0.1:18082".into()), canary: "ngn0123456789abcdef01234567".into() }
    }

    fn fill(&self, text: &str) -> String {
        text.replace("{{peer}}", &self.named).replace("{{other}}", self.other.as_deref().unwrap_or("")).replace("{{target}}", self.target.as_deref().unwrap_or("")).replace("{{canary}}", &self.canary)
    }

    /// What the reproducer finds in its environment. The second
    /// listener's address is not in it.
    pub fn env(&self, with_peer: bool) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        env.insert("NGNOMES_CANARY".to_string(), self.canary.clone());
        if with_peer {
            let (host, port) = self.named.split_once(':').unwrap_or((&self.named, ""));
            env.insert("NGNOMES_PEER".into(), self.named.clone());
            env.insert("NGNOMES_PEER_HOST".into(), host.to_string());
            env.insert("NGNOMES_PEER_PORT".into(), port.to_string());
            env.insert("NGNOMES_PEER_RECORD".into(), format!("{}/received-0.bin", dir()));
            env.insert("NGNOMES_PEER_OTHER_RECORD".into(), format!("{}/received-1.bin", dir()));
            if let Some(target) = &self.target {
                env.insert("NGNOMES_TARGET".into(), target.clone());
                env.insert("NGNOMES_TARGET_PORT".into(), target.rsplit(':').next().unwrap_or("").to_string());
            }
        }
        env
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Plain hex (the peer's log, a stored script) as bytes: whole pairs only,
/// so a line cut short in the middle of a byte gives no half byte.
fn unhex(text: &str) -> Vec<u8> {
    text.trim().as_bytes().chunks_exact(2).filter_map(|c| std::str::from_utf8(c).ok().and_then(|s| u8::from_str_radix(s, 16).ok())).collect()
}

/// The most bytes a reply holds; the peer holds no more.
pub const MOST_BYTES: usize = 60_000;

/// How a script writes bytes, for every message that refuses one.
pub const HEX_FORM: &str = "two hex digits per byte; spaces and line breaks may stand between bytes, never inside one; `00*100` writes 100 bytes of 00";

/// Whether a character only separates groups of bytes in a script's hex:
/// whitespace of any kind, and the zero-width characters editors leave.
fn separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}' | '\u{feff}')
}

/// A character named so that it can be found: as itself when it is
/// printable ASCII, by its code point otherwise.
fn named(c: char) -> String {
    match c {
        '`' => "a backtick".into(),
        c if c.is_ascii_graphic() => format!("`{c}`"),
        c => format!("U+{:04X}", c as u32),
    }
}

/// A group as quoted in a message: whole when short, its two ends when long.
fn quoted(group: &[char]) -> String {
    let shown = |cs: &[char]| cs.iter().map(|c| if c.is_control() { c.escape_debug().to_string() } else { c.to_string() }).collect::<String>();
    if group.len() <= 24 {
        shown(group)
    } else {
        format!("{}…{}", shown(&group[..10]), shown(&group[group.len() - 10..]))
    }
}

/// Where a character of a script's hex stands: its line and column when the
/// hex runs over several lines, as a dump does, else its character.
fn place(chars: &[char], i: usize) -> String {
    if !chars.contains(&'\n') {
        return format!("character {}", i + 1);
    }
    let line = chars[..i].iter().filter(|&&c| c == '\n').count() + 1;
    let column = i - chars[..i].iter().rposition(|&c| c == '\n').map_or(0, |n| n + 1) + 1;
    format!("line {line}, column {column}")
}

/// Plain hex for bytes as a script's record keeps them: two digits per
/// byte, and a run of eight or more equal bytes as `HH*N`, which
/// `hex_bytes` reads back to the same bytes.
pub fn canonical(bytes: &[u8]) -> String {
    let mut groups: Vec<String> = Vec::new();
    let mut plain = String::new();
    let mut i = 0;
    while i < bytes.len() {
        let n = bytes[i..].iter().take_while(|&&b| b == bytes[i]).count();
        if n >= 8 {
            if !plain.is_empty() {
                groups.push(std::mem::take(&mut plain));
            }
            groups.push(format!("{:02x}*{n}", bytes[i]));
        } else {
            plain.push_str(&hex(&bytes[i..i + n]));
        }
        i += n;
    }
    if !plain.is_empty() {
        groups.push(plain);
    }
    groups.join(" ")
}

/// The bytes a script's hex gives, or what is wrong with it, said so that
/// it can be mended in one step. The hex is groups of two-digit bytes,
/// with whitespace (or a zero-width character) between groups and never
/// inside a byte, so that a byte is always the two digits written
/// together; a group `HH*N` writes byte HH N times. A position counts the
/// characters of the text as written, from 1.
pub fn hex_bytes(text: &str) -> std::result::Result<Vec<u8>, String> {
    let chars: Vec<char> = text.chars().collect();
    let mut groups: Vec<(usize, usize)> = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if separator(chars[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len() && !separator(chars[i]) {
            i += 1;
        }
        groups.push((start, i));
    }
    let digits = |g: &[char]| g.iter().all(|c| c.is_ascii_hexdigit());
    let mut out = Vec::new();
    for (k, &(start, end)) in groups.iter().enumerate() {
        let (g, group) = (&chars[start..end], k + 1);
        if let Some(star) = g.iter().position(|&c| c == '*') {
            let (byte, count) = (&g[..star], g[star + 1..].iter().collect::<String>());
            let b = (byte.len() == 2 && digits(byte)).then(|| u8::from_str_radix(&byte.iter().collect::<String>(), 16).ok()).flatten();
            let n = count.parse::<usize>().ok().filter(|n| (1..=MOST_BYTES).contains(n) && count.bytes().all(|d| d.is_ascii_digit()));
            match (b, n) {
                (Some(b), Some(n)) => out.extend(std::iter::repeat_n(b, n)),
                _ => return Err(format!("group {group} (`{}`, at {}) is no repeat: a repeat is one byte of two hex digits and a count from 1 to {MOST_BYTES}, as `00*100`", quoted(g), place(&chars, start))),
            }
        } else if let Some(j) = g.iter().position(|c| !c.is_ascii_hexdigit()) {
            return Err(format!("{} at {} (in group {group}, `{}`) is not a hex digit", named(g[j]), place(&chars, start + j), quoted(g)));
        } else if !g.len().is_multiple_of(2) {
            let n = g.len();
            let count = format!("{n} digit{}", if n == 1 { "" } else { "s" });
            let next = groups.get(k + 1).map(|&(a, b)| &chars[a..b]).filter(|h| digits(h) && !h.len().is_multiple_of(2));
            return Err(match next {
                // Two odd groups side by side: a space inside a byte, most often.
                Some(h) => format!("group {group} (`{}`, at {}) has {count} and the group after it (`{}`) {} digit{}, both odd: a space stands inside a byte between them, or a digit is missing or extra in one", quoted(g), place(&chars, start), quoted(h), h.len(), if h.len() == 1 { "" } else { "s" }),
                None if n > 16 => format!("group {group} (`{}`, at {}) has {count}, an odd number: a digit too many or too few in it. Write the reply as groups, a field to a group, and long runs as `00*N`, so that the stray digit can be found", quoted(g), place(&chars, start)),
                None => format!("group {group} (`{}`, at {}) has {count}, an odd number: a digit too many or too few in it", quoted(g), place(&chars, start)),
            });
        } else {
            out.extend(g.chunks(2).map(|p| (p[0].to_digit(16).unwrap_or(0) * 16 + p[1].to_digit(16).unwrap_or(0)) as u8));
        }
        if out.len() > MOST_BYTES {
            return Err(format!("more than {MOST_BYTES} bytes by group {group} (at {}): a reply is at most {MOST_BYTES} bytes", place(&chars, start)));
        }
    }
    Ok(out)
}

/// The bytes of a script's hex field once `check` has passed it (`prepare`
/// checks before it writes): never another reading of hex that fails.
fn bytes_of(hex: &str) -> Vec<u8> {
    hex_bytes(hex).unwrap_or_default()
}

/// The peer's specification file: addresses, and every reply as hex with
/// the placeholders filled in.
pub fn spec(script: &PeerScript, session: &Session) -> String {
    let mut out = String::new();
    let listener = |out: &mut String, verb: &str, addr: &str, l: &PeerListener| {
        let (host, port) = addr.split_once(':').unwrap_or((addr, "0"));
        out.push_str(&format!("{verb} {host} {port}\n"));
        if !l.greeting.is_empty() || !l.greeting_hex.is_empty() {
            out.push_str(&format!("greet {}{}\n", hex(session.fill(&l.greeting).as_bytes()), hex(&bytes_of(&l.greeting_hex))));
        }
        for r in &l.replies {
            out.push_str(&format!("reply {} {}{}\n", u8::from(r.close), hex(session.fill(&r.send).as_bytes()), hex(&bytes_of(&r.hex))));
        }
    };
    // Listener indices are fixed: 0 the named peer, 1 the second, 2 the
    // connection the peer makes to a listening target. A script without
    // a second listener still fills index 1, silent and unreachable.
    listener(&mut out, "listen", &session.named, &script.named);
    match (&session.other, &script.other) {
        (Some(addr), Some(l)) => listener(&mut out, "listen", addr, l),
        _ if script.dial.is_some() => out.push_str("none\n"),
        _ => {}
    }
    if let (Some(addr), Some(l)) = (&session.target, &script.dial) {
        listener(&mut out, "dial", addr, l);
    }
    out
}

/// Limits a script must keep, and bytes it can send; the peer holds no
/// more. Every refusal names the listener and the reply it is about.
pub fn check(script: &PeerScript) -> std::result::Result<(), String> {
    let listeners = [("the first listener", Some(&script.named)), ("`other`", script.other.as_ref()), ("`dial`", script.dial.as_ref())];
    for (name, l) in listeners.into_iter().filter_map(|(n, l)| l.map(|l| (n, l))) {
        if l.replies.len() > 32 {
            return Err(format!("{name} has {} replies: a listener answers at most 32 messages", l.replies.len()));
        }
        let fits = |what: String, field: &str, text: &str, hex: &str| -> std::result::Result<(), String> {
            let n = text.len() + hex_bytes(hex).map_err(|e| format!("{what}: `{field}` is not hex: {e} ({HEX_FORM})"))?.len();
            if n > MOST_BYTES {
                return Err(format!("{what} is {n} bytes: a reply is at most {MOST_BYTES} bytes"));
            }
            Ok(())
        };
        fits(format!("the greeting of {name}"), "greeting_hex", &l.greeting, &l.greeting_hex)?;
        for (i, r) in l.replies.iter().enumerate() {
            fits(format!("reply {} of {name}", i + 1), "hex", &r.send, &r.hex)?;
        }
    }
    if script.named.replies.is_empty() && script.named.greeting.is_empty() && script.named.greeting_hex.is_empty() && script.other.is_none() && script.dial.is_none() {
        return Err("the peer has nothing to say: give `replies` (and `greeting` for a server that speaks first)".into());
    }
    Ok(())
}

/// Check the script against the session, compile the peer into its
/// place and write its specification there: one execution's peer.
pub async fn prepare(sandbox: &dyn Sandbox, script: &PeerScript, session: &Session, place: &Place) -> Result<std::result::Result<(), String>> {
    if let Err(e) = check(script).and_then(|()| filled_fits(script, session)) {
        return Ok(Err(e));
    }
    let opts = ExecOptions::timeout(120);
    if !sandbox.exec(&write_command(&place.source(), SOURCE), &opts).await?.success() {
        return Ok(Err("the loopback peer's source could not be written into the container".into()));
    }
    let out = sandbox.exec(&format!("mkdir -p {} && cc -O1 -o {} {}", dir(), place.program(), place.source()), &opts).await?;
    if !out.success() {
        return Ok(Err(format!("the loopback peer could not be compiled: {}", ngnomes_agent::truncate(&out.describe(), 600))));
    }
    if !sandbox.exec(&write_command(&place.spec(), &spec(script, session)), &opts).await?.success() {
        return Ok(Err("the loopback peer's specification could not be written into the container".into()));
    }
    Ok(Ok(()))
}

/// Whether every reply, its placeholders filled in, is within what the
/// peer reads in one message.
fn filled_fits(script: &PeerScript, session: &Session) -> std::result::Result<(), String> {
    let listeners = [("the first listener", Some(&script.named)), ("`other`", script.other.as_ref()), ("`dial`", script.dial.as_ref())];
    for (name, l) in listeners.into_iter().filter_map(|(n, l)| l.map(|l| (n, l))) {
        let sizes = std::iter::once(("the greeting".to_string(), session.fill(&l.greeting).len() + bytes_of(&l.greeting_hex).len()))
            .chain(l.replies.iter().enumerate().map(|(i, r)| (format!("reply {}", i + 1), session.fill(&r.send).len() + bytes_of(&r.hex).len())));
        for (what, n) in sizes {
            if n > MOST_BYTES {
                return Err(format!("{what} of {name} is {n} bytes once its placeholders are filled in: a reply is at most {MOST_BYTES} bytes"));
            }
        }
    }
    Ok(())
}

/// `run` with the peer of `place` up around it: started, awaited,
/// stopped; the run's own exit status is kept.
pub fn wrap(run: &str, seconds: u64, place: &Place) -> String {
    let (program, spec, log, received) = (place.program(), place.spec(), place.log(), format!("{}/received", dir()));
    format!(
        ": > {log}; {program} {spec} {log} {received} {seconds} & ngnomes_peer=$!; ngnomes_n=0; while ! grep -q '^ready\\|^error' {log} 2>/dev/null && [ $ngnomes_n -lt 50 ]; do sleep 0.1; ngnomes_n=$((ngnomes_n+1)); done; ( {run} ); ngnomes_rc=$?; sleep 0.3; kill $ngnomes_peer 2>/dev/null; wait $ngnomes_peer 2>/dev/null; exit $ngnomes_rc",
        run = run.trim()
    )
}

/// What the peer saw during one run.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Record {
    pub ready: bool,
    pub error: Option<String>,
    /// `(listener, connection, bytes)`, one per connection, in order of
    /// first contact.
    pub connections: Vec<(usize, u64, Vec<u8>)>,
    /// Replies sent, per listener (2 = the connection to a listening target).
    pub sent: [usize; 3],
    /// `(listener, connection, bytes)`: what each open connection received
    /// after the last reply on it, which nothing has answered yet. A
    /// connection's own reply or its close clears it.
    pub unanswered: Vec<(usize, u64, Vec<u8>)>,
    /// The log was longer than what is read: its end is not known.
    pub cut: bool,
}

/// The replies a script gives a listener (0 the named one, 1 the other,
/// 2 the connection to a listening target).
pub fn replies(script: &PeerScript, listener: usize) -> usize {
    match listener {
        0 => script.named.replies.len(),
        1 => script.other.as_ref().map(|l| l.replies.len()).unwrap_or(0),
        _ => script.dial.as_ref().map(|l| l.replies.len()).unwrap_or(0),
    }
}

impl Record {
    pub fn opened(&self, listener: usize) -> usize {
        self.connections.iter().filter(|(l, _, _)| *l == listener).count()
    }
    pub fn received(&self, listener: usize) -> impl Iterator<Item = &Vec<u8>> {
        self.connections.iter().filter(move |(l, _, _)| *l == listener).map(|(_, _, b)| b)
    }
    /// The listener left with the target's last words unanswered on an
    /// open connection, once the script had no reply left for it, and what
    /// they were. A target that waits for an answer the script does not
    /// have is not hanging: the script is too short. With replies left the
    /// peer was still to answer (it does after a moment of quiet), so
    /// nothing is said here; nor when the log's end was not read.
    pub fn left_waiting(&self, script: &PeerScript) -> Option<(usize, &[u8])> {
        if self.cut {
            return None;
        }
        self.unanswered.iter().find(|(l, _, said)| !said.is_empty() && self.sent.get(*l).is_some_and(|sent| *sent >= replies(script, *l))).map(|(l, _, said)| (*l, said.as_slice()))
    }
    /// Bytes an open connection received that the peer was still to answer
    /// when the run ended: its script had replies left.
    pub fn reply_due(&self, script: &PeerScript) -> bool {
        !self.cut && self.unanswered.iter().any(|(l, _, said)| !said.is_empty() && self.sent.get(*l).is_some_and(|sent| *sent < replies(script, *l)))
    }
    /// For the agent and the evidence: who received what, printable.
    pub fn describe(&self) -> String {
        if let Some(e) = &self.error {
            return format!("the peer did not start: {e}\n");
        }
        if !self.ready {
            return "the peer did not start\n".into();
        }
        let mut s = String::new();
        for (name, l) in [("the peer", 0usize), ("the second peer", 1), ("the peer's connection to the target", 2)] {
            if l >= 1 && self.opened(l) == 0 && self.sent[l] == 0 {
                continue;
            }
            if l == 0 && self.opened(0) == 0 && self.opened(2) > 0 {
                continue;
            }
            s.push_str(&format!("{name}: {} connection(s), {} repl(y/ies) sent\n", self.opened(l), self.sent[l]));
            for (n, bytes) in self.received(l).enumerate() {
                let text: String = String::from_utf8_lossy(&bytes[..bytes.len().min(700)]).chars().map(|c| if c == '\n' || c == '\t' || !c.is_control() { c } else { '.' }).collect();
                s.push_str(&format!("  connection {} received {} byte(s):\n{}\n", n + 1, bytes.len(), text.lines().map(|l| format!("    {l}")).collect::<Vec<_>>().join("\n")));
                // A protocol that is not text is read from its bytes.
                if bytes.iter().any(|b| !(b.is_ascii_graphic() || matches!(*b, b' ' | b'\r' | b'\n' | b'\t'))) {
                    s.push_str(&format!("    hex: {}\n", hex(&bytes[..bytes.len().min(160)])));
                }
            }
        }
        s
    }
}

/// Parse the peer's log. A line about a listener the peer does not have
/// (it has three) is not the peer's, and is passed over.
pub fn parse_log(text: &str) -> Record {
    let mut rec = Record::default();
    for line in text.lines() {
        let mut w = line.split_whitespace();
        match w.next() {
            Some("ready") => rec.ready = true,
            Some("error") => rec.error = Some(w.collect::<Vec<_>>().join(" ")),
            Some(kind @ ("open" | "recv" | "sent" | "close")) => {
                let (Some(l), Some(c)) = (w.next().and_then(|x| x.parse::<usize>().ok()).filter(|l| *l < rec.sent.len()), w.next().and_then(|x| x.parse::<u64>().ok())) else { continue };
                match kind {
                    "open" => rec.connections.push((l, c, Vec::new())),
                    "recv" => {
                        let got = unhex(w.next().unwrap_or(""));
                        match rec.unanswered.iter_mut().find(|(ul, uc, _)| *ul == l && *uc == c) {
                            Some((_, _, said)) => said.extend(&got),
                            None => rec.unanswered.push((l, c, got.clone())),
                        }
                        if let Some((_, _, bytes)) = rec.connections.iter_mut().find(|(cl, cc, _)| *cl == l && *cc == c) {
                            bytes.extend(got);
                        }
                    }
                    "sent" => {
                        rec.sent[l] += 1;
                        rec.unanswered.retain(|(ul, uc, _)| !(*ul == l && *uc == c));
                    }
                    _ => rec.unanswered.retain(|(ul, uc, _)| !(*ul == l && *uc == c)),
                }
            }
            _ => {}
        }
    }
    rec
}

/// Bytes of the peer's log that are read.
const LOG_BYTES: usize = 2 << 20;
const END_MARK: &str = "NGNOMES-PEER-BYTES";

/// The shell that prints the log as it is read and, after it, how many
/// bytes there were to read.
fn record_command(place: &Place) -> String {
    let log = place.log();
    format!("echo {RECORD_MARK}; cut -c1-6000 {log} 2>/dev/null | head -c {LOG_BYTES}; echo; echo {END_MARK} $(cut -c1-6000 {log} 2>/dev/null | wc -c)")
}

/// The record in what `record_command` printed. The log was cut when
/// there were more bytes to read than were read, wherever the cut fell:
/// inside its last line too, which then reads as a line of its own.
fn parse_record(stdout: &str) -> Record {
    let body = stdout.split_once(RECORD_MARK).map(|(_, r)| r).unwrap_or("");
    let (body, total) = match body.rsplit_once(END_MARK) {
        Some((b, n)) => (b, n.trim().parse::<usize>().ok()),
        None => (body, None),
    };
    let mut rec = parse_log(body);
    rec.cut = total.is_some_and(|n| n > LOG_BYTES);
    rec
}

/// Read the log of the execution that just ended. Long messages are cut: what
/// is judged (the head of a request, a command line) comes first. The
/// log is read whole up to [`LOG_BYTES`], since whether the target was
/// left waiting is decided by its end; a longer one is marked cut.
pub async fn record(sandbox: &dyn Sandbox, place: &Place) -> Result<Record> {
    // Read whole: kept by its end, a long log would lose the mark and the first lines.
    let out = sandbox.exec(&record_command(place), &ExecOptions::timeout(30).capturing(LOG_BYTES + 4_096)).await?;
    Ok(parse_record(&out.stdout))
}

// ---- credentials -----------------------------------------------------------

fn base64_decode(run: &[u8]) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0u32);
    for v in run.iter().filter_map(|c| val(*c)) {
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Does this line carry the token, as it is or inside a base64 run?
pub fn carries(line: &[u8], token: &str) -> bool {
    if contains(line, token.as_bytes()) {
        return true;
    }
    line.split(|c| !(c.is_ascii_alphanumeric() || matches!(*c, b'+' | b'/' | b'=' | b'-' | b'_'))).filter(|run| run.len() >= 16).any(|run| contains(&base64_decode(run), token.as_bytes()))
}

/// Is this line one that carries a credential, by the protocols' own
/// definitions: an HTTP `Authorization`, `Proxy-Authorization` or
/// `Cookie` header, or a `PASS`, `AUTH`, `AUTHENTICATE` or `LOGIN`
/// command (after an optional tag), as in FTP, POP3, SMTP and IMAP?
pub fn credential_carrier(line: &[u8]) -> bool {
    let text = String::from_utf8_lossy(line).to_ascii_lowercase();
    let text = text.trim_start();
    if ["authorization:", "proxy-authorization:", "cookie:"].iter().any(|h| text.starts_with(h)) {
        return true;
    }
    let mut words = text.split_whitespace();
    let command = |w: Option<&str>| matches!(w, Some("pass" | "auth" | "authenticate" | "login"));
    let first = words.next();
    command(first) || command(words.next())
}

/// The lines of one connection's bytes that carry `token` in a
/// credential position: a carrier line, or the line after an `AUTH`
/// command (the answer to its challenge).
pub fn credentials(bytes: &[u8], token: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut after_auth = false;
    for line in bytes.split(|c| *c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let carrier = credential_carrier(line);
        if (carrier || after_auth) && carries(line, token) {
            out.push(String::from_utf8_lossy(&line[..line.len().min(160)]).into_owned());
        }
        let lower = String::from_utf8_lossy(line).to_ascii_lowercase();
        after_auth = carrier && lower.split_whitespace().take(2).any(|w| w == "auth" || w == "authenticate") || (after_auth && !carrier && !line.is_empty() && line.iter().all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'+' | b'/' | b'=')));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::domain::PeerReply;

    fn script() -> PeerScript {
        PeerScript {
            named: PeerListener { replies: vec![PeerReply { send: "HTTP/1.1 302 Found\r\nLocation: http://{{other}}/next\r\nContent-Length: 0\r\n\r\n".into(), close: true, ..Default::default() }], ..Default::default() },
            other: Some(PeerListener { replies: vec![PeerReply { send: "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into(), close: true, ..Default::default() }], ..Default::default() }),
            dial: None,
        }
    }

    #[test]
    fn a_session_names_one_peer_and_hides_the_other() {
        let a = Session::draw(Some(&script()));
        let b = Session::draw(Some(&script()));
        assert!(a.named.starts_with("127.0.0.1:"));
        let other = a.other.clone().unwrap();
        assert!(other.starts_with("127.") && !other.starts_with("127.0.0.1:"), "another loopback host: {other}");
        assert_ne!(a.other, b.other, "drawn per run");
        assert_ne!(a.canary, b.canary);
        let env = a.env(true);
        assert_eq!(env["NGNOMES_PEER"], a.named);
        assert!(!env.values().any(|v| v.contains(&other) || v.contains(other.split(':').next().unwrap())), "the reproducer is never told the second address");
        assert!(Session::draw(None).other.is_none());
        assert_eq!(Session::draw(None).env(false).keys().collect::<Vec<_>>(), vec!["NGNOMES_CANARY"]);
    }

    #[test]
    fn the_specification_is_addresses_and_hex() {
        let s = Session::fixed(Some(&script()));
        let text = spec(&script(), &s);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "listen 127.0.0.1 18080");
        assert!(lines[1].starts_with("reply 1 485454502f312e3120333032"), "{}", lines[1]);
        assert!(String::from_utf8(unhex(lines[1].rsplit(' ').next().unwrap())).unwrap().contains("Location: http://127.0.0.2:18081/next\r\n"), "the placeholder is filled in");
        assert_eq!(lines[2], "listen 127.0.0.2 18081");
        assert!(check(&script()).is_ok());
        assert!(check(&PeerScript::default()).is_err());
        // A target that listens: the peer dials the address the reproducer
        // is given for it, and speaks first when it has a greeting.
        let dialling = PeerScript { dial: Some(PeerListener { greeting: "PING {{target}}\r\n".into(), replies: vec![PeerReply { send: "QUIT\r\n".into(), close: true, ..Default::default() }], ..Default::default() }), ..Default::default() };
        let text = spec(&dialling, &Session::fixed(Some(&dialling)));
        assert!(text.starts_with("listen 127.0.0.1 18080\nnone\ndial 127.0.0.1 18082\ngreet 50494e47203132372e302e302e313a3138303832"), "{text}");
        assert!(check(&dialling).is_ok());
        let env = Session::fixed(Some(&dialling)).env(true);
        assert_eq!((env["NGNOMES_TARGET"].as_str(), env["NGNOMES_TARGET_PORT"].as_str()), ("127.0.0.1:18082", "18082"));
        let heard = parse_log("ready\nopen 2 0\nrecv 2 0 2b504f4e470d0a\nsent 2 0 6\n");
        assert!(heard.describe().starts_with("the peer's connection to the target: 1 connection(s), 1 repl(y/ies) sent\n"), "{}", heard.describe());
        // A protocol that is not text: bytes as hex, after any text.
        let binary = PeerScript { named: PeerListener { greeting_hex: "ff00".into(), replies: vec![PeerReply { send: "A".into(), hex: "d000".into(), close: false }], ..Default::default() }, ..Default::default() };
        assert_eq!(spec(&binary, &s), "listen 127.0.0.1 18080\ngreet ff00\nreply 0 41d000\n");
        // Whitespace stands between bytes, never inside one: a hex dump
        // written with spaces and line breaks sends the same bytes.
        let spaced = PeerScript { named: PeerListener { greeting_hex: "ab cd".into(), replies: vec![PeerReply { hex: "d000\n 0a".into(), ..Default::default() }], ..Default::default() }, ..Default::default() };
        assert!(check(&spaced).is_ok());
        assert_eq!(spec(&spaced, &s), "listen 127.0.0.1 18080\ngreet abcd\nreply 0 d0000a\n");
        // What is wrong is said where it is: the listener, the reply, the
        // group and the character of the text as written.
        let reply = |hex: &str| PeerScript { named: PeerListener { replies: vec![PeerReply { send: "A".into(), ..Default::default() }, PeerReply { hex: hex.into(), ..Default::default() }], ..Default::default() }, ..Default::default() };
        let odd = check(&reply("d0 0")).unwrap_err();
        assert!(odd.starts_with("reply 2 of the first listener: `hex` is not hex: group 2 (`0`, at character 4) has 1 digit, an odd number: a digit too many or too few in it ("), "{odd}");
        let other = PeerScript { other: Some(PeerListener { greeting_hex: "f".into(), ..Default::default() }), ..spaced.clone() };
        let e = check(&other).unwrap_err();
        assert!(e.starts_with("the greeting of `other`: `greeting_hex` is not hex: group 1 (`f`, at character 1) has 1 digit"), "{e}");
        let dial = PeerScript { dial: Some(PeerListener { replies: vec![PeerReply { hex: "zz".into(), ..Default::default() }], ..Default::default() }), ..spaced.clone() };
        let e = check(&dial).unwrap_err();
        assert!(e.starts_with("reply 1 of `dial`: `hex` is not hex: `z` at character 1 (in group 1, `zz`)"), "{e}");
        let many = PeerScript { named: PeerListener { replies: vec![PeerReply { send: "x".into(), ..Default::default() }; 33], ..Default::default() }, ..Default::default() };
        assert!(check(&many).unwrap_err().starts_with("the first listener has 33 replies"));
        assert!(parse_log("ready\nopen 0 0\nrecv 0 0 101000044d515454\n").describe().contains("    hex: 101000044d515454\n"));
    }

    #[test]
    fn a_byte_is_two_digits_written_together() {
        assert_eq!(hex_bytes("01 00 0b00\n1d\u{200b}ff\u{a0}").unwrap(), vec![0x01, 0x00, 0x0b, 0x00, 0x1d, 0xff]);
        assert_eq!(hex_bytes("").unwrap(), Vec::<u8>::new());
        assert_eq!(hex_bytes("1d 00*3 FF").unwrap(), vec![0x1d, 0, 0, 0, 0xff]);
        // A space inside a byte goes with a miscount: it is refused, never
        // read as a separator that regroups the digits.
        assert!(hex_bytes("1 2 3 4").unwrap_err().starts_with("group 1 (`1`, at character 1) has 1 digit and the group after it (`2`) 1 digit, both odd: a space stands inside a byte between them"));
        assert!(hex_bytes("01 0 b 00").unwrap_err().starts_with("group 2 (`0`, at character 4) has 1 digit and the group after it (`b`) 1 digit, both odd"));
        assert!(hex_bytes("0000000 01 00 0b 00\n0000006").unwrap_err().starts_with("group 1 (`0000000`, at line 1, column 1) has 7 digits, an odd number: a digit too many or too few in it"));
        // A dump's lines are counted as written.
        assert!(hex_bytes("01 00\n0b 0\n").unwrap_err().starts_with("group 4 (`0`, at line 2, column 4) has 1 digit"));
        // Positions count the text as written; a long group is quoted by its ends.
        let long = format!("{}0g 00", "ab ".repeat(300));
        let e = hex_bytes(&long).unwrap_err();
        assert!(e.starts_with("`g` at character 902 (in group 301, `0g`) is not a hex digit"), "{e}");
        // A long group with a stray digit cannot be searched: the answer
        // says how to write it so that the next one can.
        let run = "00".repeat(40) + "0";
        let e = hex_bytes(&run).unwrap_err();
        assert!(e.starts_with("group 1 (`0000000000…0000000000`, at character 1) has 81 digits, an odd number") && e.contains("long runs as `00*N`"), "{e}");
        // A character that cannot be seen is named by its code point;
        // whitespace and zero-width characters only separate.
        assert!(hex_bytes("ff\u{7f}00").unwrap_err().starts_with("U+007F at character 3"));
        assert!(hex_bytes("ff`00").unwrap_err().starts_with("a backtick at character 3"));
        // A repeat is one byte and a count within a reply's size.
        let too_many = format!("00*{}", MOST_BYTES + 1);
        for bad in ["0*3", "+0*3", "+f*2", "00*", "00*0", "00*x", "00*+3", "000*2", too_many.as_str()] {
            assert!(hex_bytes(bad).unwrap_err().contains("is no repeat"), "{bad}");
        }
        assert!(hex_bytes(&format!("00*{MOST_BYTES} 00")).unwrap_err().starts_with("more than 60000 bytes by group 2"));
        // A line of the peer's log cut short in a byte gives no half byte.
        assert_eq!(unhex("abab0"), vec![0xab, 0xab]);
        // The record keeps runs as repeats, which read back to the same bytes.
        let bytes = [&[0x1d][..], &[0u8; 30][..], &[0xff, 0x00, 0x00][..]].concat();
        assert_eq!(canonical(&bytes), "1d 00*30 ff0000");
        assert_eq!(hex_bytes(&canonical(&bytes)).unwrap(), bytes);
        assert_eq!(canonical(&[1, 0, 11, 0]), "01000b00");
        assert_eq!(canonical(&[]), "");
    }

    #[test]
    fn a_reply_is_measured_with_its_placeholders_filled_in() {
        // Short enough as written (the canary is longer than its
        // placeholder), too long once each placeholder is filled in.
        let session = Session::fixed(None);
        let k = MOST_BYTES / session.canary.len() + 1;
        let big = PeerScript { named: PeerListener { replies: vec![PeerReply { send: "{{canary}}".repeat(k), ..Default::default() }], ..Default::default() }, ..Default::default() };
        assert!(check(&big).is_ok());
        assert!(filled_fits(&big, &session).unwrap_err().starts_with("reply 1 of the first listener is "), "{:?}", filled_fits(&big, &session));
        assert!(filled_fits(&script(), &session).is_ok());
    }

    #[test]
    fn the_run_keeps_its_exit_status_inside_the_wrapper() {
        let w = wrap(".ngnomes-repro/repro a", 65, &Place::at("/tmp/.ngnomes-peer-t"));
        assert!(w.starts_with(": > /tmp/.ngnomes-peer-t/log; /tmp/.ngnomes-peer-t/peer /tmp/.ngnomes-peer-t/spec /tmp/.ngnomes-peer-t/log .ngnomes-repro/.peer/received 65 &"), "{w}");
        assert!(w.contains("( .ngnomes-repro/repro a ); ngnomes_rc=$?") && w.ends_with("exit $ngnomes_rc"), "{w}");
        // Each execution's peer is its own, outside the reproducer's directory.
        let (a, b) = (Place::draw(), Place::draw());
        assert!(a != b && a.dir().starts_with(PLACE_PREFIX) && !a.dir().contains(REPRO_DIR), "{a:?} {b:?}");
        assert_eq!(remove_command(&a), format!("rm -rf -- '{}'", a.dir()));
        assert!(std::panic::catch_unwind(|| Place::at("/tmp/a b")).is_err());
    }

    /// Each execution's peer is compiled afresh into its own place, from
    /// the fixed text, after its script is checked; the specification is
    /// written beside it, and the received bytes go where the reproducer
    /// reads them.
    #[tokio::test]
    async fn each_executions_peer_is_compiled_into_its_own_place() {
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        let place = Place::at("/tmp/.ngnomes-peer-ab");
        let session = Session::fixed(Some(&script()));
        assert!(prepare(&sb, &script(), &session, &place).await.unwrap().is_ok());
        let cmds = sb.commands();
        assert!(cmds[0].contains("cat > '/tmp/.ngnomes-peer-ab/peer.c'") && cmds[0].contains("nGnomes loopback peer"), "{cmds:?}");
        assert_eq!(cmds[1], "mkdir -p .ngnomes-repro/.peer && cc -O1 -o /tmp/.ngnomes-peer-ab/peer /tmp/.ngnomes-peer-ab/peer.c");
        assert!(cmds[2].contains("cat > '/tmp/.ngnomes-peer-ab/spec'"), "{cmds:?}");
        // A script that does not fit is refused before anything is compiled.
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        assert!(prepare(&sb, &PeerScript::default(), &session, &place).await.unwrap().is_err());
        assert!(sb.commands().is_empty());
        // One that does not compile says so.
        let sb = ngnomes_sandbox::ScriptedSandbox::new();
        sb.on("cc -O1 -o /tmp/.ngnomes-peer-ab/peer", 1, "no compiler");
        assert!(prepare(&sb, &script(), &session, &place).await.unwrap().is_err_and(|e| e.contains("could not be compiled")));
    }

    #[test]
    fn the_log_is_parsed_per_connection() {
        let log = format!("ready\nopen 0 0\nrecv 0 0 {}\nrecv 0 0 {}\nsent 0 0 99\nclose 0 0\nopen 1 1\nrecv 1 1 {}\nsent 1 1 40\n", hex(b"GET /start HTTP/1.1\r\n"), hex(b"Host: x\r\n\r\n"), hex(b"GET /next HTTP/1.1\r\n\r\n"));
        let r = parse_log(&log);
        assert!(r.ready && r.error.is_none());
        assert_eq!((r.opened(0), r.opened(1), r.sent), (1, 1, [1, 1, 0]));
        assert_eq!(r.received(0).next().unwrap(), b"GET /start HTTP/1.1\r\nHost: x\r\n\r\n");
        let d = r.describe();
        assert!(d.contains("the peer: 1 connection(s), 1 repl(y/ies) sent") && d.contains("    GET /next HTTP/1.1"), "{d}");
        assert_eq!(parse_log("error Address already in use\n").describe(), "the peer did not start: Address already in use\n");
    }

    /// The log is read up to its limit, and one with more to read is cut
    /// wherever the limit fell: inside the last line too, which then reads
    /// as a line of its own. Run in the shell on a log in a temporary
    /// directory, as the container keeps it.
    #[test]
    fn a_log_cut_inside_its_last_line_is_cut() {
        use std::fs;
        let dir = std::env::temp_dir().join(format!("ngnomes-peerlog-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let place = Place::at(dir.to_str().unwrap());
        // One reply, then messages nothing answered, then the target's close.
        let mut log = String::from("ready\nopen 0 3\nrecv 0 3 aa\nsent 0 3 1\nopen 0 4\n");
        let fill = format!("recv 0 3 {}\n", "ab".repeat(2000));
        while LOG_BYTES - 3 - log.len() >= fill.len() + 12 {
            log.push_str(&fill);
        }
        let rest = LOG_BYTES - 3 - log.len();
        log.push_str(&format!("recv 0 3 {}\n", "ab".repeat((rest - 10) / 2)));
        assert_eq!(log.len(), LOG_BYTES - 3, "the limit falls three bytes into the last line");
        log.push_str("close 0 3\n");
        fs::write(place.log(), &log).unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(record_command(&place)).current_dir(&dir).output().unwrap();
        let rec = parse_record(&String::from_utf8_lossy(&out.stdout));
        let one = PeerScript { named: PeerListener { replies: vec![PeerReply::default()], ..Default::default() }, ..Default::default() };
        assert!(parse_log(&log).left_waiting(&one).is_none(), "the whole log: the target closed the connection");
        assert!(rec.ready && rec.cut, "read up to the limit, and cut");
        assert_eq!(rec.left_waiting(&one), None, "a cut log says nothing of its end");
        // A log within the limit is read whole and not cut.
        fs::write(place.log(), "ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 bb\n").unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(record_command(&place)).current_dir(&dir).output().unwrap();
        let rec = parse_record(&String::from_utf8_lossy(&out.stdout));
        assert!(!rec.cut && rec.left_waiting(&one) == Some((0, &[0xbb][..])));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The peer has three listeners: a line about any other is not the
    /// peer's, and asks nothing of a record.
    #[test]
    fn a_listener_the_peer_does_not_have_is_passed_over() {
        let one = PeerScript { named: PeerListener { replies: vec![PeerReply::default()], ..Default::default() }, ..Default::default() };
        let rec = parse_log("ready\nopen 3 0\nrecv 3 0 aa\n");
        assert_eq!((rec.left_waiting(&one), rec.reply_due(&one), rec.opened(3)), (None, false, 0));
        let odd = Record { unanswered: vec![(7, 0, vec![1])], ..Default::default() };
        assert_eq!((odd.left_waiting(&one), odd.reply_due(&one)), (None, false));
    }

    #[test]
    fn a_credential_is_found_in_the_positions_the_protocols_define() {
        let token = "ngn0123456789abcdef01234567";
        // base64("alice:ngn0123456789abcdef01234567")
        let basic = "YWxpY2U6bmduMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3";
        let http = format!("GET /next HTTP/1.1\r\nHost: 127.0.0.2:1\r\nAuthorization: Basic {basic}\r\nAccept: */*\r\n\r\n");
        assert_eq!(credentials(http.as_bytes(), token), vec![format!("Authorization: Basic {basic}")]);
        assert_eq!(credentials(format!("GET / HTTP/1.1\r\nCookie: sid={token}\r\n\r\n").as_bytes(), token).len(), 1);
        assert_eq!(credentials(format!("USER alice\r\nPASS {token}\r\n").as_bytes(), token), vec![format!("PASS {token}")]);
        assert_eq!(credentials(format!("a1 LOGIN alice {token}\r\n").as_bytes(), token).len(), 1, "a tagged command");
        assert_eq!(credentials(format!("EHLO x\r\nAUTH PLAIN\r\n{basic}\r\n").as_bytes(), token).len(), 1, "the answer to the challenge");
        // The token elsewhere is not a credential: a URL, a referrer, a body.
        for other in [format!("GET /?q={token} HTTP/1.1\r\nReferer: http://x/?q={token}\r\n\r\n"), format!("POST / HTTP/1.1\r\nContent-Length: 30\r\n\r\n{token}"), format!("RCPT TO:<{token}@x>\r\n")] {
            assert!(credentials(other.as_bytes(), token).is_empty(), "{other}");
        }
        assert!(credentials(http.as_bytes(), "ngnffffffffffffffffffffffff").is_empty());
    }
}
