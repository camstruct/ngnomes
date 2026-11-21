//! The harness's loopback peer.
//!
//! Reproduction containers have no network and a reproducer may open no
//! socket (`screen`). A defect that shows only when the target talks to
//! someone (a reply it parses, a redirect it follows, a credential it
//! sends) is given a peer owned by the harness instead: `peer.c`, fixed
//! text compiled in the container and started on loopback addresses for
//! the length of one run. It sends the canned bytes of a `PeerScript`
//! and records what it receives. The model supplies those bytes as data
//! and nothing else; the reproducer is given the first listener's
//! address in its environment and still opens no socket itself.
//!
//! A second listener sits on another loopback host at an address drawn
//! per run and given to nobody. The target can only learn it from what
//! the first listener sends, which is what lets code say that a
//! credential arriving there went to a party the application never named.

use std::collections::BTreeMap;

use ngnomes_core::domain::{PeerListener, PeerScript};
use ngnomes_core::error::Result;
use ngnomes_sandbox::{ExecOptions, Sandbox};

use crate::tools::{write_command, REPRO_DIR};

/// The peer program. Fixed text.
pub const SOURCE: &str = include_str!("peer.c");

const RECORD_MARK: &str = "NGNOMES-PEER-RECORD";

pub fn dir() -> String {
    format!("{REPRO_DIR}/.peer")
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

fn unhex(text: &str) -> Vec<u8> {
    let t = text.trim().as_bytes();
    t.chunks(2).filter_map(|c| std::str::from_utf8(c).ok().and_then(|s| u8::from_str_radix(s, 16).ok())).collect()
}

/// The peer's specification file: addresses, and every reply as hex with
/// the placeholders filled in.
pub fn spec(script: &PeerScript, session: &Session) -> String {
    let mut out = String::new();
    let listener = |out: &mut String, verb: &str, addr: &str, l: &PeerListener| {
        let (host, port) = addr.split_once(':').unwrap_or((addr, "0"));
        out.push_str(&format!("{verb} {host} {port}\n"));
        if !l.greeting.is_empty() || !l.greeting_hex.is_empty() {
            out.push_str(&format!("greet {}{}\n", hex(session.fill(&l.greeting).as_bytes()), hex(&unhex(&l.greeting_hex))));
        }
        for r in &l.replies {
            out.push_str(&format!("reply {} {}{}\n", u8::from(r.close), hex(session.fill(&r.send).as_bytes()), hex(&unhex(&r.hex))));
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

/// Limits a script must keep; the peer holds no more.
pub fn check(script: &PeerScript) -> std::result::Result<(), String> {
    for l in std::iter::once(&script.named).chain(script.other.iter()).chain(script.dial.iter()) {
        if l.replies.len() > 32 {
            return Err("a listener answers at most 32 messages".into());
        }
        if l.replies.iter().any(|r| r.send.len() + r.hex.len() / 2 > 60_000) || l.greeting.len() + l.greeting_hex.len() / 2 > 60_000 {
            return Err("a reply is at most 60000 bytes".into());
        }
        if let Some(bad) = l.replies.iter().map(|r| &r.hex).chain(std::iter::once(&l.greeting_hex)).find(|h| h.len() % 2 != 0 || !h.bytes().all(|b| b.is_ascii_hexdigit())) {
            return Err(format!("`{}` is not hex: two hex digits per byte, nothing else", bad.chars().take(40).collect::<String>()));
        }
    }
    if script.named.replies.is_empty() && script.named.greeting.is_empty() && script.named.greeting_hex.is_empty() && script.other.is_none() && script.dial.is_none() {
        return Err("the peer has nothing to say: give `replies` (and `greeting` for a server that speaks first)".into());
    }
    Ok(())
}

/// Compile the peer once per container and write this run's specification.
pub async fn prepare(sandbox: &dyn Sandbox, script: &PeerScript, session: &Session) -> Result<std::result::Result<(), String>> {
    let d = dir();
    let opts = ExecOptions::timeout(120);
    if !sandbox.exec(&format!("test -x {d}/peer"), &opts).await?.success() {
        sandbox.exec(&write_command(&format!("{d}/peer.c"), SOURCE), &opts).await?;
        let out = sandbox.exec(&format!("cc -O1 -o {d}/peer {d}/peer.c"), &opts).await?;
        if !out.success() {
            return Ok(Err(format!("the loopback peer could not be compiled: {}", ngnomes_agent::truncate(&out.describe(), 600))));
        }
    }
    sandbox.exec(&write_command(&format!("{d}/spec"), &spec(script, session)), &opts).await?;
    Ok(Ok(()))
}

/// `run` with the peer up around it: started, awaited, stopped; the
/// run's own exit status is kept.
pub fn wrap(run: &str, seconds: u64) -> String {
    let d = dir();
    format!(
        ": > {d}/log; {d}/peer {d}/spec {d}/log {d}/received {seconds} & ngnomes_peer=$!; ngnomes_n=0; while ! grep -q '^ready\\|^error' {d}/log 2>/dev/null && [ $ngnomes_n -lt 50 ]; do sleep 0.1; ngnomes_n=$((ngnomes_n+1)); done; ( {run} ); ngnomes_rc=$?; sleep 0.3; kill $ngnomes_peer 2>/dev/null; wait $ngnomes_peer 2>/dev/null; exit $ngnomes_rc",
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
fn record_command() -> String {
    let log = format!("{}/log", dir());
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

/// Read the log of the run that just ended. Long messages are cut: what
/// is judged (the head of a request, a command line) comes first. The
/// log is read whole up to [`LOG_BYTES`], since whether the target was
/// left waiting is decided by its end; a longer one is marked cut.
pub async fn record(sandbox: &dyn Sandbox) -> Result<Record> {
    // Read whole: kept by its end, a long log would lose the mark and the first lines.
    let out = sandbox.exec(&record_command(), &ExecOptions::timeout(30).capturing(LOG_BYTES + 4_096)).await?;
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
        let odd = PeerScript { named: PeerListener { replies: vec![PeerReply { hex: "d0 00".into(), ..Default::default() }], ..Default::default() }, ..Default::default() };
        assert!(check(&odd).unwrap_err().contains("is not hex"));
        assert!(parse_log("ready\nopen 0 0\nrecv 0 0 101000044d515454\n").describe().contains("    hex: 101000044d515454\n"));
    }

    #[test]
    fn the_run_keeps_its_exit_status_inside_the_wrapper() {
        let w = wrap(".ngnomes-repro/repro a", 65);
        assert!(w.starts_with(": > .ngnomes-repro/.peer/log; .ngnomes-repro/.peer/peer .ngnomes-repro/.peer/spec .ngnomes-repro/.peer/log .ngnomes-repro/.peer/received 65 &"), "{w}");
        assert!(w.contains("( .ngnomes-repro/repro a ); ngnomes_rc=$?") && w.ends_with("exit $ngnomes_rc"), "{w}");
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
        fs::create_dir_all(dir.join(super::dir())).unwrap();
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
        fs::write(dir.join(super::dir()).join("log"), &log).unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(record_command()).current_dir(&dir).output().unwrap();
        let rec = parse_record(&String::from_utf8_lossy(&out.stdout));
        let one = PeerScript { named: PeerListener { replies: vec![PeerReply::default()], ..Default::default() }, ..Default::default() };
        assert!(parse_log(&log).left_waiting(&one).is_none(), "the whole log: the target closed the connection");
        assert!(rec.ready && rec.cut, "read up to the limit, and cut");
        assert_eq!(rec.left_waiting(&one), None, "a cut log says nothing of its end");
        // A log within the limit is read whole and not cut.
        fs::write(dir.join(super::dir()).join("log"), "ready\nopen 0 0\nrecv 0 0 aa\nsent 0 0 1\nrecv 0 0 bb\n").unwrap();
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(record_command()).current_dir(&dir).output().unwrap();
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
