//! Claude Code as a provider: drives the locally installed `claude` CLI in
//! headless mode (`claude -p`) on the operator's own Claude login.
//!
//! * Claude Code's built-in tools are disabled (`--tools ""`), so nothing it
//!   does can touch the host; nGnomes' own tools still run in the sandbox.
//! * Tool calling uses `--json-schema` structured output: every turn the
//!   model must answer `{action: "call", calls: [{tool, arguments}, …]}`
//!   or `{action: "answer", answer}`, which the CLI validates and returns
//!   in `structured_output`. No prose parsing. A turn may carry several
//!   calls, run in order, as an API turn can: one call per turn made every
//!   read of a file a whole turn.
//! * Conversations continue with `--resume <session_id>`: the provider
//!   remembers which transcript prefix each session has seen and sends only
//!   the new messages. If a resume fails, the whole transcript is replayed
//!   in a fresh session. A turn that listed more calls than a turn runs is
//!   told so at the head of the next one.
//!
//! Subscription terms are the operator's responsibility: this is their own
//! Claude Code login, used on their own machine, for their own scans.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use ngnomes_core::config::LlmConfig;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{ChatMessage, ChatRequest, ChatResponse, Error, LlmProvider, Result, Role, ToolCall, ToolSpec, Usage};

/// Environment variable naming the `claude` executable (tests point it at a
/// fake). `llm.base_url` is the config-file equivalent.
pub const BIN_ENV: &str = "NGNOMES_CLAUDE_BIN";

pub struct ClaudeCodeProvider {
    bin: String,
    model: String,
    timeout: Duration,
    max_retries: u32,
    /// transcript-prefix hash → the session that has seen exactly that prefix.
    sessions: Mutex<HashMap<u64, Session>>,
}

/// A CLI session, filed under the transcript prefix it has seen.
struct Session {
    id: String,
    /// Calls the session's last turn listed past [`MAX_CALLS_PER_TURN`]:
    /// the session holds them, but they never ran.
    unrun: usize,
}

/// Start the CLI. A file that some process still holds open for writing
/// cannot be run (ETXTBSY): a CLI written just before, while a fork
/// elsewhere in this process had not yet run its own program and still
/// held the descriptor. That passes in a moment, so the start is tried a
/// few times more.
async fn spawn(cmd: &mut tokio::process::Command) -> std::io::Result<tokio::process::Child> {
    let mut tries = 0u64;
    loop {
        match cmd.spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && tries < 5 => {
                tries += 1;
                tokio::time::sleep(std::time::Duration::from_millis(20 * tries)).await;
            }
            started => return started,
        }
    }
}

impl ClaudeCodeProvider {
    pub fn from_config(cfg: &LlmConfig) -> Result<Self> {
        let bin = std::env::var(BIN_ENV).ok().filter(|b| !b.trim().is_empty()).unwrap_or_else(|| cfg.effective_base_url());
        Ok(Self {
            bin,
            model: cfg.effective_model(),
            timeout: Duration::from_secs(cfg.request_timeout_secs.max(60) * 5),
            max_retries: cfg.max_retries,
            sessions: Mutex::new(HashMap::new()),
        })
    }

    /// Flags that keep the CLI's own context out of every call: without
    /// them each `claude -p` carries the user's MCP tool schemas, skills,
    /// settings and dynamic system-prompt sections (measured at 5.8 k
    /// tokens per call against 0.6 k with these flags). The empty MCP
    /// config is a file because the flag takes paths.
    fn lean_flags(&self) -> Vec<String> {
        let mut flags = vec![
            "--disable-slash-commands".to_string(),
            "--setting-sources".to_string(),
            String::new(),
            "--exclude-dynamic-system-prompt-sections".to_string(),
        ];
        let empty = std::env::temp_dir().join("ngnomes-empty-mcp.json");
        if std::fs::read_to_string(&empty).map(|t| t.trim() == EMPTY_MCP).unwrap_or(false) || std::fs::write(&empty, EMPTY_MCP).is_ok() {
            flags.push("--strict-mcp-config".into());
            flags.push("--mcp-config".into());
            flags.push(empty.to_string_lossy().into_owned());
        }
        flags
    }

    /// Fail with guidance if the CLI is not runnable.
    pub async fn check_available(&self) -> Result<()> {
        let mut cmd = tokio::process::Command::new(&self.bin);
        cmd.arg("--version").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let out = async { spawn(&mut cmd).await?.wait_with_output().await }
            .await
            .map_err(|e| Error::Provider(format!("cannot run `{}`: {e}. Install Claude Code or set {BIN_ENV}", self.bin)))?;
        if !out.status.success() {
            return Err(Error::Provider(format!("`{} --version` failed: {}", self.bin, String::from_utf8_lossy(&out.stderr).trim())));
        }
        Ok(())
    }

    /// The prompt goes over stdin and a long system prompt through a
    /// file: a single process argument is capped by the kernel (128 KiB on
    /// Linux) and a verifier prompt or transcript can exceed it.
    async fn invoke(&self, args: &[String], prompt: &str) -> Result<CliResult> {
        let mut args: Vec<String> = args.to_vec();
        let mut system_file = None;
        if let Some(i) = args.iter().position(|a| a == "--system-prompt") {
            if args.get(i + 1).map(|s| s.len() > SYSTEM_PROMPT_ARG_MAX).unwrap_or(false) {
                let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
                let path = std::env::temp_dir().join(format!("ngnomes-system-{}-{nonce}.md", std::process::id()));
                std::fs::write(&path, &args[i + 1]).map_err(|e| Error::Provider(format!("writing the system prompt file: {e}")))?;
                args[i] = "--system-prompt-file".into();
                args[i + 1] = path.to_string_lossy().into_owned();
                system_file = Some(path);
            }
        }
        let mut cmd = tokio::process::Command::new(&self.bin);
        cmd.args(&args)
            // Allow running from inside another Claude Code session.
            .env_remove("CLAUDECODE")
            .env_remove("CLAUDE_CODE_ENTRYPOINT")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = spawn(&mut cmd).await.map_err(|e| Error::Provider(format!("cannot run `{}`: {e}", self.bin)))?;
        if let Some(mut stdin) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            // A CLI that exits before reading closes the pipe; its exit
            // status and output are what matter then.
            let _ = stdin.write_all(prompt.as_bytes()).await;
            let _ = stdin.shutdown().await;
        }
        let out = tokio::time::timeout(self.timeout, child.wait_with_output());
        let out = out
            .await
            .map_err(|_| Error::Provider(format!("claude -p exceeded {}s", self.timeout.as_secs())))?
            .map_err(|e| Error::Provider(format!("waiting for claude: {e}")));
        if let Some(path) = system_file {
            let _ = std::fs::remove_file(path);
        }
        let out = out?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && stdout.trim().is_empty() {
            return Err(Error::Provider(format!("claude -p exited {}: {}", out.status, stderr.trim().chars().take(400).collect::<String>())));
        }
        parse_cli_output(&stdout).map_err(|e| Error::Provider(format!("{e}; stderr: {}", stderr.trim().chars().take(300).collect::<String>())))
    }
}

/// What we read back from `--output-format json`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct CliResult {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub structured_output: Option<Value>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub usage: CliUsage,
    #[serde(default)]
    pub total_cost_usd: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
pub struct CliUsage {
    #[serde(default)]
    pub input_tokens: u32,
    #[serde(default)]
    pub output_tokens: u32,
    #[serde(default)]
    pub cache_read_input_tokens: u32,
    #[serde(default)]
    pub cache_creation_input_tokens: u32,
}

/// The CLI prints one JSON object; tolerate leading log lines.
pub fn parse_cli_output(stdout: &str) -> std::result::Result<CliResult, String> {
    let start = stdout.find('{').ok_or_else(|| format!("no JSON in claude output: {}", stdout.trim().chars().take(200).collect::<String>()))?;
    serde_json::from_str(&stdout[start..]).map_err(|e| format!("malformed claude output: {e}"))
}

/// Calls taken from one turn. The rest of a longer list does not run, and
/// the next turn of the session says so ([`unrun_notice`]).
pub const MAX_CALLS_PER_TURN: usize = 8;

/// Calls a turn listed past [`MAX_CALLS_PER_TURN`], which [`response_from`]
/// leaves out.
fn calls_past_cap(res: &CliResult) -> usize {
    res.structured_output
        .as_ref()
        .filter(|so| so.get("action").and_then(|a| a.as_str()) == Some("call"))
        .and_then(|so| so.get("calls"))
        .and_then(|c| c.as_array())
        .map(|c| c.len().saturating_sub(MAX_CALLS_PER_TURN))
        .unwrap_or(0)
}

/// What the head of the next turn says when the last one listed more
/// calls than a turn runs. The session holds the model's whole list and
/// the results come back for the first calls only: without this the model
/// reads the calls it is missing results for as calls that ran.
pub fn unrun_notice(unrun: usize) -> String {
    let listed = MAX_CALLS_PER_TURN + unrun;
    let missing = if unrun == 1 { format!("call {listed} did not run") } else { format!("calls {} to {listed} did not run", MAX_CALLS_PER_TURN + 1) };
    format!("[harness] Your last turn listed {listed} tool calls and a turn runs at most {MAX_CALLS_PER_TURN}: the first {MAX_CALLS_PER_TURN} ran and their results follow; {missing}. Make again the calls you still need.")
}

/// Structured-output schema for one turn.
pub fn turn_schema(tools: &[ToolSpec]) -> Value {
    let names: Vec<&str> = tools.iter().map(|t| t.name.as_str()).collect();
    let mut props = json!({
        "action": {"type": "string", "enum": ["call", "answer"], "description": "call tools, or give the final answer"},
        "answer": {"type": "string", "description": "the final answer text (action=answer)"}
    });
    if !names.is_empty() {
        // The arguments must match one tool's own schema: with an untyped
        // object the model occasionally emitted `{}` (3 of 224 calls on
        // libexpat). The API refuses anyOf at the root, not here.
        let shapes: Vec<Value> = tools.iter().map(|t| t.parameters.clone()).collect();
        // No bounds on the list: the schema stays as it was checked against
        // the installed CLI. An empty list is read as an answer, which the
        // agent's nudge handles, and the cap is in the description, with
        // calls past it named in the next turn.
        props["calls"] = json!({
            "type": "array",
            "description": format!("the tools to call (action=call), run in this order; at most {MAX_CALLS_PER_TURN}"),
            "items": {
                "type": "object",
                "properties": {
                    "tool": {"type": "string", "enum": names, "description": "tool to call"},
                    "arguments": {"anyOf": shapes, "description": "arguments for the tool, in that tool's schema"}
                },
                "required": ["tool", "arguments"]
            }
        });
    }
    json!({"type": "object", "properties": props, "required": ["action"]})
}

/// Tool descriptions and the calling protocol, appended to the system prompt.
pub fn tools_preamble(tools: &[ToolSpec]) -> String {
    if tools.is_empty() {
        return String::new();
    }
    let mut s = format!("\n\n# Tools\n\nYou work by calling tools. Each turn respond with action=\"call\" and `calls`, a list of one to {MAX_CALLS_PER_TURN} tool calls, each a `tool` and its `arguments` (matching the tool's parameter schema), or with action=\"answer\" and your final `answer`. The calls of a turn run in the order given, and their results arrive together in the next user message, one per call. A call does not see the results of the calls before it in the same turn: put calls in one turn when none needs another's result (reading several files), or when a later one needs only what an earlier one did (write a file, then run it); a call that depends on what a result says goes in a later turn.\n\nThe tools below exist only through that structured reply: they are not functions you can invoke directly, and a direct invocation fails with \"No such tool available\". That failure says nothing about the tools; reply with action=\"call\" instead of answering without them.\n");
    for t in tools {
        s.push_str(&format!("\n## {}\n{}\nParameters (JSON schema): {}\n", t.name, t.description, t.parameters));
    }
    s
}

fn render_user_turn(m: &ChatMessage) -> String {
    match m.role {
        Role::Tool => format!("Tool result for call {}:\n{}", m.tool_call_id.as_deref().unwrap_or("?"), m.content),
        _ => m.content.clone(),
    }
}

fn render_full(messages: &[ChatMessage]) -> String {
    let mut s = String::new();
    for m in messages {
        match m.role {
            Role::System => {}
            Role::User | Role::Tool => {
                s.push_str("[user]\n");
                s.push_str(&render_user_turn(m));
                s.push_str("\n\n");
            }
            Role::Assistant => {
                s.push_str("[assistant]\n");
                if !m.content.is_empty() {
                    s.push_str(&m.content);
                    s.push('\n');
                }
                if !m.tool_calls.is_empty() {
                    let calls: Vec<Value> = m.tool_calls.iter().map(|c| json!({"tool": c.name, "arguments": c.arguments})).collect();
                    s.push_str(&json!({"action": "call", "calls": calls}).to_string());
                    s.push('\n');
                }
                s.push('\n');
            }
        }
    }
    s.push_str("[user]\nContinue from the transcript above.");
    s
}

fn hash_prefix(messages: &[ChatMessage]) -> u64 {
    let mut h = DefaultHasher::new();
    for m in messages {
        (m.role as u8).hash(&mut h);
        m.content.hash(&mut h);
        m.tool_call_id.hash(&mut h);
        for c in &m.tool_calls {
            c.id.hash(&mut h);
            c.name.hash(&mut h);
            c.arguments.to_string().hash(&mut h);
        }
    }
    h.finish()
}

const EMPTY_MCP: &str = "{\"mcpServers\":{}}";

/// System prompts longer than this travel in a file (`--system-prompt-file`).
const SYSTEM_PROMPT_ARG_MAX: usize = 32 * 1024;

/// Whether an error text from the CLI reports an exhausted usage
/// allowance (the subscription's rolling windows) or a rate limit, as
/// opposed to a refusal, a bad request or a crash. Those messages name the
/// limit and when it resets; Claude Code's own wait-for-reset mode is not
/// used because a headless call that sleeps for hours would exceed the
/// per-call timeout, so the orchestrator holds and probes instead.
///
/// The wording changes with the CLI and with the kind of allowance: a
/// model of its own has one ("You've reached your <model> limit. Switch
/// to another model, or manage usage credits at …"), which names neither
/// a reset nor a retry. What every such message has is the allowance
/// reached or the page that manages it.
pub fn is_usage_limit(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    t.contains("usage limit")
        || t.contains("rate limit")
        || t.contains("rate_limit")
        || t.contains("hit your limit")
        || (t.contains("reached your") && t.contains("limit"))
        || t.contains("usage credits")
        || t.contains("/settings/usage")
        || t.contains("(429)")
        || t.contains("429 ")
        || (t.contains("limit") && (t.contains("reset") || t.contains("try again")))
}

/// Split a transcript into (system text, the rest).
fn split_system(messages: &[ChatMessage]) -> (String, Vec<ChatMessage>) {
    let system = messages.iter().filter(|m| m.role == Role::System).map(|m| m.content.clone()).collect::<Vec<_>>().join("\n\n");
    let rest = messages.iter().filter(|m| m.role != Role::System).cloned().collect();
    (system, rest)
}

/// Turn the CLI's structured output into a response.
pub fn response_from(res: &CliResult, model: &str, call_seq: u64) -> Result<ChatResponse> {
    if res.is_error {
        return Err(Error::Provider(format!("claude reported an error: {}", res.result.trim())));
    }
    let usage = Usage {
        prompt_tokens: res.usage.input_tokens + res.usage.cache_read_input_tokens + res.usage.cache_creation_input_tokens,
        completion_tokens: res.usage.output_tokens,
        cached_tokens: res.usage.cache_read_input_tokens,
    };
    let Some(so) = &res.structured_output else {
        // No schema in play (no tools): the plain result is the answer.
        return Ok(ChatResponse { model: model.into(), content: res.result.clone(), usage, tool_calls: vec![] });
    };
    match so.get("action").and_then(|a| a.as_str()) {
        Some("call") => {
            // A list of calls; a lone `tool` and `arguments`, as the schema
            // once asked, is one call.
            let listed: Vec<Value> = match so.get("calls").and_then(|c| c.as_array()) {
                Some(calls) => calls.iter().take(MAX_CALLS_PER_TURN).cloned().collect(),
                None => vec![so.clone()],
            };
            let tool_calls: Vec<ToolCall> = listed
                .iter()
                .enumerate()
                .map(|(i, c)| ToolCall {
                    id: if i == 0 { format!("cc-{call_seq}") } else { format!("cc-{call_seq}-{i}") },
                    name: c.get("tool").and_then(|t| t.as_str()).unwrap_or("").to_string(),
                    arguments: c.get("arguments").cloned().unwrap_or_else(|| json!({})),
                })
                .collect();
            if tool_calls.is_empty() {
                // An empty list calls nothing: read as an answer, which the agent's nudge handles.
                return Ok(ChatResponse { model: model.into(), content: res.result.clone(), usage, tool_calls: vec![] });
            }
            Ok(ChatResponse { model: model.into(), content: String::new(), usage, tool_calls })
        }
        _ => Ok(ChatResponse {
            model: model.into(),
            content: so.get("answer").and_then(|a| a.as_str()).map(String::from).unwrap_or_else(|| res.result.clone()),
            usage,
            tool_calls: vec![],
        }),
    }
}

#[async_trait]
impl LlmProvider for ClaudeCodeProvider {
    fn name(&self) -> &str {
        "claude-code"
    }
    fn default_model(&self) -> &str {
        &self.model
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let model = req.model.clone().unwrap_or_else(|| self.model.clone());
        let (system, rest) = split_system(&req.messages);
        let mut system = system;
        system.push_str(&tools_preamble(&req.tools));
        if req.json && req.tools.is_empty() {
            system.push_str("\n\nRespond with a single JSON object and nothing else.");
        }

        let mut base: Vec<String> = vec![
            "-p".into(),
            "--output-format".into(),
            "json".into(),
            "--tools".into(),
            String::new(),
            "--model".into(),
            model.clone(),
        ];
        base.extend(self.lean_flags());
        if !req.tools.is_empty() {
            base.push("--json-schema".into());
            base.push(turn_schema(&req.tools).to_string());
        }

        // Resume if a session has seen everything but the newest user/tool turns.
        let mut split_at = None;
        let mut session = None;
        {
            let sessions = self.sessions.lock().unwrap();
            for n in (1..rest.len()).rev() {
                if rest[n - 1].role == Role::Assistant {
                    if let Some(s) = sessions.get(&hash_prefix(&rest[..n])) {
                        split_at = Some(n);
                        session = Some((s.id.clone(), s.unrun));
                        break;
                    }
                }
            }
        }

        let call_seq = rest.len() as u64;
        let mut last_err = None;
        for attempt in 0..=self.max_retries {
            let (args, prompt) = match (&session, split_at) {
                (Some((sid, unrun)), Some(n)) if attempt == 0 => {
                    let mut a = base.clone();
                    a.push("--resume".into());
                    a.push(sid.clone());
                    // The session holds every call its last turn listed;
                    // only the first ones have results below.
                    let notice = (*unrun > 0).then(|| unrun_notice(*unrun));
                    let prompt = notice.into_iter().chain(rest[n..].iter().map(render_user_turn)).collect::<Vec<_>>().join("\n\n");
                    (a, prompt)
                }
                _ => {
                    let mut a = base.clone();
                    a.push("--system-prompt".into());
                    a.push(system.clone());
                    let prompt = if rest.len() == 1 && rest[0].role == Role::User { rest[0].content.clone() } else { render_full(&rest) };
                    (a, prompt)
                }
            };
            match self.invoke(&args, &prompt).await {
                Ok(res) if res.is_error && is_usage_limit(&res.result) => {
                    return Err(Error::UsageLimit(res.result.trim().chars().take(300).collect()));
                }
                Err(e) if is_usage_limit(&e.to_string()) => return Err(Error::UsageLimit(e.to_string().chars().take(300).collect())),
                Ok(res) if !res.is_error => {
                    let resp = response_from(&res, &model, call_seq)?;
                    if !res.session_id.is_empty() {
                        let mut seen = rest.clone();
                        seen.push(resp.as_message());
                        self.sessions.lock().unwrap().insert(hash_prefix(&seen), Session { id: res.session_id.clone(), unrun: calls_past_cap(&res) });
                    }
                    return Ok(resp);
                }
                Ok(res) => last_err = Some(format!("claude reported an error: {}", res.result.trim().chars().take(300).collect::<String>())),
                Err(e) => last_err = Some(e.to_string()),
            }
            if attempt < self.max_retries {
                tokio::time::sleep(Duration::from_millis(500 * (attempt as u64 + 1))).await;
            }
        }
        Err(Error::Provider(format!("claude-code: giving up after {} attempt(s): {}", self.max_retries + 1, last_err.unwrap_or_default())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::config::Provider;
    use std::path::PathBuf;

    /// A fake `claude` that logs its argv and prompt and answers from a
    /// script of JSON lines (one per invocation).
    fn fake_claude(dir: &PathBuf, responses: &[&str]) -> String {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("responses.jsonl"), responses.join("\n") + "\n").unwrap();
        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 9.9.9; exit 0; fi\n\
             n=$(cat '{d}/count' 2>/dev/null || echo 0)\n\
             printf 'ARGS: %s STDIN: %s\\n' \"$(echo \"$*\" | tr '\\n' ' ')\" \"$(cat | tr '\\n' ' ')\" >> '{d}/calls.log'\n\
             n=$((n+1)); echo $n > '{d}/count'\n\
             sed -n \"${{n}}p\" '{d}/responses.jsonl'\n",
            d = dir.display()
        );
        let path = dir.join("claude");
        std::fs::write(&path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path.to_string_lossy().to_string()
    }

    fn cfg(bin: &str) -> LlmConfig {
        LlmConfig { provider: Provider::ClaudeCode, base_url: Some(bin.into()), max_retries: 0, ..LlmConfig::default() }
    }

    fn spec() -> ToolSpec {
        ToolSpec { name: "read_file".into(), description: "Read a file".into(), parameters: json!({"type":"object","properties":{"path":{"type":"string"}}}) }
    }

    #[test]
    fn schema_and_preamble_list_the_tools() {
        let s = turn_schema(&[spec()]);
        let call = &s["properties"]["calls"]["items"];
        assert_eq!(s["properties"]["calls"]["type"], "array");
        // The list has no bounds in the schema, which stays as it was
        // checked against the installed CLI: an empty list is read as an
        // answer, and calls past the cap are cut and named next turn.
        assert!(s["properties"]["calls"].get("minItems").is_none() && s["properties"]["calls"].get("maxItems").is_none(), "{s}");
        let none = CliResult { structured_output: Some(json!({"action": "call", "calls": []})), ..parse_cli_output(r#"{"result":"nothing to call"}"#).unwrap() };
        let r = response_from(&none, "m", 1).unwrap();
        assert!(r.tool_calls.is_empty() && r.content == "nothing to call", "{r:?}");
        assert_eq!(call["properties"]["tool"]["enum"][0], "read_file");
        assert_eq!(call["properties"]["arguments"]["anyOf"][0]["properties"]["path"]["type"], "string");
        assert_eq!(s["required"][0], "action");
        assert!(turn_schema(&[])["properties"].get("calls").is_none());
        let p = tools_preamble(&[spec()]);
        assert!(p.contains("## read_file") && p.contains("action=\"call\"") && p.contains("run in the order given"));
        assert!(p.contains("not functions you can invoke directly"), "the model must not try native tool calls: {p}");
        assert!(tools_preamble(&[]).is_empty());
    }

    #[test]
    fn parses_cli_output_and_maps_actions() {
        let out = r#"some log line
{"type":"result","subtype":"success","is_error":false,"session_id":"s1","result":"{\"action\":\"call\"}","structured_output":{"action":"call","tool":"read_file","arguments":{"path":"Makefile"}},"usage":{"input_tokens":2,"output_tokens":4,"cache_read_input_tokens":10,"cache_creation_input_tokens":0},"total_cost_usd":0.01}"#;
        let res = parse_cli_output(out).unwrap();
        assert_eq!(res.session_id, "s1");
        let r = response_from(&res, "sonnet", 3).unwrap();
        assert_eq!(r.tool_calls[0].name, "read_file");
        assert_eq!(r.tool_calls[0].arguments["path"], "Makefile");
        assert_eq!(r.tool_calls[0].id, "cc-3");
        assert_eq!(r.usage.prompt_tokens, 12);

        let res = parse_cli_output(r#"{"session_id":"s2","result":"x","structured_output":{"action":"answer","answer":"done"}}"#).unwrap();
        assert_eq!(response_from(&res, "m", 1).unwrap().content, "done");
        let res = parse_cli_output(r#"{"session_id":"s3","result":"plain text"}"#).unwrap();
        assert_eq!(response_from(&res, "m", 1).unwrap().content, "plain text");
        let res = parse_cli_output(r#"{"is_error":true,"result":"rate limited"}"#).unwrap();
        assert!(response_from(&res, "m", 1).is_err());
        assert!(parse_cli_output("no json here").is_err());
    }

    #[tokio::test]
    async fn drives_the_cli_with_structured_output_and_resumes_sessions() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-{}", uuid::Uuid::new_v4()));
        let bin = fake_claude(
            &dir,
            &[
                r#"{"session_id":"sess-A","result":"","structured_output":{"action":"call","tool":"read_file","arguments":{"path":"Makefile"}},"usage":{"input_tokens":5,"output_tokens":2}}"#,
                r#"{"session_id":"sess-A","result":"","structured_output":{"action":"answer","answer":"it builds x"},"usage":{"input_tokens":3,"output_tokens":2}}"#,
            ],
        );
        let p = ClaudeCodeProvider::from_config(&cfg(&bin)).unwrap();
        p.check_available().await.unwrap();

        // Turn 1: fresh session with system prompt + schema.
        let mut msgs = vec![ChatMessage::system("be a build agent"), ChatMessage::user("build it")];
        let r1 = p.complete(ChatRequest::new(msgs.clone()).with_tools(vec![spec()])).await.unwrap();
        assert_eq!(r1.tool_calls[0].name, "read_file");
        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        let first = log.lines().next().unwrap();
        assert!(first.contains("-p --output-format json --tools  --model sonnet --disable-slash-commands --setting-sources  --exclude-dynamic-system-prompt-sections --strict-mcp-config --mcp-config "), "{first}");
        assert!(first.contains("ngnomes-empty-mcp.json --json-schema"), "{first}");
        assert!(first.contains("--system-prompt be a build agent"), "{first}");
        assert!(first.contains("## read_file"), "tool preamble goes into the system prompt: {first}");
        assert!(first.trim_end().ends_with("STDIN: build it"), "the prompt goes over stdin: {first}");
        assert!(!first.contains("--resume"));

        // Turn 2: assistant call + tool result → resume with only the new turn.
        msgs.push(r1.as_message());
        msgs.push(ChatMessage::tool_result(r1.tool_calls[0].id.clone(), "all: cc -o x x.c"));
        let r2 = p.complete(ChatRequest::new(msgs.clone()).with_tools(vec![spec()])).await.unwrap();
        assert_eq!(r2.content, "it builds x");
        assert!(r2.tool_calls.is_empty());
        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        let second = log.lines().nth(1).unwrap();
        assert!(second.contains("--resume sess-A"), "{second}");
        assert!(!second.contains("--system-prompt"), "resumed sessions keep their system prompt: {second}");
        assert!(second.trim_end().ends_with("all: cc -o x x.c"), "only the new turn is sent: {second}");
        assert!(second.contains("Tool result for call cc-"), "{second}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A turn may carry several calls: they come back in order, each with
    /// an id of its own, and the next turn of the session is sent every
    /// result. A lone call in the shape the schema once asked for is read
    /// too, and a list longer than a turn takes is cut.
    #[tokio::test]
    async fn a_turn_carries_several_calls_in_order() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-{}", uuid::Uuid::new_v4()));
        let two = r#"{"session_id":"sess-A","result":"","structured_output":{"action":"call","calls":[{"tool":"read_file","arguments":{"path":"a.c"}},{"tool":"read_file","arguments":{"path":"b.c"}}]}}"#;
        let done = r#"{"session_id":"sess-A","result":"","structured_output":{"action":"answer","answer":"read both"}}"#;
        let bin = fake_claude(&dir, &[two, done]);
        let p = ClaudeCodeProvider::from_config(&cfg(&bin)).unwrap();
        let mut msgs = vec![ChatMessage::system("sys"), ChatMessage::user("task")];
        let r = p.complete(ChatRequest::new(msgs.clone()).with_tools(vec![spec()])).await.unwrap();
        assert_eq!(r.tool_calls.iter().map(|c| (c.id.as_str(), c.arguments["path"].as_str().unwrap())).collect::<Vec<_>>(), vec![("cc-1", "a.c"), ("cc-1-1", "b.c")]);
        msgs.push(r.as_message());
        msgs.push(ChatMessage::tool_result("cc-1", "int a;"));
        msgs.push(ChatMessage::tool_result("cc-1-1", "int b;"));
        let r = p.complete(ChatRequest::new(msgs).with_tools(vec![spec()])).await.unwrap();
        assert_eq!(r.content, "read both");
        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        let second = log.lines().nth(1).unwrap();
        assert!(second.contains("--resume sess-A") && second.contains("Tool result for call cc-1: int a;") && second.contains("Tool result for call cc-1-1: int b;"), "{second}");
        assert!(!second.contains("did not run"), "every call of the turn ran: {second}");
        std::fs::remove_dir_all(&dir).ok();

        let one = CliResult { structured_output: Some(json!({"action": "call", "tool": "read_file", "arguments": {"path": "x"}})), ..parse_cli_output(r#"{"result":""}"#).unwrap() };
        assert_eq!(response_from(&one, "m", 4).unwrap().tool_calls[0].arguments["path"], "x");
        let many: Vec<Value> = (0..12).map(|i| json!({"tool": "read_file", "arguments": {"path": format!("{i}.c")}})).collect();
        let long = CliResult { structured_output: Some(json!({"action": "call", "calls": many})), ..parse_cli_output(r#"{"result":""}"#).unwrap() };
        assert_eq!(response_from(&long, "m", 4).unwrap().tool_calls.len(), MAX_CALLS_PER_TURN);
        // A transcript replayed in full shows a turn's calls in the shape the schema asks for.
        let mut m = ChatMessage::assistant_calls("", vec![ToolCall { id: "c1".into(), name: "read_file".into(), arguments: json!({"path": "a.c"}) }, ToolCall { id: "c2".into(), name: "read_file".into(), arguments: json!({"path": "b.c"}) }]);
        m.content.clear();
        let full = render_full(&[ChatMessage::user("task"), m]);
        assert!(full.contains(r#"{"action":"call","calls":[{"arguments":{"path":"a.c"},"tool":"read_file"},{"arguments":{"path":"b.c"},"tool":"read_file"}]}"#), "{full}");
    }

    /// A turn that lists more calls than a turn runs: the session holds
    /// them all, and the next turn carries results for the first eight
    /// only. It says, ahead of those results, which calls did not run, so
    /// the model does not read a missing call as one that ran. A turn
    /// within the cap is told nothing.
    #[tokio::test]
    async fn calls_past_the_cap_are_named_at_the_head_of_the_next_turn() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-{}", uuid::Uuid::new_v4()));
        let nine: Vec<Value> = (0..9).map(|i| json!({"tool": "read_file", "arguments": {"path": format!("{i}.c")}})).collect();
        let first = json!({"session_id": "sess-A", "result": "", "structured_output": {"action": "call", "calls": nine}}).to_string();
        let again = r#"{"session_id":"sess-A","result":"","structured_output":{"action":"call","calls":[{"tool":"read_file","arguments":{"path":"8.c"}}]}}"#;
        let done = r#"{"session_id":"sess-A","result":"","structured_output":{"action":"answer","answer":"read all nine"}}"#;
        let bin = fake_claude(&dir, &[&first, again, done]);
        let p = ClaudeCodeProvider::from_config(&cfg(&bin)).unwrap();
        let mut msgs = vec![ChatMessage::system("sys"), ChatMessage::user("task")];
        let mut ran = Vec::new();
        for _ in 0..2 {
            let r = p.complete(ChatRequest::new(msgs.clone()).with_tools(vec![spec()])).await.unwrap();
            msgs.push(r.as_message());
            for c in &r.tool_calls {
                let path = c.arguments["path"].as_str().unwrap().to_string();
                msgs.push(ChatMessage::tool_result(c.id.clone(), format!("contents of {path}")));
                ran.push(path);
            }
        }
        let r = p.complete(ChatRequest::new(msgs).with_tools(vec![spec()])).await.unwrap();
        assert_eq!(r.content, "read all nine");
        assert_eq!(ran, (0..9).map(|i| format!("{i}.c")).collect::<Vec<_>>(), "eight in the first turn, the ninth sent again");

        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        let stdin = |n: usize| log.lines().nth(n).unwrap().split("STDIN: ").nth(1).unwrap().to_string();
        let second = stdin(1);
        assert!(log.lines().nth(1).unwrap().contains("--resume sess-A"));
        assert!(second.starts_with("[harness] Your last turn listed 9 tool calls"), "the notice leads the turn: {second}");
        assert!(second.contains("call 9 did not run"), "{second}");
        assert_eq!(second.matches("Tool result for call").count(), MAX_CALLS_PER_TURN);
        let third = stdin(2);
        assert!(!third.contains("did not run") && third.contains("contents of 8.c"), "the turn that ran everything is told nothing: {third}");
        assert!(unrun_notice(4).contains("calls 9 to 12 did not run"), "{}", unrun_notice(4));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A CLI that something still holds open for writing cannot be run
    /// for a moment ("text file busy"); it is started once it is free.
    #[tokio::test]
    async fn a_cli_still_held_for_writing_is_started_once_it_is_free() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ngnomes-busy-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("claude");
        std::fs::write(&path, "#!/bin/sh\necho started\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let held = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(30)).await;
            drop(held);
        });
        let mut cmd = tokio::process::Command::new(&path);
        cmd.stdin(Stdio::null()).stdout(Stdio::piped());
        let out = spawn(&mut cmd).await.expect("started once free").wait_with_output().await.unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), "started\n");
        release.await.unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unknown_prefix_replays_the_full_transcript() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-{}", uuid::Uuid::new_v4()));
        let bin = fake_claude(&dir, &[r#"{"session_id":"s","result":"ok"}"#]);
        let p = ClaudeCodeProvider::from_config(&cfg(&bin)).unwrap();
        let msgs = vec![
            ChatMessage::system("sys"),
            ChatMessage::user("one"),
            ChatMessage::assistant_calls("", vec![ToolCall { id: "c1".into(), name: "read_file".into(), arguments: json!({"path": "x"}) }]),
            ChatMessage::tool_result("c1", "contents"),
        ];
        let r = p.complete(ChatRequest::new(msgs)).await.unwrap();
        assert_eq!(r.content, "ok");
        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(log.contains("[assistant]") && log.contains("\"tool\":\"read_file\"") && log.contains("Tool result for call c1"), "{log}");
        assert!(!log.contains("--resume"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn usage_limit_messages_are_recognised_and_refusals_are_not() {
        assert!(is_usage_limit("You've hit your 5-hour limit · resets 3pm (America/New_York)"));
        assert!(is_usage_limit("Claude AI usage limit reached|1793650000"));
        assert!(is_usage_limit("Request rejected (429) · this may be transient"));
        assert!(is_usage_limit("claude reported an error: rate limited"));
        // A model's own allowance, as the CLI words it in November 2026: no reset, no retry.
        assert!(is_usage_limit("claude reported an error: You've reached your Fable limit. Switch to another model, or manage usage credits at https://claude.ai/settings/usage?from=cc_cli_limit_message, to continue."));
        assert!(is_usage_limit("You have reached your weekly limit"));
        assert!(!is_usage_limit("safeguards flagged this session"));
        assert!(!is_usage_limit("prompt is too long: 250000 tokens > 200000 maximum"));
        assert!(!is_usage_limit("context limit exceeded"));
    }

    #[tokio::test]
    async fn a_usage_limit_result_is_its_own_error_and_is_not_retried() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-limit-{}", uuid::Uuid::new_v4()));
        let limit = r#"{"type":"result","subtype":"success","is_error":true,"result":"You have hit your 5-hour limit · resets 3pm (America/New_York)","session_id":"s1","usage":{"input_tokens":0,"output_tokens":0}}"#;
        let bin = fake_claude(&dir, &[limit, limit, limit, limit]);
        let mut c = cfg(&bin);
        c.max_retries = 3;
        let p = ClaudeCodeProvider::from_config(&c).unwrap();
        let e = p.complete(ChatRequest::new(vec![ChatMessage::user("hi")])).await.unwrap_err();
        assert!(matches!(e, Error::UsageLimit(ref m) if m.contains("resets 3pm")), "{e}");
        let calls = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        assert_eq!(calls.lines().count(), 1, "no retries on a usage limit");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn prompts_beyond_the_argument_limit_still_reach_the_cli() {
        let dir = std::env::temp_dir().join(format!("ngnomes-cc-long-{}", uuid::Uuid::new_v4()));
        let ok = r#"{"type":"result","subtype":"success","is_error":false,"result":"fine","session_id":"s1","usage":{"input_tokens":1,"output_tokens":1}}"#;
        let bin = fake_claude(&dir, &[ok]);
        let p = ClaudeCodeProvider::from_config(&cfg(&bin)).unwrap();
        let system = "S".repeat(SYSTEM_PROMPT_ARG_MAX + 10);
        let prompt = "P".repeat(300 * 1024);
        let r = p.complete(ChatRequest::new(vec![ChatMessage::system(system), ChatMessage::user(prompt)])).await.unwrap();
        assert_eq!(r.content, "fine");
        let log = std::fs::read_to_string(dir.join("calls.log")).unwrap();
        assert!(log.contains("--system-prompt-file "), "{}", &log[..200]);
        assert!(!log.contains("SSSSSSSS"), "the long system prompt is not an argument");
        assert!(log.contains(&"P".repeat(300 * 1024)), "the whole prompt arrived over stdin");
        assert!(!std::fs::read_dir(std::env::temp_dir()).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with("ngnomes-system-")), "system prompt files are removed");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn missing_binary_is_a_provider_error() {
        let p = ClaudeCodeProvider::from_config(&cfg("/nonexistent/ngnomes-claude")).unwrap();
        let e = p.check_available().await.unwrap_err();
        assert!(e.to_string().contains("Install Claude Code"), "{e}");
        let e = p.complete(ChatRequest::new(vec![ChatMessage::user("hi")])).await.unwrap_err();
        assert!(matches!(e, Error::Provider(_)));
    }
}
