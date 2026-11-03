//! Anthropic Messages API provider with native tool use.
//!
//! The transcript model in this crate is OpenAI-shaped (one `tool` message
//! per result). The Messages API wants system text out of band, strictly
//! alternating user/assistant turns, tool calls as `tool_use` blocks in an
//! assistant turn and results as `tool_result` blocks in the following user
//! turn. [`to_messages`] performs that conversion.

use std::time::Duration;

use async_trait::async_trait;
use ngnomes_core::config::LlmConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::transport::{truncate, with_retries, Attempt};
use crate::{ChatMessage, ChatRequest, ChatResponse, Error, LlmProvider, Result, Role, ToolCall, ToolSpec, Usage};

const API_VERSION: &str = "2023-06-01";

#[derive(Debug, Clone)]
pub struct AnthropicProvider {
    cfg: LlmConfig,
    api_key: String,
    client: reqwest::Client,
    model: String,
    base_url: String,
}

impl AnthropicProvider {
    pub fn from_config(cfg: &LlmConfig) -> Result<Self> {
        let api_key = cfg.api_key().ok_or_else(|| Error::Provider(format!("no API key for anthropic: {}", cfg.key_hint())))?;
        Self::with_key(cfg, api_key)
    }

    pub fn with_key(cfg: &LlmConfig, api_key: impl Into<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.request_timeout_secs))
            .build()
            .map_err(|e| Error::Provider(e.to_string()))?;
        Ok(Self { cfg: cfg.clone(), api_key: api_key.into(), client, model: cfg.effective_model(), base_url: cfg.effective_base_url() })
    }

    fn endpoint(&self) -> String {
        format!("{}/v1/messages", self.base_url.trim_end_matches('/').trim_end_matches("/v1"))
    }

    pub fn wire_body(&self, req: &ChatRequest) -> WireRequest {
        let (system, messages) = to_messages(&req.messages);
        let mut system = system;
        if req.json {
            let note = "Respond with a single JSON object and nothing else.";
            system = Some(match system {
                Some(s) => format!("{s}\n\n{note}"),
                None => note.to_string(),
            });
        }
        WireRequest {
            model: req.model.clone().unwrap_or_else(|| self.model.clone()),
            max_tokens: req.max_tokens.unwrap_or(self.cfg.max_output_tokens),
            temperature: req.temperature.unwrap_or(self.cfg.temperature),
            system,
            messages,
            tools: req.tools.iter().map(WireTool::from).collect(),
        }
    }

    async fn send_once(&self, body: &WireRequest) -> std::result::Result<ChatResponse, Attempt> {
        let resp = self
            .client
            .post(self.endpoint())
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", API_VERSION)
            .json(body)
            .send()
            .await
            .map_err(|e| Attempt::Retry(format!("request failed: {e}")))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| Attempt::Retry(format!("reading response failed: {e}")))?;
        if status.as_u16() == 429 || status.as_u16() == 529 || status.is_server_error() {
            return Err(Attempt::Retry(format!("HTTP {status}: {}", truncate(&text))));
        }
        if !status.is_success() {
            return Err(Attempt::Fatal(format!("HTTP {status}: {}", truncate(&text))));
        }
        parse_response(&text).map_err(|e| Attempt::Fatal(e.to_string()))
    }
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &str {
        "anthropic"
    }
    fn default_model(&self) -> &str {
        &self.model
    }
    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let body = self.wire_body(&req);
        with_retries(self.cfg.max_retries, || self.send_once(&body)).await
    }
}

// ---- wire types ----------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct WireRequest {
    pub model: String,
    pub max_tokens: u32,
    pub temperature: f32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    pub messages: Vec<WireMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireMessage {
    pub role: String,
    pub content: Vec<Block>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Block {
    Text { text: String },
    ToolUse { id: String, name: String, input: Value },
    ToolResult { tool_use_id: String, content: String },
}

#[derive(Debug, Clone, Serialize)]
pub struct WireTool {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

impl From<&ToolSpec> for WireTool {
    fn from(t: &ToolSpec) -> Self {
        Self { name: t.name.clone(), description: t.description.clone(), input_schema: t.parameters.clone() }
    }
}

/// Convert an OpenAI-shaped transcript into (system, alternating messages).
pub fn to_messages(messages: &[ChatMessage]) -> (Option<String>, Vec<WireMessage>) {
    let mut system: Vec<String> = Vec::new();
    let mut out: Vec<WireMessage> = Vec::new();

    fn push(out: &mut Vec<WireMessage>, role: &str, blocks: Vec<Block>) {
        if blocks.is_empty() {
            return;
        }
        match out.last_mut() {
            Some(last) if last.role == role => last.content.extend(blocks),
            _ => out.push(WireMessage { role: role.to_string(), content: blocks }),
        }
    }

    for m in messages {
        match m.role {
            Role::System => {
                if !m.content.trim().is_empty() {
                    system.push(m.content.clone());
                }
            }
            Role::User => push(&mut out, "user", vec![Block::Text { text: m.content.clone() }]),
            Role::Assistant => {
                let mut blocks = Vec::new();
                if !m.content.trim().is_empty() {
                    blocks.push(Block::Text { text: m.content.clone() });
                }
                for c in &m.tool_calls {
                    blocks.push(Block::ToolUse { id: c.id.clone(), name: c.name.clone(), input: c.arguments.clone() });
                }
                push(&mut out, "assistant", blocks);
            }
            Role::Tool => push(
                &mut out,
                "user",
                vec![Block::ToolResult { tool_use_id: m.tool_call_id.clone().unwrap_or_default(), content: m.content.clone() }],
            ),
        }
    }
    if out.first().map(|m| m.role != "user").unwrap_or(false) {
        out.insert(0, WireMessage { role: "user".into(), content: vec![Block::Text { text: "(continue)".into() }] });
    }
    let system = if system.is_empty() { None } else { Some(system.join("\n\n")) };
    (system, out)
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    model: Option<String>,
    #[serde(default)]
    content: Vec<Block>,
    usage: Option<WireUsage>,
    error: Option<WireError>,
}

#[derive(Debug, Deserialize)]
struct WireUsage {
    input_tokens: Option<u32>,
    output_tokens: Option<u32>,
    cache_read_input_tokens: Option<u32>,
    cache_creation_input_tokens: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct WireError {
    message: String,
}

pub fn parse_response(text: &str) -> Result<ChatResponse> {
    let wire: WireResponse = serde_json::from_str(text).map_err(|e| Error::Provider(format!("malformed response: {e}")))?;
    if let Some(err) = wire.error {
        return Err(Error::Provider(format!("provider error: {}", err.message)));
    }
    let mut content = String::new();
    let mut tool_calls = Vec::new();
    for b in wire.content {
        match b {
            Block::Text { text } => {
                if !content.is_empty() {
                    content.push('\n');
                }
                content.push_str(&text);
            }
            Block::ToolUse { id, name, input } => tool_calls.push(ToolCall { id, name, arguments: input }),
            Block::ToolResult { .. } => {}
        }
    }
    Ok(ChatResponse {
        model: wire.model.unwrap_or_default(),
        content,
        usage: wire
            .usage
            .map(|u| Usage { prompt_tokens: u.input_tokens.unwrap_or(0) + u.cache_read_input_tokens.unwrap_or(0) + u.cache_creation_input_tokens.unwrap_or(0), completion_tokens: u.output_tokens.unwrap_or(0), cached_tokens: u.cache_read_input_tokens.unwrap_or(0) })
            .unwrap_or_default(),
        tool_calls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ngnomes_core::config::Provider;
    use serde_json::json;

    fn provider() -> AnthropicProvider {
        let cfg = LlmConfig { provider: Provider::Anthropic, ..LlmConfig::default() };
        AnthropicProvider::with_key(&cfg, "sk-ant-test").unwrap()
    }

    #[test]
    fn transcript_converts_to_alternating_blocks_with_system_out_of_band() {
        let msgs = vec![
            ChatMessage::system("be careful"),
            ChatMessage::user("build it"),
            ChatMessage::assistant_calls("looking", vec![
                ToolCall { id: "t1".into(), name: "read_file".into(), arguments: json!({"path": "Makefile"}) },
                ToolCall { id: "t2".into(), name: "list_dir".into(), arguments: json!({"path": "."}) },
            ]),
            ChatMessage::tool_result("t1", "all: ..."),
            ChatMessage::tool_result("t2", "src/"),
            ChatMessage::assistant(""),
            ChatMessage::assistant("done"),
        ];
        let (system, out) = to_messages(&msgs);
        assert_eq!(system.as_deref(), Some("be careful"));
        assert_eq!(out.len(), 4, "{out:?}");
        assert_eq!(out[0].role, "user");
        assert_eq!(out[1].role, "assistant");
        assert_eq!(out[1].content.len(), 3);
        assert_eq!(out[2].role, "user");
        assert_eq!(out[2].content, vec![
            Block::ToolResult { tool_use_id: "t1".into(), content: "all: ...".into() },
            Block::ToolResult { tool_use_id: "t2".into(), content: "src/".into() },
        ]);
        assert_eq!(out[3].content, vec![Block::Text { text: "done".into() }]);

        let (_, out) = to_messages(&[ChatMessage::assistant("hi")]);
        assert_eq!(out[0].role, "user", "first turn must be the user");
    }

    #[test]
    fn wire_body_has_messages_api_shape() {
        let p = provider();
        let spec = ToolSpec { name: "run".into(), description: "run".into(), parameters: json!({"type":"object"}) };
        let req = ChatRequest::new(vec![ChatMessage::system("sys"), ChatMessage::user("go")]).with_tools(vec![spec]).expect_json();
        let body = serde_json::to_value(p.wire_body(&req)).unwrap();
        assert_eq!(body["model"], "claude-sonnet-5-5");
        assert_eq!(body["max_tokens"], 8192);
        assert!(body["system"].as_str().unwrap().starts_with("sys"));
        assert!(body["system"].as_str().unwrap().contains("single JSON object"));
        assert_eq!(body["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(body["messages"][0]["content"][0]["type"], "text");
        assert_eq!(p.endpoint(), "https://api.anthropic.com/v1/messages");
    }

    #[test]
    fn parses_text_and_tool_use_responses_and_errors() {
        let r = parse_response(
            r#"{"id":"msg_1","model":"claude-sonnet-5-5","content":[{"type":"text","text":"Let me look."},{"type":"tool_use","id":"toolu_1","name":"read_file","input":{"path":"Makefile"}}],"stop_reason":"tool_use","usage":{"input_tokens":12,"output_tokens":5}}"#,
        )
        .unwrap();
        assert_eq!(r.content, "Let me look.");
        assert_eq!(r.tool_calls[0].id, "toolu_1");
        assert_eq!(r.tool_calls[0].arguments["path"], "Makefile");
        assert_eq!(r.usage.total(), 17);
        let e = parse_response(r#"{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}"#).unwrap_err();
        assert!(e.to_string().contains("invalid x-api-key"));
        assert!(parse_response("nope").is_err());
    }

    #[test]
    fn missing_key_is_a_provider_error() {
        let cfg = LlmConfig { provider: Provider::Anthropic, api_key_env: Some("NGNOMES_TEST_KEY_THAT_IS_UNSET".into()), ..LlmConfig::default() };
        let err = AnthropicProvider::from_config(&cfg).err().unwrap();
        assert!(err.to_string().contains("ANTHROPIC") || err.to_string().contains("NGNOMES_TEST_KEY"), "{err}");
    }
}
