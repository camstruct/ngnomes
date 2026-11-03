//! # ngnomes-llm
//!
//! The provider layer every agent talks to. Agents never construct HTTP
//! requests themselves; they hold an `Arc<dyn LlmProvider>` and send
//! [`ChatRequest`]s.
//!
//! Providers:
//!
//! * [`OpenAiCompatProvider`] — the OpenAI `chat/completions` dialect, which
//!   covers OpenRouter, OpenAI, Google's compatibility endpoint, Groq,
//!   DeepSeek, a local Ollama, or any custom server, with the operator's
//!   own key (or none, for local servers).
//! * [`AnthropicProvider`] — the Anthropic Messages API with native tool use.
//! * [`ClaudeCodeProvider`] — the local Claude Code CLI in headless mode on
//!   the operator's own login, with structured-output tool calls.
//! * [`MockProvider`] — scripted responses with request capture, so every
//!   layer can be tested without a network or a key.
//!
//! [`from_config`] picks the right one from `LlmConfig::provider`.
//!
//! Nothing here knows about vulnerabilities; it is a transport. Prompting
//! policy belongs to the layer crates.

pub mod anthropic;
pub mod claude_code;
pub mod mock;
pub mod openai_compat;
pub mod transport;

use std::sync::Arc;

use async_trait::async_trait;
use ngnomes_core::config::{LlmConfig, Wire};
use serde::{Deserialize, Serialize};

pub use anthropic::AnthropicProvider;
pub use claude_code::ClaudeCodeProvider;
pub use mock::{MockProvider, UnavailableProvider};
pub use ngnomes_core::error::{Error, Result};
pub use openai_compat::OpenAiCompatProvider;

/// Build the configured provider. Fails with [`Error::Provider`] when a key
/// is required and none is available.
pub fn from_config(cfg: &LlmConfig) -> Result<Arc<dyn LlmProvider>> {
    Ok(match cfg.wire() {
        Wire::OpenAi => Arc::new(OpenAiCompatProvider::from_config(cfg)?),
        Wire::Anthropic => Arc::new(AnthropicProvider::from_config(cfg)?),
        Wire::ClaudeCode => Arc::new(ClaudeCodeProvider::from_config(cfg)?),
    })
}

/// Who said a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
    /// The result of a tool call, answering an assistant `tool_calls` entry.
    Tool,
}

/// A tool the model may call: name, description, JSON-schema parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolSpec {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

/// A call the model requested.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    /// Parsed arguments. Providers send a JSON string; it is decoded here, or
    /// kept as a string value if it does not parse so the tool can report it.
    pub arguments: serde_json::Value,
}

/// One turn in a conversation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: Role,
    pub content: String,
    /// Calls the assistant made in this turn.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// For `Role::Tool`: which call this answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl ChatMessage {
    pub fn system(content: impl Into<String>) -> Self {
        Self { role: Role::System, content: content.into(), tool_calls: vec![], tool_call_id: None }
    }
    pub fn user(content: impl Into<String>) -> Self {
        Self { role: Role::User, content: content.into(), tool_calls: vec![], tool_call_id: None }
    }
    pub fn assistant(content: impl Into<String>) -> Self {
        Self { role: Role::Assistant, content: content.into(), tool_calls: vec![], tool_call_id: None }
    }
    /// An assistant turn that requested tool calls.
    pub fn assistant_calls(content: impl Into<String>, tool_calls: Vec<ToolCall>) -> Self {
        Self { role: Role::Assistant, content: content.into(), tool_calls, tool_call_id: None }
    }
    /// A tool result answering `call_id`.
    pub fn tool_result(call_id: impl Into<String>, content: impl Into<String>) -> Self {
        Self { role: Role::Tool, content: content.into(), tool_calls: vec![], tool_call_id: Some(call_id.into()) }
    }
}

/// A completion request. `model = None` means "the provider's default".
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatRequest {
    pub model: Option<String>,
    pub messages: Vec<ChatMessage>,
    pub temperature: Option<f32>,
    pub max_tokens: Option<u32>,
    /// Ask the model to emit a single JSON object (providers that support
    /// `response_format: json_object`). Callers still validate the result.
    pub json: bool,
    /// Tools the model may call this turn.
    #[serde(default)]
    pub tools: Vec<ToolSpec>,
}

impl ChatRequest {
    pub fn new(messages: Vec<ChatMessage>) -> Self {
        Self { model: None, messages, temperature: None, max_tokens: None, json: false, tools: vec![] }
    }
    pub fn with_tools(mut self, tools: Vec<ToolSpec>) -> Self {
        self.tools = tools;
        self
    }
    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.model = Some(model.into());
        self
    }
    pub fn with_temperature(mut self, t: f32) -> Self {
        self.temperature = Some(t);
        self
    }
    pub fn with_max_tokens(mut self, n: u32) -> Self {
        self.max_tokens = Some(n);
        self
    }
    pub fn expect_json(mut self) -> Self {
        self.json = true;
        self
    }
}

/// Token accounting reported by the provider (zeros when unknown).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    /// Prompt tokens served from the provider's prompt cache (a subset of
    /// `prompt_tokens`); zero when the provider does not report them.
    #[serde(default)]
    pub cached_tokens: u32,
}

impl Usage {
    pub fn total(&self) -> u32 {
        self.prompt_tokens + self.completion_tokens
    }
    /// Tokens the call actually cost: everything but the cache reads.
    /// Budgets and caps count these.
    pub fn fresh(&self) -> u32 {
        self.prompt_tokens.saturating_sub(self.cached_tokens) + self.completion_tokens
    }
}

/// A completion. `content` is the assistant text; `model` is the id the
/// provider actually served (OpenRouter may route to a variant).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatResponse {
    pub model: String,
    pub content: String,
    pub usage: Usage,
    /// Tool calls the model requested; empty for a plain answer.
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
}

impl ChatResponse {
    pub fn text(content: impl Into<String>) -> Self {
        Self { model: String::new(), content: content.into(), usage: Usage::default(), tool_calls: vec![] }
    }

    pub fn calls(tool_calls: Vec<ToolCall>) -> Self {
        Self { model: String::new(), content: String::new(), usage: Usage::default(), tool_calls }
    }

    /// The assistant turn to append to a transcript for this response.
    pub fn as_message(&self) -> ChatMessage {
        ChatMessage::assistant_calls(self.content.clone(), self.tool_calls.clone())
    }

    /// Parse the content as JSON, tolerating a ```json fenced block around it.
    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T> {
        let text = strip_code_fence(&self.content);
        serde_json::from_str(text).map_err(Error::from)
    }
}

/// Remove a surrounding ``` or ```json fence, if present.
pub fn strip_code_fence(s: &str) -> &str {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        let rest = rest.trim_start_matches(['\r', '\n']);
        if let Some(body) = rest.strip_suffix("```") {
            return body.trim();
        }
    }
    t
}

/// The contract every model backend implements.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    /// Human-facing provider name for diagnostics.
    fn name(&self) -> &str;
    /// Model id used when a request does not name one.
    fn default_model(&self) -> &str;
    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_json_fences() {
        assert_eq!(strip_code_fence("```json\n{\"a\":1}\n```"), "{\"a\":1}");
        assert_eq!(strip_code_fence("```\n{\"a\":1}\n```"), "{\"a\":1}");
        assert_eq!(strip_code_fence("  {\"a\":1} "), "{\"a\":1}");
        assert_eq!(strip_code_fence("```json\n{\"a\":1}"), "```json\n{\"a\":1}");
    }

    #[test]
    fn response_json_parses_fenced_payloads() {
        let r = ChatResponse::text("```json\n{\"summary\": \"ok\"}\n```");
        #[derive(Deserialize)]
        struct S {
            summary: String,
        }
        assert_eq!(r.json::<S>().unwrap().summary, "ok");
    }

    #[test]
    fn roles_serialize_lowercase() {
        assert_eq!(serde_json::to_string(&Role::System).unwrap(), "\"system\"");
        assert_eq!(serde_json::to_string(&Role::Tool).unwrap(), "\"tool\"");
    }

    #[test]
    fn plain_messages_omit_tool_fields() {
        let v = serde_json::to_value(ChatMessage::user("hi")).unwrap();
        assert!(v.get("tool_calls").is_none());
        assert!(v.get("tool_call_id").is_none());
        let v = serde_json::to_value(ChatMessage::tool_result("c1", "out")).unwrap();
        assert_eq!(v["tool_call_id"], "c1");
    }
}
