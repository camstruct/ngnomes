//! OpenAI-compatible provider: the `chat/completions` dialect with `tools`,
//! spoken by OpenRouter, OpenAI, Google's compatibility endpoint, Groq,
//! DeepSeek, Ollama, vLLM and most other servers. One client, many keys.
//!
//! Transient failures (429, 5xx, connection errors) are retried with
//! exponential backoff up to `max_retries`. Authentication and malformed
//! request errors are not retried.

use std::time::Duration;

use async_trait::async_trait;
use ngnomes_core::config::{LlmConfig, Provider};
use serde::{Deserialize, Serialize};

use crate::transport::{truncate, with_retries, Attempt};
use crate::{ChatMessage, ChatRequest, ChatResponse, Error, LlmProvider, Result, Role, ToolCall, ToolSpec, Usage};

/// Sent as `HTTP-Referer` / `X-Title` to OpenRouter so usage shows up
/// attributed on the operator's dashboard.
const APP_REFERER: &str = "https://github.com/camstruct/ngnomes";
const APP_TITLE: &str = "nGnomes";

#[derive(Debug, Clone)]
pub struct OpenAiCompatProvider {
    cfg: LlmConfig,
    api_key: Option<String>,
    client: reqwest::Client,
    name: &'static str,
    model: String,
    base_url: String,
}

impl OpenAiCompatProvider {
    /// Build a provider from config, resolving the key from the configured
    /// environment variable or key file. Fails with [`Error::Provider`] if
    /// the provider needs a key and none is available.
    pub fn from_config(cfg: &LlmConfig) -> Result<Self> {
        let api_key = cfg.api_key();
        if api_key.is_none() && cfg.key_required() {
            return Err(Error::Provider(format!("no API key for {}: {}", cfg.provider.as_str(), cfg.key_hint())));
        }
        Self::with_key(cfg, api_key)
    }

    /// Build a provider with an explicit key (tests, TUI key entry).
    pub fn with_key(cfg: &LlmConfig, api_key: Option<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.request_timeout_secs))
            .build()
            .map_err(|e| Error::Provider(e.to_string()))?;
        Ok(Self {
            cfg: cfg.clone(),
            api_key,
            client,
            name: cfg.provider.as_str(),
            model: cfg.effective_model(),
            base_url: cfg.effective_base_url(),
        })
    }

    fn endpoint(&self) -> String {
        format!("{}/chat/completions", self.base_url.trim_end_matches('/'))
    }

    /// Translate a [`ChatRequest`] into the wire body, applying config
    /// defaults for anything the request leaves unset.
    pub fn wire_body(&self, req: &ChatRequest) -> WireRequest {
        WireRequest {
            model: req.model.clone().unwrap_or_else(|| self.model.clone()),
            messages: req.messages.iter().map(WireMessageOut::from).collect(),
            temperature: req.temperature.unwrap_or(self.cfg.temperature),
            max_tokens: req.max_tokens.unwrap_or(self.cfg.max_output_tokens),
            response_format: req.json.then(|| ResponseFormat { kind: "json_object".into() }),
            tools: req.tools.iter().map(WireTool::from).collect(),
            stream: false,
        }
    }

    async fn send_once(&self, body: &WireRequest) -> std::result::Result<ChatResponse, Attempt> {
        let mut req = self.client.post(self.endpoint()).json(body);
        if let Some(k) = &self.api_key {
            req = req.bearer_auth(k);
        }
        if self.cfg.provider == Provider::OpenRouter {
            req = req.header("HTTP-Referer", APP_REFERER).header("X-Title", APP_TITLE);
        }
        let resp = req.send().await.map_err(|e| Attempt::Retry(format!("request failed: {e}")))?;

        let status = resp.status();
        let text = resp
            .text()
            .await
            .map_err(|e| Attempt::Retry(format!("reading response failed: {e}")))?;

        if status.as_u16() == 429 || status.is_server_error() {
            return Err(Attempt::Retry(format!("HTTP {status}: {}", truncate(&text))));
        }
        if !status.is_success() {
            return Err(Attempt::Fatal(format!("HTTP {status}: {}", truncate(&text))));
        }
        parse_response(&text).map_err(|e| Attempt::Fatal(e.to_string()))
    }
}

/// Parse an OpenAI-compatible completion body into a [`ChatResponse`].
pub fn parse_response(text: &str) -> Result<ChatResponse> {
    let wire: WireResponse =
        serde_json::from_str(text).map_err(|e| Error::Provider(format!("malformed response: {e}")))?;
    if let Some(err) = wire.error {
        return Err(Error::Provider(format!("provider error: {}", err.message)));
    }
    let choice = wire
        .choices
        .into_iter()
        .next()
        .ok_or_else(|| Error::Provider("response contained no choices".into()))?;
    let tool_calls = choice
        .message
        .tool_calls
        .into_iter()
        .map(|c| ToolCall {
            id: c.id,
            name: c.function.name,
            arguments: serde_json::from_str(&c.function.arguments)
                .unwrap_or(serde_json::Value::String(c.function.arguments)),
        })
        .collect();
    Ok(ChatResponse {
        model: wire.model.unwrap_or_default(),
        content: choice.message.content.unwrap_or_default(),
        usage: wire
            .usage
            .map(|u| Usage {
                prompt_tokens: u.prompt_tokens.unwrap_or(0),
                completion_tokens: u.completion_tokens.unwrap_or(0),
                cached_tokens: u.prompt_tokens_details.as_ref().and_then(|d| d.cached_tokens).unwrap_or(0),
            })
            .unwrap_or_default(),
        tool_calls,
    })
}

#[async_trait]
impl LlmProvider for OpenAiCompatProvider {
    fn name(&self) -> &str {
        self.name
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
    pub messages: Vec<WireMessageOut>,
    pub temperature: f32,
    pub max_tokens: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_format: Option<ResponseFormat>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<WireTool>,
    pub stream: bool,
}

/// OpenAI-style outgoing message.
#[derive(Debug, Clone, Serialize)]
pub struct WireMessageOut {
    pub role: Role,
    pub content: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<WireToolCall>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

impl From<&ChatMessage> for WireMessageOut {
    fn from(m: &ChatMessage) -> Self {
        Self {
            role: m.role,
            content: m.content.clone(),
            tool_calls: m
                .tool_calls
                .iter()
                .map(|c| WireToolCall {
                    id: c.id.clone(),
                    kind: "function".into(),
                    function: WireFunctionCall {
                        name: c.name.clone(),
                        arguments: serde_json::to_string(&c.arguments).unwrap_or_default(),
                    },
                })
                .collect(),
            tool_call_id: m.tool_call_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WireTool {
    #[serde(rename = "type")]
    pub kind: String,
    pub function: WireFunction,
}

#[derive(Debug, Clone, Serialize)]
pub struct WireFunction {
    pub name: String,
    pub description: String,
    pub parameters: serde_json::Value,
}

impl From<&ToolSpec> for WireTool {
    fn from(t: &ToolSpec) -> Self {
        Self {
            kind: "function".into(),
            function: WireFunction {
                name: t.name.clone(),
                description: t.description.clone(),
                parameters: t.parameters.clone(),
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireToolCall {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub function: WireFunctionCall,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WireFunctionCall {
    pub name: String,
    /// JSON-encoded arguments, as the OpenAI format specifies.
    pub arguments: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponseFormat {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Deserialize)]
struct WireResponse {
    model: Option<String>,
    #[serde(default)]
    choices: Vec<WireChoice>,
    usage: Option<WireUsage>,
    error: Option<WireError>,
}

#[derive(Debug, Deserialize)]
struct WireChoice {
    message: WireMessage,
}

#[derive(Debug, Deserialize)]
struct WireMessage {
    content: Option<String>,
    #[serde(default)]
    tool_calls: Vec<WireToolCall>,
}

#[derive(Debug, Deserialize)]
struct WireUsage {
    prompt_tokens: Option<u32>,
    completion_tokens: Option<u32>,
    prompt_tokens_details: Option<WirePromptDetails>,
}

#[derive(Debug, Deserialize)]
struct WirePromptDetails {
    cached_tokens: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct WireError {
    message: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> OpenAiCompatProvider {
        let cfg = LlmConfig { model: Some("openai/gpt-5".into()), ..LlmConfig::default() };
        OpenAiCompatProvider::with_key(&cfg, Some("sk-test".into())).unwrap()
    }

    #[test]
    fn request_body_applies_config_defaults_and_json_mode() {
        let p = provider();
        let req = ChatRequest::new(vec![ChatMessage::user("hi")]).expect_json();
        let body = serde_json::to_value(p.wire_body(&req)).unwrap();
        assert_eq!(body["model"], "openai/gpt-5");
        assert_eq!(body["messages"][0]["role"], "user");
        assert_eq!(body["response_format"]["type"], "json_object");
        assert_eq!(body["stream"], false);
        assert_eq!(body["max_tokens"], 8192);

        let req = ChatRequest::new(vec![]).with_model("x/y").with_max_tokens(10);
        let body = serde_json::to_value(p.wire_body(&req)).unwrap();
        assert_eq!(body["model"], "x/y");
        assert_eq!(body["max_tokens"], 10);
        assert!(body.get("response_format").is_none());
    }

    #[test]
    fn tools_and_tool_messages_use_the_openai_shape() {
        let p = provider();
        let spec = ToolSpec {
            name: "read_file".into(),
            description: "Read a file".into(),
            parameters: serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
        };
        let call = ToolCall { id: "c1".into(), name: "read_file".into(), arguments: serde_json::json!({"path":"Makefile"}) };
        let req = ChatRequest::new(vec![
            ChatMessage::user("build it"),
            ChatMessage::assistant_calls("", vec![call]),
            ChatMessage::tool_result("c1", "all: ..."),
        ])
        .with_tools(vec![spec]);
        let body = serde_json::to_value(p.wire_body(&req)).unwrap();
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["function"]["name"], "read_file");
        assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "c1");
        assert_eq!(body["messages"][1]["tool_calls"][0]["function"]["arguments"], "{\"path\":\"Makefile\"}");
        assert_eq!(body["messages"][2]["role"], "tool");
        assert_eq!(body["messages"][2]["tool_call_id"], "c1");
        assert!(body["messages"][0].get("tool_calls").is_none());
    }

    #[test]
    fn parses_tool_calls_from_a_response() {
        let r = parse_response(
            r#"{"model":"m","choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"run","arguments":"{\"command\":\"make\"}"}},{"id":"call_2","type":"function","function":{"name":"x","arguments":"not json"}}]}}]}"#,
        )
        .unwrap();
        assert_eq!(r.tool_calls.len(), 2);
        assert_eq!(r.tool_calls[0].arguments["command"], "make");
        assert_eq!(r.tool_calls[1].arguments, serde_json::Value::String("not json".into()));
        assert_eq!(r.content, "");
    }

    #[test]
    fn parses_a_completion_body() {
        let r = parse_response(
            r#"{"id":"gen-1","model":"anthropic/claude-sonnet-4.5","choices":[{"message":{"role":"assistant","content":"hello"}}],"usage":{"prompt_tokens":3,"completion_tokens":1}}"#,
        )
        .unwrap();
        assert_eq!(r.content, "hello");
        assert_eq!(r.model, "anthropic/claude-sonnet-4.5");
        assert_eq!(r.usage.total(), 4);
    }

    #[test]
    fn surfaces_provider_errors_and_empty_choices() {
        let e = parse_response(r#"{"error":{"message":"invalid model","code":400}}"#).unwrap_err();
        assert!(e.to_string().contains("invalid model"));
        let e = parse_response(r#"{"choices":[]}"#).unwrap_err();
        assert!(e.to_string().contains("no choices"));
        assert!(parse_response("not json").is_err());
    }

    #[test]
    fn missing_key_is_a_provider_error_unless_the_provider_needs_none() {
        let cfg = LlmConfig { api_key_env: Some("NGNOMES_TEST_KEY_THAT_IS_UNSET".into()), ..LlmConfig::default() };
        let err = OpenAiCompatProvider::from_config(&cfg).err().unwrap();
        assert!(err.to_string().contains("NGNOMES_TEST_KEY_THAT_IS_UNSET"), "{err}");
        let ollama = LlmConfig { provider: Provider::Ollama, api_key_env: Some("NGNOMES_TEST_KEY_THAT_IS_UNSET".into()), ..LlmConfig::default() };
        let p = OpenAiCompatProvider::from_config(&ollama).unwrap();
        assert_eq!(p.name(), "ollama");
        assert_eq!(p.default_model(), "qwen2.5-coder:14b");
        assert_eq!(p.endpoint(), "http://localhost:11434/v1/chat/completions");
    }

    #[test]
    fn endpoint_tolerates_trailing_slash_and_provider_defaults_apply() {
        let cfg = LlmConfig { base_url: Some("https://example.test/v1/".into()), ..LlmConfig::default() };
        let p = OpenAiCompatProvider::with_key(&cfg, Some("k".into())).unwrap();
        assert_eq!(p.endpoint(), "https://example.test/v1/chat/completions");
        let groq = LlmConfig { provider: Provider::Groq, ..LlmConfig::default() };
        let p = OpenAiCompatProvider::with_key(&groq, Some("k".into())).unwrap();
        assert_eq!(p.endpoint(), "https://api.groq.com/openai/v1/chat/completions");
        assert_eq!(p.default_model(), "llama-3.3-70b-versatile");
    }
}
