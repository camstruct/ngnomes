//! A scripted provider for tests: returns canned responses in order and
//! records every request it received.

use std::sync::Mutex;

use async_trait::async_trait;

use crate::{ChatRequest, ChatResponse, Error, LlmProvider, Result, ToolCall};

/// Scripted responses, consumed first-in first-out. When the script runs
/// out, the last response is repeated so long-running pools do not fail.
#[derive(Debug, Default)]
pub struct MockProvider {
    responses: Mutex<Vec<ChatResponse>>,
    last: Mutex<Option<ChatResponse>>,
    requests: Mutex<Vec<ChatRequest>>,
    fail_with: Mutex<Option<String>>,
}

impl MockProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// A provider that answers every request with `content`.
    pub fn always(content: impl Into<String>) -> Self {
        let m = Self::new();
        m.push(content);
        m
    }

    /// Queue a plain text response.
    pub fn push(&self, content: impl Into<String>) -> &Self {
        self.push_response(ChatResponse::text(content))
    }

    /// Queue a response that calls one tool.
    pub fn push_tool_call(&self, name: impl Into<String>, arguments: serde_json::Value) -> &Self {
        let name = name.into();
        let id = format!("call-{}-{}", name, self.responses.lock().unwrap().len());
        self.push_response(ChatResponse::calls(vec![ToolCall { id, name, arguments }]))
    }

    /// Queue an arbitrary response.
    pub fn push_response(&self, resp: ChatResponse) -> &Self {
        self.responses.lock().unwrap().push(resp);
        self
    }

    /// Make every subsequent call fail with the given message.
    pub fn fail_with(&self, msg: impl Into<String>) {
        *self.fail_with.lock().unwrap() = Some(msg.into());
    }

    /// Requests received so far, in order.
    pub fn requests(&self) -> Vec<ChatRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn call_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

#[async_trait]
impl LlmProvider for MockProvider {
    fn name(&self) -> &str {
        "mock"
    }

    fn default_model(&self) -> &str {
        "mock/model"
    }

    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        let model = req.model.clone().unwrap_or_else(|| self.default_model().to_string());
        self.requests.lock().unwrap().push(req);
        if let Some(msg) = self.fail_with.lock().unwrap().clone() {
            return Err(Error::Provider(msg));
        }
        let mut resp = {
            let mut q = self.responses.lock().unwrap();
            let next = if q.len() > 1 { Some(q.remove(0)) } else { q.first().cloned() };
            match next {
                Some(c) => {
                    *self.last.lock().unwrap() = Some(c.clone());
                    c
                }
                None => self.last.lock().unwrap().clone().unwrap_or_else(|| ChatResponse::text("")),
            }
        };
        resp.model = model;
        Ok(resp)
    }
}

/// A provider for runs where no API key is configured. Every call fails
/// with a clear message, so LLM-free layers (inventory, gate) still work and
/// LLM-backed layers fail loudly instead of silently doing nothing.
#[derive(Debug, Default)]
pub struct UnavailableProvider {
    reason: String,
}

impl UnavailableProvider {
    pub fn new(reason: impl Into<String>) -> Self {
        Self { reason: reason.into() }
    }
}

#[async_trait]
impl LlmProvider for UnavailableProvider {
    fn name(&self) -> &str {
        "unavailable"
    }
    fn default_model(&self) -> &str {
        "none"
    }
    async fn complete(&self, _req: ChatRequest) -> Result<ChatResponse> {
        Err(Error::Provider(format!("LLM provider unavailable: {}", self.reason)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ChatMessage;

    #[tokio::test]
    async fn scripted_responses_are_served_in_order_then_repeated() {
        let m = MockProvider::new();
        m.push("one").push("two");
        let req = || ChatRequest::new(vec![ChatMessage::user("hi")]);
        assert_eq!(m.complete(req()).await.unwrap().content, "one");
        assert_eq!(m.complete(req()).await.unwrap().content, "two");
        assert_eq!(m.complete(req()).await.unwrap().content, "two");
        assert_eq!(m.call_count(), 3);
        assert_eq!(m.requests()[0].messages[0].content, "hi");
    }

    #[tokio::test]
    async fn tool_call_responses_are_served() {
        let m = MockProvider::new();
        m.push_tool_call("read_file", serde_json::json!({"path": "Makefile"})).push("done");
        let r = m.complete(ChatRequest::new(vec![])).await.unwrap();
        assert_eq!(r.tool_calls[0].name, "read_file");
        assert_eq!(r.tool_calls[0].arguments["path"], "Makefile");
        assert_eq!(r.as_message().role, crate::Role::Assistant);
        assert_eq!(m.complete(ChatRequest::new(vec![])).await.unwrap().content, "done");
    }

    #[tokio::test]
    async fn failures_surface_as_provider_errors() {
        let m = MockProvider::always("x");
        m.fail_with("boom");
        let err = m.complete(ChatRequest::new(vec![])).await.unwrap_err();
        assert!(matches!(err, Error::Provider(ref m) if m == "boom"));
    }
}
