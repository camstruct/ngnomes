//! Provider wrapper routing agent-loop calls through the layer's ledger
//! (`LayerContext::complete_tier`, which also emits `ModelCall` events),
//! with an optional per-task token cap.

use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ngnomes_core::config::Tier;
use ngnomes_core::error::{Error, Result};
use ngnomes_llm::{ChatRequest, ChatResponse, LlmProvider};

use crate::LayerContext;

pub struct LedgeredLlm {
    ctx: LayerContext,
    tier: Tier,
    cap: u64,
    used: AtomicU64,
}

impl LedgeredLlm {
    /// `cap = 0` means no per-task cap (the scan cap still applies).
    pub fn new(ctx: LayerContext, tier: Tier, cap: u64) -> Self {
        Self { ctx, tier, cap, used: AtomicU64::new(0) }
    }
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl LlmProvider for LedgeredLlm {
    fn name(&self) -> &str {
        "ledgered"
    }
    fn default_model(&self) -> &str {
        "tiered"
    }
    async fn complete(&self, req: ChatRequest) -> Result<ChatResponse> {
        if self.cap > 0 && self.used() >= self.cap {
            return Err(Error::Other(format!("cluster token cap reached ({} of {} fresh tokens; cache reads are not counted)", self.used(), self.cap)));
        }
        let resp = self.ctx.complete_tier(self.tier, req).await?;
        self.used.fetch_add(resp.usage.fresh() as u64, Ordering::SeqCst);
        Ok(resp)
    }
}

/// True when an error is the layer-wide or per-task token budget running
/// out (stop cleanly rather than fail the layer).
pub fn is_budget(e: &Error) -> bool {
    matches!(e, Error::Other(m) if m.contains("token budget exhausted") || m.contains("token cap reached"))
}

/// True when the error is one task's own cap (`LedgeredLlm`'s), which
/// binds only that task's agent: a call made outside it, such as a judge's,
/// can still go through. The scan's budget binds every call.
pub fn is_task_cap(e: &Error) -> bool {
    matches!(e, Error::Other(m) if m.contains("token cap reached"))
}


#[cfg(test)]
mod cap_tests {
    use super::*;

    #[test]
    fn a_task_cap_is_told_from_the_scans_budget() {
        let cap = Error::Other("cluster token cap reached (10 of 5 fresh tokens; cache reads are not counted)".into());
        let scan = Error::Other("token budget exhausted: 10 of 5 fresh tokens used this scan".into());
        assert!(is_budget(&cap) && is_budget(&scan));
        assert!(is_task_cap(&cap) && !is_task_cap(&scan));
        assert!(!is_task_cap(&Error::Other("anything else".into())));
    }
}
