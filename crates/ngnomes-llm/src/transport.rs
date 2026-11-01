//! Retry policy shared by the HTTP providers.

use std::future::Future;
use std::time::Duration;

use crate::{ChatResponse, Error, Result};

/// Outcome of a single HTTP attempt.
pub enum Attempt {
    /// Transient (429, 5xx, network): try again with backoff.
    Retry(String),
    /// Auth, bad request, malformed response: stop.
    Fatal(String),
}

/// Run `send` up to `max_retries + 1` times with exponential backoff.
pub async fn with_retries<F, Fut>(max_retries: u32, send: F) -> Result<ChatResponse>
where
    F: Fn() -> Fut,
    Fut: Future<Output = std::result::Result<ChatResponse, Attempt>>,
{
    let mut delay = Duration::from_millis(500);
    let mut last = String::new();
    for attempt in 0..=max_retries {
        match send().await {
            Ok(r) => return Ok(r),
            Err(Attempt::Fatal(msg)) => return Err(Error::Provider(msg)),
            Err(Attempt::Retry(msg)) => {
                last = msg;
                if attempt < max_retries {
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(16));
                }
            }
        }
    }
    Err(Error::Provider(format!("giving up after {} attempt(s): {last}", max_retries + 1)))
}

/// Shorten an error body for messages.
pub fn truncate(s: &str) -> String {
    const MAX: usize = 400;
    if s.len() <= MAX {
        s.to_string()
    } else {
        format!("{}…", &s[..s.char_indices().nth(MAX).map(|(i, _)| i).unwrap_or(s.len())])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test]
    async fn retries_transient_then_succeeds_and_stops_on_fatal() {
        let n = AtomicU32::new(0);
        let r = with_retries(3, || {
            let k = n.fetch_add(1, Ordering::SeqCst);
            async move { if k < 2 { Err(Attempt::Retry("503".into())) } else { Ok(ChatResponse::text("ok")) } }
        })
        .await
        .unwrap();
        assert_eq!(r.content, "ok");
        assert_eq!(n.load(Ordering::SeqCst), 3);

        let n = AtomicU32::new(0);
        let e = with_retries(3, || {
            n.fetch_add(1, Ordering::SeqCst);
            async { Err::<ChatResponse, _>(Attempt::Fatal("401".into())) }
        })
        .await
        .unwrap_err();
        assert!(e.to_string().contains("401"));
        assert_eq!(n.load(Ordering::SeqCst), 1);

        let e = with_retries(1, || async { Err::<ChatResponse, _>(Attempt::Retry("timeout".into())) }).await.unwrap_err();
        assert!(e.to_string().contains("giving up after 2 attempt(s)"));
    }
}
