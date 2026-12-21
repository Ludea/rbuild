//! Retry of transient registry failures (rate limits, gateway errors, resets):
//! the delay doubles after each failure. Other errors are returned immediately.

use std::{future::Future, time::Duration};

use anyhow::Result;

const FIRST_DELAY: Duration = Duration::from_secs(1);
const MAX_ATTEMPTS: u32 = 6;

/// Whether an error message describes a failure worth retrying.
pub(crate) fn is_transient(message: &str) -> bool {
    const MARKERS: [&str; 12] = [
        "rate exceeded",
        "rate limit",
        "too many requests",
        "toomanyrequests",
        "temporarily unavailable",
        "service unavailable",
        "bad gateway",
        "gateway timeout",
        "timed out",
        "connection reset",
        "broken pipe",
        "unexpected end of file",
    ];
    let message = message.to_ascii_lowercase();
    MARKERS.iter().any(|marker| message.contains(marker))
}

pub(crate) async fn retry<T, F, Fut>(operation: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    retry_with(FIRST_DELAY, MAX_ATTEMPTS, operation).await
}

pub(crate) async fn retry_with<T, F, Fut>(
    first_delay: Duration,
    max_attempts: u32,
    mut operation: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut delay = first_delay;
    let mut attempt = 1;
    loop {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(error) if attempt < max_attempts && is_transient(&format!("{error:#}")) => {
                tokio::time::sleep(delay).await;
                delay *= 2;
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        atomic::{AtomicU32, Ordering},
        Arc,
    };

    use anyhow::anyhow;

    use super::*;

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn classifies_errors() {
        assert!(is_transient(
            "Registry error: envelope: OCI API errors: [OCI API error: Rate exceeded]"
        ));
        assert!(is_transient("429 Too Many Requests"));
        assert!(is_transient("operation timed out"));
        assert!(is_transient("error: 503 Service Unavailable"));
        assert!(!is_transient("unauthorized: authentication required"));
        assert!(!is_transient("manifest unknown"));
        assert!(!is_transient("layer abc429def is corrupted"));
    }

    #[test]
    fn retries_transient_failures_until_success() {
        let calls = Arc::new(AtomicU32::new(0));
        let counter = calls.clone();
        let result = block_on(retry_with(Duration::from_millis(1), 5, move || {
            let counter = counter.clone();
            async move {
                if counter.fetch_add(1, Ordering::SeqCst) < 2 {
                    Err(anyhow!("OCI API error: Rate exceeded"))
                } else {
                    Ok(7)
                }
            }
        }));
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn other_errors_are_not_retried() {
        let calls = Arc::new(AtomicU32::new(0));
        let counter = calls.clone();
        let result: Result<()> = block_on(retry_with(Duration::from_millis(1), 5, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(anyhow!("unauthorized"))
            }
        }));
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn gives_up_after_the_last_attempt() {
        let calls = Arc::new(AtomicU32::new(0));
        let counter = calls.clone();
        let result: Result<()> = block_on(retry_with(Duration::from_millis(1), 4, move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Err(anyhow!("503 Service Unavailable"))
            }
        }));
        assert!(result.unwrap_err().to_string().contains("503"));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
    }
}
