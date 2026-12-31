//! Secret and token redaction applied before persisting or emitting diagnostics.

use regex::Regex;
use std::sync::OnceLock;

const REDACTED: &str = "[REDACTED]";

fn patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        let specs = [
            // Private key PEM blocks
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            // GitHub tokens (classic & fine-grained)
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            // AWS access key IDs
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            // Slack tokens
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            // Generic sk- style API keys (OpenAI/Anthropic/etc.)
            r"\bsk-[A-Za-z0-9_-]{16,}\b",
            // Bearer tokens / JWTs
            r"(?i)Bearer\s+[A-Za-z0-9._\-+/=]{12,}",
            // Generic key/token/password assignments
            r#"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\s*[:=]\s*["']?[^\s"'`,;]{8,}["']?"#,
        ];
        specs.iter().filter_map(|p| Regex::new(p).ok()).collect()
    })
}

/// Redacts recognized secret/token shapes and returns `(redacted_text, match_count)`.
pub fn redact_secrets(input: &str) -> (String, usize) {
    let mut current = input.to_owned();
    let mut count = 0usize;
    for rx in patterns() {
        let found = rx.find_iter(&current).count();
        if found > 0 {
            count += found;
            current = rx.replace_all(&current, REDACTED).into_owned();
        }
    }
    (current, count)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn redacts_synthetic_tokens_and_assignments() {
        let gh_fake = format!("{}_{}", "ghp", "A".repeat(36));
        let aws_fake = format!("{}{}", "AKIA", "0123456789ABCDEF");
        let sk_fake = format!("{}-{}", "sk", "testkey1234567890abcd");
        let sample = format!(
            "gh={gh_fake} aws={aws_fake} sk={sk_fake} Authorization: Bearer abcdef123456.xyz password=supersecretvalue"
        );
        let (out, n) = redact_secrets(&sample);
        assert!(n >= 4, "expected >= 4 redactions, got {n}");
        assert!(!out.contains(&gh_fake));
        assert!(!out.contains(&aws_fake));
        assert!(!out.contains(&sk_fake));
        assert!(!out.contains("supersecretvalue"));
        assert!(out.contains("[REDACTED]"));
    }

    #[test]
    fn leaves_normal_text_untouched() {
        let (out, n) = redact_secrets("CLI-001 passed 4 assertions in 12ms");
        assert_eq!(n, 0);
        assert_eq!(out, "CLI-001 passed 4 assertions in 12ms");
    }
}
