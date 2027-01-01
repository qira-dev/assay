//! Secret and token redaction applied before persisting or emitting diagnostics.

use regex::Regex;
use std::sync::OnceLock;

const REDACTED: &str = "[REDACTED]";

fn patterns() -> &'static [Regex] {
    static PATS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATS.get_or_init(|| {
        let specs = [
            // Complete private key PEM blocks
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            // Truncated private key PEM blocks (header + base64 body without footer)
            r"(?m)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=\s]{8,})?",
            // URL basic-auth credentials (https://user:pass@host, postgres://user:pass@host, etc.)
            r"(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqp)://[^/\s:@]{1,128}:[^/\s@]{1,256}@",
            // GitHub tokens (classic & fine-grained)
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}\b",
            // AWS access key IDs
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            // Slack tokens
            r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            // Generic sk- style API keys (OpenAI/Anthropic/etc.)
            r"\bsk-[A-Za-z0-9_-]{16,}\b",
            // Bearer tokens / standalone JWTs
            r"(?i)Bearer\s+[A-Za-z0-9._\-+/=]{12,}",
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            // JSON-style quoted keys, prefixed env vars (DB_PASSWORD=...), and generic assignments
            r#"(?i)["']?[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key)["']?\s*[:=]\s*["']?[^\s"'`,;{}]{8,}["']?"#,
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
    fn redacts_json_env_url_jwt_and_truncated_pem() {
        let json_sample = r#"{"password": "supersecretvalue", "api_token": "tok_1234567890"}"#;
        let (out_json, n_json) = redact_secrets(json_sample);
        assert!(n_json >= 2);
        assert!(!out_json.contains("supersecretvalue"));
        assert!(!out_json.contains("tok_1234567890"));

        let env_sample = "DB_PASSWORD=my_prod_secret_99 API_SECRET=another_secret_42";
        let (out_env, n_env) = redact_secrets(env_sample);
        assert!(n_env >= 2);
        assert!(!out_env.contains("my_prod_secret_99"));
        assert!(!out_env.contains("another_secret_42"));

        let url_sample = "postgres://admin:topsecretpass@db.internal:5432/prod";
        let (out_url, n_url) = redact_secrets(url_sample);
        assert_eq!(n_url, 1);
        assert!(!out_url.contains("topsecretpass"));

        let jwt_sample = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let (out_jwt, n_jwt) = redact_secrets(jwt_sample);
        assert_eq!(n_jwt, 1);
        assert!(!out_jwt.contains("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"));

        let trunc_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA0123456789abcdef";
        let (out_pem, n_pem) = redact_secrets(trunc_pem);
        assert_eq!(n_pem, 1);
        assert!(!out_pem.contains("MIIEpAIBAAKCAQEA"));
    }

    #[test]
    fn leaves_normal_text_untouched() {
        let (out, n) = redact_secrets("CLI-001 passed 4 assertions in 12ms");
        assert_eq!(n, 0);
        assert_eq!(out, "CLI-001 passed 4 assertions in 12ms");
    }
}
