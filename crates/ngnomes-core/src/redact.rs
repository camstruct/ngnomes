//! Redaction of secret-looking strings before anything is stored or shown:
//! API keys, tokens, private keys, bearer headers, `key=value` secrets.
//! Applied to stored prompts, responses, command output and the live feed;
//! it cannot be turned off for stored artifacts.

const PREFIXES: &[&str] = &["sk-", "sk-ant-", "sk-or-", "AKIA", "ghp_", "gho_", "github_pat_", "xoxb-", "xoxp-", "AIza", "glpat-", "hf_", "npm_", "pypi-"];
const KEY_NAMES: &[&str] = &["api_key", "apikey", "api-key", "secret", "password", "passwd", "token", "authorization", "access_key", "private_key"];

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.'
}

/// Replace secret-looking spans with `[REDACTED]`.
pub fn redact(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    // Private key blocks.
    let mut rest = text;
    while let Some(i) = rest.find("-----BEGIN ") {
        if let Some(j) = rest[i..].find("-----END ") {
            let end = rest[i + j..].find("-----").map(|k| i + j + k + 5).unwrap_or(rest.len());
            let end = rest[end..].find("-----").map(|k| end + k + 5).unwrap_or(rest.len());
            out.push_str(&rest[..i]);
            out.push_str("[REDACTED PRIVATE KEY]");
            rest = &rest[end..];
        } else {
            break;
        }
    }
    out.push_str(rest);
    let text = out;
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        // Token-like span starting here?
        let c = bytes[i] as char;
        if is_token_char(c) && (i == 0 || !is_token_char(bytes[i - 1] as char)) {
            let mut j = i;
            while j < bytes.len() && is_token_char(bytes[j] as char) {
                j += 1;
            }
            let tok = &text[i..j];
            if looks_like_secret(tok) {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
            // key=value / key: value with a secret-ish key name.
            let lower = tok.to_ascii_lowercase();
            if KEY_NAMES.iter().any(|k| lower.ends_with(k)) {
                // key=value, key: value, "key": "value" (JSON), 'key' => …
                let mut sep = j;
                while sep < bytes.len() && matches!(bytes[sep] as char, '"' | '\'' | ' ') {
                    sep += 1;
                }
                let has_sep = sep < bytes.len() && matches!(bytes[sep] as char, '=' | ':');
                if has_sep {
                    let mut k = sep + 1;
                    while k < bytes.len() && (bytes[k] as char) == ' ' {
                        k += 1;
                    }
                    let quote = k < bytes.len() && matches!(bytes[k] as char, '"' | '\'');
                    let vstart = if quote { k + 1 } else { k };
                    let mut v = vstart;
                    while v < bytes.len() && (if quote { !matches!(bytes[v] as char, '"' | '\'') } else { is_token_char(bytes[v] as char) }) {
                        v += 1;
                    }
                    let value_lower = text[vstart..v].to_ascii_lowercase();
                    if v > vstart + 3 && value_lower != "bearer" && value_lower != "basic" {
                        out.push_str(&text[i..vstart]);
                        out.push_str("[REDACTED]");
                        i = v;
                        continue;
                    }
                }
            }
            if lower == "bearer" {
                let after = &text[j..];
                if let Some(stripped) = after.strip_prefix(' ') {
                    let n = stripped.chars().take_while(|c| is_token_char(*c)).count();
                    if n > 8 {
                        out.push_str(tok);
                        out.push_str(" [REDACTED]");
                        i = j + 1 + n;
                        continue;
                    }
                }
            }
            out.push_str(tok);
            i = j;
            continue;
        }
        // Not a token start: copy the whole character (never a lone byte).
        let ch = text[i..].chars().next().unwrap_or(c);
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn looks_like_secret(tok: &str) -> bool {
    if PREFIXES.iter().any(|p| tok.starts_with(p)) && tok.len() >= 16 {
        return true;
    }
    // Long high-entropy-looking tokens with both letters and digits and no dots (not a version or path).
    tok.len() >= 40 && !tok.contains('.') && tok.chars().any(|c| c.is_ascii_digit()) && tok.chars().any(|c| c.is_ascii_alphabetic()) && tok.chars().filter(|c| c.is_ascii_uppercase()).count() >= 2 && tok.chars().filter(|c| c.is_ascii_lowercase()).count() >= 2
}

#[cfg(test)]
mod tests {
    use super::redact;

    #[test]
    fn non_ascii_text_passes_through_unchanged() {
        let t = "deterministic — enumeration · not mutation → fin (é)";
        assert_eq!(redact(t), t);
    }

    #[test]
    fn redacts_keys_tokens_headers_and_blocks_but_not_code() {
        let r = redact("export OPENROUTER_API_KEY=sk-or-v1-0123456789abcdef0123456789abcdef and ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789");
        assert_eq!(r, "export OPENROUTER_API_KEY=[REDACTED] and [REDACTED]");
        assert_eq!(redact("Authorization: Bearer abcdefghijklmnop.qrs"), "Authorization: Bearer [REDACTED]");
        assert_eq!(redact("password: 'hunter22'"), "password: '[REDACTED]'");
        assert_eq!(redact(r#"{"password":"hunter2-secret","text":"hi"}"#), r#"{"password":"[REDACTED]","text":"hi"}"#);
        let key = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\nafter";
        assert_eq!(redact(key), "[REDACTED PRIVATE KEY]\nafter");
        let code = "int inflate(z_streamp strm, int flush) { state->mode = HEAD; return Z_STREAM_ERROR; } /* sha 72cb6bf1009fd2b9d389f2e3671527160e712ac0434c41de7b5950ec2e374e71 */";
        assert_eq!(redact(code), code, "code and hex hashes are untouched");
        assert_eq!(redact("token_count=12"), "token_count=12", "short values are not secrets");
    }
}
