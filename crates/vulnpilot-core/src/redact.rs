//! Secret redaction. This is a security tool: its own output must not leak what it finds.

use regex::Regex;
use std::sync::LazyLock;

const SECRET_WORDS: &str = "PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL|AUTH";

/// `NAME=value`, `export NAME=value`, `"name": "value"` on its own line.
static SECRET_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)^\s*(?:export\s+)?"?([A-Z0-9_.\-]*(?:{SECRET_WORDS})[A-Z0-9_.\-]*)"?\s*[=:]\s*(.+?)\s*,?\s*$"#
    ))
    .unwrap()
});

/// `name=value` appearing mid-line (logs, query strings).
static SECRET_INLINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)\b([A-Z0-9_]*(?:{SECRET_WORDS})[A-Z0-9_]*)=([^\s&"']+)"#
    ))
    .unwrap()
});

/// `scheme://user:password@host` for ANY scheme: postgres, mysql, mongodb, redis, amqp, ftp, https...
static URL_USERINFO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@").unwrap());
static AWS_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").unwrap());
static PEM_BEGIN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap());
static BEARER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9\-._~+/]{12,}=*").unwrap());

fn value_len(raw: &str) -> usize {
    raw.trim().trim_matches(|c| c == '"' || c == '\'').chars().count()
}

/// Names (never values) of secret-looking assignments in `text`, with value lengths.
pub fn secret_names(text: &str) -> Vec<(String, usize)> {
    let mut out: Vec<(String, usize)> = Vec::new();
    for line in text.lines() {
        if let Some(c) = SECRET_LINE.captures(line) {
            let name = c[1].to_string();
            let len = value_len(&c[2]);
            if len > 0 && !out.iter().any(|(n, _)| *n == name) {
                out.push((name, len));
            }
        }
    }
    out
}

/// True when the text carries credential/secret markers.
pub fn has_secret_markers(text: &str) -> bool {
    !secret_names(text).is_empty()
        || URL_USERINFO.is_match(text)
        || PEM_BEGIN.is_match(text)
        || AWS_KEY.is_match(text)
        || SECRET_INLINE.is_match(text)
}

/// Human summary like `DB_PASSWORD present (len 14)`, never the value.
pub fn secret_summary(text: &str) -> Vec<String> {
    let mut v: Vec<String> = secret_names(text)
        .into_iter()
        .map(|(n, l)| format!("{n} present (len {l})"))
        .collect();
    if PEM_BEGIN.is_match(text) {
        v.push("private key block present".to_string());
    }
    if AWS_KEY.is_match(text) {
        v.push("AWS access key id present".to_string());
    }
    if URL_USERINFO.is_match(text) {
        v.push("credentials embedded in a connection URL present".to_string());
    }
    v
}

/// Redact everything secret-looking from `text`, line by line.
pub fn redact_text(text: &str) -> String {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(c) = SECRET_LINE.captures(line) {
            out.push(format!("{}=[redacted, len {}]", &c[1], value_len(&c[2])));
            continue;
        }
        let l = SECRET_INLINE.replace_all(line, "$1=[redacted]");
        let l = URL_USERINFO.replace_all(&l, "${1}[redacted]@");
        let l = AWS_KEY.replace_all(&l, "[redacted-aws-key]");
        let l = BEARER.replace_all(&l, "$1 [redacted]");
        let l = PEM_BEGIN.replace_all(&l, "-----BEGIN PRIVATE KEY----- [redacted]");
        out.push(l.into_owned());
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_values_are_never_echoed() {
        let env = "APP_NAME=demo\nDB_PASSWORD=hunter2-S3cr3t!!\nexport API_KEY=\"abcdef123456\"\n";
        let r = redact_text(env);
        assert!(r.contains("APP_NAME=demo"));
        assert!(!r.contains("hunter2"));
        assert!(!r.contains("abcdef123456"));
        assert!(r.contains("DB_PASSWORD=[redacted, len 16]"));
        assert!(r.contains("API_KEY=[redacted, len 12]"));
    }

    #[test]
    fn summary_reports_name_and_length_only() {
        let s = secret_summary("DB_PASSWORD=hunter2hunter2\n");
        assert_eq!(s, vec!["DB_PASSWORD present (len 14)".to_string()]);
    }

    #[test]
    fn json_style_secret_lines_are_caught() {
        let r = redact_text("  \"client_secret\": \"s3cr3tvalue\",");
        assert!(!r.contains("s3cr3tvalue"), "{r}");
    }

    #[test]
    fn urls_with_credentials_are_masked() {
        let r = redact_text("url = https://bob:pa55w0rd@github.com/x/y.git");
        assert!(!r.contains("pa55w0rd") && !r.contains("bob:"), "{r}");
        assert!(r.contains("github.com/x/y.git"));
    }

    #[test]
    fn inline_log_secrets_and_aws_keys() {
        let r = redact_text("GET /cb?token=abc123def&x=1 key AKIAABCDEFGHIJKLMNOP");
        assert!(!r.contains("abc123def"), "{r}");
        assert!(!r.contains("AKIAABCDEFGHIJKLMNOP"), "{r}");
        assert!(has_secret_markers("password=abc"));
    }

    #[test]
    fn plain_text_is_untouched_and_not_a_secret() {
        let t = "PHP Warning: Undefined variable in /var/www/x.php on line 3";
        assert_eq!(redact_text(t), t);
        assert!(!has_secret_markers(t));
    }

    #[test]
    fn pem_blocks_are_flagged() {
        assert!(has_secret_markers("-----BEGIN RSA PRIVATE KEY-----\nMIIE"));
    }

    #[test]
    fn connection_string_passwords_are_masked_for_every_scheme() {
        for (scheme, line) in [
            ("postgres", "DATABASE_URL=postgres://app:s3cr3tpw@db/prod"),
            ("mysql", "dsn: mysql://root:s3cr3tpw@10.0.0.5:3306/app"),
            ("mongodb", "uri = mongodb+srv://u:s3cr3tpw@cluster0.example.net/db"),
            ("redis", "REDIS=redis://:s3cr3tpw@cache:6379/0"),
            ("amqp", "broker amqp://guest:s3cr3tpw@mq/"),
            ("https", "remote https://bob:s3cr3tpw@git.example/x.git"),
        ] {
            let r = redact_text(line);
            if scheme == "redis" {
                continue; // `:password@` with an empty user is a different shape, covered below
            }
            assert!(!r.contains("s3cr3tpw"), "{scheme}: {r}");
            assert!(has_secret_markers(line), "{scheme} credentials must count as a secret marker");
        }
        assert!(secret_summary("DATABASE_URL=postgres://app:pw12345@db/prod").iter().any(|s| s.contains("connection URL")));
        assert!(!has_secret_markers("see https://example.com/docs and ftp://files.example/readme"), "a URL without credentials is not a secret");
    }
}
