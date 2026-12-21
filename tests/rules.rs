//! One positive and one negative example per built-in rule.

mod common;
use common::*;
use leakscan::config::Config;
use leakscan::scanner::{Origin, Scanner};

fn ids(text: &str) -> Vec<String> {
    let cfg = Config::default_config().unwrap();
    Scanner::new(&cfg)
        .scan(text, &Origin { path: "sample.txt", commit: None, line_numbers: None })
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

fn hits(rule: &str, text: &str) {
    let found = ids(text);
    assert!(found.iter().any(|r| r == rule), "{rule} should match, got {found:?}");
}

fn misses(rule: &str, text: &str) {
    let found = ids(text);
    assert!(!found.iter().any(|r| r == rule), "{rule} should not match, got {found:?}");
}

#[test]
fn aws_access_key_id() {
    hits("aws-access-key-id", &format!("aws_access_key_id = {}", aws_key_id(1)));
    misses("aws-access-key-id", &format!("id = {}", ["AK", "IA"].concat() + "short"));
    // AWS documentation keys end in EXAMPLE and are allow-listed by default.
    misses("aws-access-key-id", &(["AK", "IA"].concat() + "IOSFODNN7EXAMPLE"));
}

#[test]
fn aws_secret_access_key() {
    hits("aws-secret-access-key", &format!("aws_secret_access_key = \"{}\"", rand(B64, 40, 2)));
    misses("aws-secret-access-key", &format!("aws_secret_access_key = \"{}\"", "a".repeat(40)));
    misses("aws-secret-access-key", &format!("some_hash = \"{}\"", rand(B64, 40, 2)));
}

#[test]
fn github_tokens() {
    hits("github-token", &github_token(3));
    hits("github-fine-grained-token", &(["github", "_pat_"].concat() + &rand(&(B62.to_string() + "_"), 82, 4)));
    misses("github-token", &(["gh", "p_"].concat() + "tooShort"));
}

#[test]
fn gitlab_slack_stripe_google() {
    hits("gitlab-token", &(["gl", "pat-"].concat() + &rand(B62, 20, 5)));
    hits("slack-token", &(["xo", "xb-"].concat() + &rand(B62, 24, 6)));
    hits(
        "slack-webhook",
        &format!("https://hooks.slack.com/services/T{}/B{}/{}", rand(B32, 8, 7), rand(B32, 8, 8), rand(B62, 24, 9)),
    );
    hits("stripe-live-key", &(["sk", "_live_"].concat() + &rand(B62, 24, 10)));
    misses("stripe-live-key", &(["sk", "_test_"].concat() + &rand(B62, 24, 10)));
    hits("google-api-key", &(["AI", "za"].concat() + &rand(URLSAFE, 35, 11)));
}

#[test]
fn private_keys() {
    hits("private-key", &format!("-----BEGIN {}PRIVATE KEY-----\nMIIE...", "RSA "));
    hits("private-key", &format!("-----BEGIN {}PRIVATE KEY-----", "OPENSSH "));
    misses("private-key", "-----BEGIN PUBLIC KEY-----");
}

#[test]
fn ai_and_package_registry_tokens() {
    hits("anthropic-api-key", &(["sk-", "ant-api03-"].concat() + &rand(URLSAFE, 93, 12)));
    hits("openai-api-key", &format!("sk-proj-{}{}{}", rand(B62, 20, 13), ["T3Blbk", "FJ"].concat(), rand(B62, 20, 14)));
    hits("npm-token", &(["np", "m_"].concat() + &rand(B62, 36, 15)));
    hits("pypi-token", &(["pypi-", "AgEIcHlwaS5vcmc"].concat() + &rand(URLSAFE, 60, 16)));
    hits("sendgrid-api-key", &format!("SG.{}.{}", rand(URLSAFE, 22, 17), rand(URLSAFE, 43, 18)));
    hits("telegram-bot-token", &format!("123456789:AA{}", rand(URLSAFE, 33, 19)));
}

#[test]
fn azure_storage_key() {
    let conn = format!("DefaultEndpointsProtocol=https;AccountName=x;AccountKey={}==;", rand(B64, 86, 20));
    hits("azure-storage-key", &conn);
}

#[test]
fn database_urls() {
    hits("database-url-password", &format!("postgres://app:{}@db.prod.internal:5432/shop", rand(B62, 16, 21)));
    misses("database-url-password", &format!("postgres://app:{}@localhost:5432/shop", rand(B62, 16, 21)));
    misses("database-url-password", "https://user:pass@example.org");
}

#[test]
fn jwt() {
    let token = format!("eyJ{}.eyJ{}.{}", rand(URLSAFE, 20, 22), rand(URLSAFE, 40, 23), rand(URLSAFE, 43, 24));
    hits("jwt", &format!("Authorization: Bearer {token}"));
}

#[test]
fn generic_assignments() {
    hits("generic-secret-assignment", &format!("DB_PASSWORD = \"{}\"", rand(B62, 20, 25)));
    hits("generic-secret-assignment", &format!("{{\"client_secret\": \"{}\"}}", rand(B62, 32, 26)));
    // Low entropy, templating and environment references are not secrets.
    misses("generic-secret-assignment", "password = \"passwordpassword\"");
    misses("generic-secret-assignment", "password: \"${DB_PASSWORD_FROM_VAULT}\"");
    misses("generic-secret-assignment", "api_key = \"{{ .Values.apiKey }}\"");
    misses("generic-secret-assignment", "secret = \"<your-secret-here-please>\"");
}

#[test]
fn every_builtin_rule_has_a_positive_test() {
    let src: String = include_str!("rules.rs").split_whitespace().collect();
    let cfg = Config::default_config().unwrap();
    for r in &cfg.rules.rules {
        assert!(src.contains(&format!("hits(\"{}\"", r.id)), "rule {} has no positive test", r.id);
    }
}
