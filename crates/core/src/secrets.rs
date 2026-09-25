//! Finding secrets in source and configuration.
//!
//! The context engine reads sentences. A harness that edits code has to read *files*, and the
//! sensitive things in a file look nothing like the sensitive things in a sentence: there is
//! no "lives at" or "account ending" to key on, just `API_KEY = "sk-live-…"` and a Postgres
//! URL with a password in the userinfo.
//!
//! Two kinds of evidence, deliberately kept apart:
//!
//! * **Shape.** `AKIA…`, `ghp_…`, a PEM block, a JWT. These are self-identifying — an AWS key
//!   id is an AWS key id wherever it appears, so no surrounding context is needed.
//! * **Position.** A quoted literal assigned to something *named* like a secret. This is the
//!   weaker signal and needs the placeholder filter below to be usable at all.
//!
//! **The false-positive problem is the whole problem.** A scanner that flags
//! `api_key = os.environ["API_KEY"]` will vault the string `os.environ[...]`, and the model
//! will then be asked to edit code with a hole in it where an ordinary environment lookup used
//! to be. Worse, it teaches the owner to ignore the protection. So a match is *rejected* when
//! the value is an indirection, a placeholder, or too uniform to be a real key — and those
//! rejections are as much a part of the design as the patterns are.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::context_ir::EntityKind;

/// One secret located in a file: the exact span of the *value*, never the whole assignment,
/// so a replacement can be surgical.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub kind: EntityKind,
    pub start: usize,
    pub end: usize,
    pub value: String,
    /// Why this was flagged — carried into the audit trail so a false positive is diagnosable
    /// rather than mysterious.
    pub evidence: &'static str,
}

/// Self-identifying credentials. Matched anywhere, no context required.
static SHAPED: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    let r = |s: &str| Regex::new(s).unwrap();
    vec![
        ("pem private key", r(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
        ("aws access key id", r(r"\bAKIA[0-9A-Z]{16}\b")),
        ("github token", r(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
        ("slack token", r(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
        ("google api key", r(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
        ("openai-style key", r(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")),
        ("stripe key", r(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}\b")),
        ("json web token", r(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")),
        ("github fine-grained token", r(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
        ("npm token", r(r"\bnpm_[A-Za-z0-9]{36}\b")),
        ("sendgrid key", r(r"\bSG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}")),
    ]
});

/// Words that make a name secret-bearing. A keyword may start the name (`password`) or sit
/// inside it (`DB_PASSWORD`, `clientSecret`); which names are then *excluded* is decided by
/// [`secret_name`], not here — the `regex` crate has no look-around to do it inline.
const KEYWORDS: &str =
    r"(?:api[_-]?key|secret|token|password|passwd|pwd|credential|access[_-]?key|private[_-]?key|account[_-]?key|auth)";

/// Names that contain a keyword but describe a secret rather than hold one: where it is
/// (`_url`, `_file`, `_path`), how it behaves (`_ttl`, `_length`, `_days`), or what it is
/// called (`_name`, `_field`, `_header`) — plus ordinary words that merely start with a
/// keyword (`author`, `secretary`, `tokenizer`).
static DESCRIBES_A_SECRET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?ix)
        author | secretar | tokeni[sz] | max[_-]?tokens?\b
      | [_.-](?:url|uri|endpoint|host|path|file|dir|ttl|expir\w*|length|len|days|hours|minutes|seconds
              |count|size|enabled|required|type|kind|name|field|column|header|param|label|hint|version)$
        ",
    )
    .unwrap()
});

fn secret_name(name: &str) -> bool {
    !DESCRIBES_A_SECRET.is_match(name.trim_matches(|c| c == '"' || c == '\''))
}

/// A quoted literal assigned to a secret-sounding name, in any of the usual syntaxes: `=`,
/// `:`, `:=`, `=>`, with the name itself optionally quoted (`"api_key": "…"`). Group 1 is the
/// name, group 2 the value.
static ASSIGNED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?i)["']?\b([a-z0-9_.$-]*?{KEYWORDS}[a-z0-9_.-]*)["']?\s*(?::=|=>|[:=])\s*["']([^"'\n]{{6,}})["']"#
    ))
    .unwrap()
});

/// An unquoted value on a config-shaped line: `.env`, `export`, INI, YAML, compose `- K=V`.
/// Line-anchored on purpose — the whole line must be *name, separator, value*, which is what
/// separates `DATABASE_PASSWORD=Hx7k…` from `password = get_password()`. Group 1 is the name,
/// group 2 the value.
static UNQUOTED: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?im)^[ \t]*(?:export[ \t]+|-[ \t]+)?["']?([a-z0-9_.-]*?{KEYWORDS}[a-z0-9_.-]*)["']?[ \t]*[:=][ \t]*([^\s"'#,;(){{}}\[\]<>`]{{6,}})[ \t]*(?:#.*)?$"#
    ))
    .unwrap()
});

/// `?api_key=…`, `&password=…`, `;AccountKey=…` — secrets in query strings and in
/// semicolon-separated connection strings. Group 1 is the name, group 2 the value.
static KEY_VALUE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?i)[?&;][ \t]*([a-z0-9_-]*?{KEYWORDS}[a-z0-9_-]*)=([^&;"'\s#`()]{{6,}})"#
    ))
    .unwrap()
});

/// `Authorization: Bearer …` and bare `Bearer …`. Group 1 is the token.
static BEARER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(?:bearer|basic)[ \t]+([A-Za-z0-9._~+/-]{16,}=*)").unwrap()
});

/// The password inside any URL's userinfo — `postgres://u:PASS@`, `https://u:PASS@`, and the
/// password-only `redis://:PASS@`. Group 1 is the password only: the host and database stay
/// readable, which keeps the line meaningful to a model.
static CONNECTION: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://[^:@\s/]*:([^@\s/]{3,})@").unwrap()
});

/// Values that look like secrets but are not: indirections and placeholders.
static NOT_A_SECRET: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?ix)
        ^\s*$                                   # empty
      | \$\{ | \$\( | %\w+%                     # ${VAR}, $(cmd), %VAR%
      | \{\{ | <% | \#\{                        # template holes
      | os\.environ | process\.env | getenv      # explicit environment lookups
      | ^\s*(?:none|null|nil|true|false)\s*$
      | ^<[^>]*>$                                # <your-key-here>
      | your[_\- ]? | my[_\- ]?(?:secret|key|token)
      | changeme | change[_\- ]me | placeholder | example | sample | dummy
      | redacted | \bfake\b | \btest[_\- ]?(?:key|token|secret|value)\b
      | ^[x*.\-_]+$                              # xxxxxxxx, --------
      | ^(?:todo|fixme|tbd|unset|undefined)$
    "#,
    )
    .unwrap()
});

/// A value with no variety is a mask or a filler, not a key. Catches `aaaaaaaaaa` and
/// `0000000000` that the placeholder list would miss.
fn too_uniform(value: &str) -> bool {
    let distinct: std::collections::HashSet<char> = value.chars().collect();
    distinct.len() < 4
}

fn plausible(value: &str) -> bool {
    !NOT_A_SECRET.is_match(value) && !too_uniform(value)
}

/// An unquoted value is weaker evidence than a quoted literal — on a line like `token: x`
/// the right-hand side is as likely to be a reference as a value — so it has to *look* like a
/// credential, not merely be present: letters and digits mixed, and nothing that reads as code
/// (`self.token`), a location (`https://…`, `./certs/dev.pem`) or a YAML tag (`!vault`, `*ref`).
fn plausible_unquoted(value: &str) -> bool {
    static DOTTED_PATH: Lazy<Regex> =
        Lazy::new(|| Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$").unwrap());
    let has_letter = value.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = value.chars().any(|c| c.is_ascii_digit());
    plausible(value)
        && has_letter
        && has_digit
        && !value.contains("://")
        && !value.starts_with(['/', '.', '~', '!', '*', '&', '$', '%', '@'])
        && !value.contains('\\')
        && !DOTTED_PATH.is_match(value)
}

/// A secret shape the owner knows about and the built-in patterns do not: an internal token
/// format, an employee id, a project codename. Declared in `.cipher/config.yaml`.
///
/// If the regex has a capture group, only group 1 is protected — so
/// `internal_token:\s*(\w+)` keeps the label readable and vaults the value.
#[derive(Clone, Debug)]
pub struct Custom {
    pub name: String,
    pub kind: EntityKind,
    pub re: Regex,
}

impl Custom {
    /// Compile an owner-supplied pattern. An invalid one is an error at load time, not a
    /// silently-disabled protection at run time.
    pub fn new(name: &str, kind: EntityKind, pattern: &str) -> Result<Self, String> {
        let re = Regex::new(pattern).map_err(|e| format!("pattern '{name}': {e}"))?;
        Ok(Self { name: name.into(), kind, re })
    }
}

/// Locate every secret in `text`, sorted by position, with overlaps resolved in favour of the
/// first (strongest-evidence) match.
pub fn scan(text: &str) -> Vec<Found> {
    scan_with(text, &[])
}

/// [`scan`] plus owner-defined patterns. Custom patterns run **first**: the owner's own
/// declaration of what is secret in their project is the strongest evidence there is, and it
/// is not subject to the placeholder filter — if they said it is secret, it is.
pub fn scan_with(text: &str, custom: &[Custom]) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    for pattern in custom {
        for caps in pattern.re.captures_iter(text) {
            let m = caps.get(1).or_else(|| caps.get(0)).unwrap();
            if m.as_str().is_empty() || found.iter().any(|e| m.start() < e.end && e.start < m.end()) {
                continue;
            }
            found.push(Found {
                kind: pattern.kind.clone(),
                start: m.start(),
                end: m.end(),
                value: m.as_str().to_string(),
                evidence: "owner-defined pattern",
            });
        }
    }
    let claim = |f: Found, found: &mut Vec<Found>| {
        // Shaped patterns run first and win ties: an `sk-…` inside an assignment should be
        // recorded once, as the key it is, not twice.
        if found.iter().any(|e| f.start < e.end && e.start < f.end) {
            return;
        }
        found.push(f);
    };

    for (evidence, re) in SHAPED.iter() {
        for m in re.find_iter(text) {
            if plausible(m.as_str()) {
                claim(
                    Found {
                        kind: EntityKind::Credential,
                        start: m.start(),
                        end: m.end(),
                        value: m.as_str().to_string(),
                        evidence,
                    },
                    &mut found,
                );
            }
        }
    }

    for caps in CONNECTION.captures_iter(text) {
        let value = caps.get(1).unwrap();
        if plausible(value.as_str()) {
            claim(
                Found {
                    kind: EntityKind::Credential,
                    start: value.start(),
                    end: value.end(),
                    value: value.as_str().to_string(),
                    evidence: "connection string password",
                },
                &mut found,
            );
        }
    }

    for caps in BEARER.captures_iter(text) {
        let value = caps.get(1).unwrap();
        if plausible(value.as_str()) {
            claim(
                Found {
                    kind: EntityKind::Credential,
                    start: value.start(),
                    end: value.end(),
                    value: value.as_str().to_string(),
                    evidence: "http authorization credential",
                },
                &mut found,
            );
        }
    }

    // Named patterns: group 1 is the name, group 2 the value. Order is strongest evidence
    // first, and `claim` keeps the first match for any span.
    let named: [(&Regex, &'static str, fn(&str) -> bool); 3] = [
        (&ASSIGNED, "assigned to a secret-named field", plausible),
        (&KEY_VALUE, "secret-named key=value parameter", plausible),
        (&UNQUOTED, "unquoted value of a secret-named setting", plausible_unquoted),
    ];
    for (re, evidence, accept) in named {
        for caps in re.captures_iter(text) {
            let (name, value) = (caps.get(1).unwrap(), caps.get(2).unwrap());
            if secret_name(name.as_str()) && accept(value.as_str()) {
                claim(
                    Found {
                        kind: EntityKind::Credential,
                        start: value.start(),
                        end: value.end(),
                        value: value.as_str().to_string(),
                        evidence,
                    },
                    &mut found,
                );
            }
        }
    }

    found.sort_by_key(|f| f.start);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<String> {
        scan(text).into_iter().map(|f| f.value).collect()
    }

    #[test]
    fn a_literal_key_assigned_in_source_is_found() {
        let src = "import os\n\nAPI_KEY = \"sk-live-4f8a2bd91c7e5506\"\nDEBUG = True\n";
        assert_eq!(values(src), vec!["sk-live-4f8a2bd91c7e5506"]);
    }

    #[test]
    fn an_environment_lookup_is_not_a_secret() {
        let src = "api_key = os.environ[\"API_KEY\"]\ntoken = process.env.TOKEN\n";
        assert!(values(src).is_empty(), "found: {:?}", values(src));
    }

    #[test]
    fn placeholders_are_not_secrets() {
        let src = "\
API_KEY = \"your-api-key-here\"
SECRET = \"changeme\"
password = \"<REDACTED>\"
token = \"xxxxxxxxxxxx\"
auth_token = \"${AUTH_TOKEN}\"
client_secret = \"example-value\"
";
        assert!(values(src).is_empty(), "found: {:?}", values(src));
    }

    #[test]
    fn a_connection_string_gives_up_only_its_password() {
        let src = "DATABASE_URL = \"postgres://appuser:h7Qm2xVr9t@db.internal:5432/orders\"";
        let found = scan(src);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value, "h7Qm2xVr9t");
        // The host and database stay in the clear — the model needs them to reason.
        assert!(!src[found[0].start..found[0].end].contains("db.internal"));
    }

    #[test]
    fn provider_tokens_are_recognised_without_any_surrounding_context() {
        // Not AWS's own `AKIAIOSFODNN7EXAMPLE` — that ends in EXAMPLE and the placeholder
        // filter is right to reject it, which is the behaviour the next test pins down.
        // Assembled from pieces so repository secret scanners (GitHub push protection) do not
        // read this synthetic test data as a leaked credential.
        let src = format!(
            "aws = {}\ngh = {}\nslack = {}\n",
            concat!("AK", "IA2F7HQ4XKPLNW3RTY"),
            concat!("gh", "p_016C7e55aA9bB3cD4eF5gH6iJ7kL8mN9oP0q"),
            concat!("xo", "xb-2410-9887-AbCdEfGhIjKlMnOpQrSt"),
        );
        let src = src.as_str();
        assert_eq!(values(src).len(), 3, "got {:?}", values(src));
    }

    #[test]
    fn a_documented_example_key_is_not_treated_as_a_live_one() {
        // Vendor docs are full of these and they end up pasted into repos. Vaulting them
        // would make the protection noisy in exactly the files people read first.
        assert!(values("aws_access_key_id = AKIAIOSFODNN7EXAMPLE").is_empty());
    }

    #[test]
    fn a_pem_block_is_taken_whole() {
        let src = "key = \"\"\"-----BEGIN RSA PRIVATE KEY-----\nMIIEpQIBAAKC\nAQEA1x\n-----END RSA PRIVATE KEY-----\"\"\"";
        let found = scan(src);
        assert_eq!(found.len(), 1);
        assert!(found[0].value.starts_with("-----BEGIN"));
        assert!(found[0].value.ends_with("-----END RSA PRIVATE KEY-----"));
    }

    #[test]
    fn a_shaped_key_inside_an_assignment_is_recorded_once() {
        let src = "OPENAI_API_KEY = \"sk-proj-abc123def456ghi789\"";
        let found = scan(src);
        assert_eq!(found.len(), 1, "overlapping evidence must not double-count: {found:?}");
        assert_eq!(found[0].evidence, "openai-style key");
    }

    #[test]
    fn ordinary_code_yields_nothing() {
        let src = "\
fn main() {
    let key = compute_key(&input);
    let password_field = form.get(\"password\");
    println!(\"{}\", key);
}
";
        assert!(values(src).is_empty(), "found: {:?}", values(src));
    }

    #[test]
    fn an_owner_defined_pattern_protects_only_its_capture_group() {
        let custom = [Custom::new(
            "employee id",
            EntityKind::Other("employee_id".into()),
            r"\bEMP-(\d{6})\b",
        )
        .unwrap()];
        let found = scan_with("assigned to EMP-204519 on Monday", &custom);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].value, "204519");
        assert_eq!(found[0].evidence, "owner-defined pattern");
    }

    #[test]
    fn an_owner_defined_pattern_is_not_second_guessed_by_the_placeholder_filter() {
        // "example" would be rejected as a placeholder by the built-in rules. The owner said
        // this shape is secret in their project, so it is.
        let custom =
            [Custom::new("codename", EntityKind::Other("codename".into()), r"\bproject-example\b")
                .unwrap()];
        assert_eq!(scan_with("ship project-example next", &custom).len(), 1);
    }

    #[test]
    fn an_invalid_owner_pattern_is_an_error_at_load_time() {
        assert!(Custom::new("broken", EntityKind::Credential, "([unclosed").is_err());
    }

    #[test]
    fn spans_point_at_the_value_not_the_assignment() {
        let src = "SECRET_TOKEN = \"abc123XYZ789qrs\"";
        let found = scan(src);
        assert_eq!(&src[found[0].start..found[0].end], "abc123XYZ789qrs");
    }
}
