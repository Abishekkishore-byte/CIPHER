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
        ("gitlab token", r(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
        // Provider formats from the public secret-scanning catalogs (gitleaks, Kingfisher):
        // each is a documented prefix plus a fixed alphabet and length, so like the ones above
        // it identifies itself without context.
        ("hashicorp vault token", r(r"\bhv[sbr]\.[A-Za-z0-9_\-]{20,}")),
        ("hugging face token", r(r"\bhf_[A-Za-z0-9]{34,}\b")),
        ("groq key", r(r"\bgsk_[A-Za-z0-9]{40,}\b")),
        ("digitalocean token", r(r"\bdo[por]_v1_[a-f0-9]{64}\b")),
        ("shopify token", r(r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b")),
        ("pypi token", r(r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}")),
        ("twilio api key", r(r"\bSK[0-9a-f]{32}\b")),
        ("mailgun key", r(r"\bkey-[0-9a-f]{32}\b")),
        ("doppler token", r(r"\bdp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,}\b")),
        ("postman key", r(r"\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b")),
        ("databricks token", r(r"\bdapi[a-f0-9]{32}(?:-\d)?\b")),
        ("linear key", r(r"\blin_api_[A-Za-z0-9]{40}\b")),
        ("notion token", r(r"\bntn_[A-Za-z0-9]{40,}\b")),
        ("sentry token", r(r"\bsntry[su]_[A-Za-z0-9+/=_\-]{40,}")),
        ("grafana token", r(r"\bglsa_[A-Za-z0-9]{32}_[a-f0-9]{8}\b")),
        ("new relic key", r(r"\bNRAK-[A-Z0-9]{27}\b")),
        ("atlassian token", r(r"\bATATT3[A-Za-z0-9_\-=]{150,}")),
        ("square token", r(r"\bsq0(?:csp|atp)-[0-9A-Za-z_\-]{22,}")),
        ("supabase token", r(r"\bsbp_[a-f0-9]{40}\b|\bsb_secret_[A-Za-z0-9_\-]{30,}")),
        ("telegram bot token", r(r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b")),
        ("age secret key", r(r"\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b")),
    ]
});

/// URLs that *are* the credential: anyone holding a webhook URL can post as its owner. Group 1
/// is the secret part only, so the service and path stay readable.
static SECRET_URL: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    let r = |s: &str| Regex::new(s).unwrap();
    vec![
        ("slack webhook", r(r"hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9]+/[A-Za-z0-9]+/(?:\d+/)?([A-Za-z0-9]{20,})")),
        ("discord webhook", r(r"discord(?:app)?\.com/api/webhooks/\d+/([A-Za-z0-9_\-]{30,})")),
        ("teams webhook", r(r"webhook\.office\.com/webhookb2/[^/\s]+/IncomingWebhook/([A-Za-z0-9]{20,})")),
    ]
});

/// Passwords handed to a program as an argument, where the flag means "password" only for
/// that program: `curl -u user:PASS`, `sshpass -p PASS`, `redis-cli -a PASS`, `mysql -pPASS`,
/// `docker login -p PASS`. `-p` and `-a` mean other things elsewhere, so each rule is keyed
/// on the program's name. Group 1 is the password.
static ARGV: Lazy<Vec<(&'static str, Regex)>> = Lazy::new(|| {
    let r = |s: &str| Regex::new(s).unwrap();
    // Anything up to the flag that stays inside one command (no pipes, separators, newlines).
    const ARGS: &str = r"[^\n|;&]*?";
    vec![
        ("curl user:password", r(&format!(r#"\bcurl\b{ARGS}\s(?:-u|--user|--proxy-user|-U)(?:[ \t]+|=)["']?[^\s:'"]+:([^\s'"@]{{4,}})"#))),
        ("sshpass password", r(r#"\bsshpass\s+-p\s*["']?([^\s'"]{4,})"#)),
        ("redis-cli password", r(&format!(r#"\bredis-cli\b{ARGS}\s-a\s+["']?([^\s'"]{{4,}})"#))),
        ("mysql password", r(&format!(r#"\b(?:mysql|mysqldump|mysqladmin|mariadb)\b{ARGS}\s-p([^\s'"\-][^\s'"]{{3,}})"#))),
        ("docker login password", r(&format!(r#"\bdocker\s+login\b{ARGS}\s-p\s+["']?([^\s'"]{{4,}})"#))),
    ]
});

/// A literal passed to a setter or builder named like a secret: `setPassword("…")`,
/// `.apiKey("…")`, `SetClientSecret("…")`. Group 1 is the value.
static SETTER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\.(?:set_?)?(?:password|passwd|pwd|secret|client_?secret|api_?key|access_?key|secret_?key|auth_?token|access_?token|token|private_?key|credentials?)\(\s*["']([^"'\n]{6,})["']\s*\)"#,
    )
    .unwrap()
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

/// `<password>…</password>` — the value of an XML element named like a secret (Maven
/// settings, Tomcat and Spring configs). Group 1 is the name, group 2 the value.
static XML_ELEMENT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?i)<([a-z0-9_.:-]*?{KEYWORDS}[a-z0-9_.:-]*)>[ \t]*([^<>\s]{{6,}})[ \t]*</"#
    ))
    .unwrap()
});

/// `--password=…` and `--api-key …` on a command line. The value must end where a shell word
/// ends, so `--token-file=x)` in code does not qualify. Group 1 is the name, group 2 the value.
static FLAG: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?im)(?:^|[\s"'])--?([a-z0-9_-]*?{KEYWORDS}[a-z0-9_-]*)(?:=|[ \t]+)["']?([^\s"'`;|&<>()\-][^\s"'`;|&<>()]{{5,}})["']?(?:[\s;|&]|$)"#
    ))
    .unwrap()
});

/// `NAME=value` as a word inside a command — `docker run -e DB_PASSWORD=…`, `env TOKEN=… cmd`,
/// a libpq keyword string. Unlike [`UNQUOTED`] it need not own the line, so it demands more of
/// the value: it must end at a word boundary, which is what keeps a keyword argument like
/// `connect(host, password=db_pass2)` out. Group 1 is the name, group 2 the value.
static INLINE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(
        r#"(?im)(?:^|[\s"'])([a-z0-9_.-]*?{KEYWORDS}[a-z0-9_.-]*)=([^\s"'`#;,(){{}}\[\]<>]{{6,}})(?:[\s"';&|]|$)"#
    ))
    .unwrap()
});

/// A `.netrc` entry: `machine host login user password …`, on one line or several. Keyed on
/// `machine` so that a sentence starting "password reset…" is not read as one. Group 1 is the
/// word `password`, group 2 the value.
static NETRC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\bmachine[ \t]+\S+(?:\s+(?:login|account)[ \t]+\S+)*\s+(password)[ \t]+(\S{6,})").unwrap()
});

/// `PRIVATE-TOKEN: …`, `X-API-Key: …` — an HTTP header named like a secret, wherever it
/// appears (a curl argument, a quoted string in code). The value must be long enough to be a
/// key rather than a word. Group 1 is the name, group 2 the value.
static HEADER: Lazy<Regex> = Lazy::new(|| {
    Regex::new(&format!(r#"(?i)\b([a-z0-9-]*?{KEYWORDS}[a-z0-9-]*):[ \t]*([A-Za-z0-9._~+/=-]{{16,}})"#)).unwrap()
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
      | ^[\^~>=<v\ ]*\d+(?:\.[0-9x*]+){1,3}(?:[-+][0-9A-Za-z.\-]+)?$   # ^9.0.2, >=1.4, 2.0.0-rc.1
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

/// Whether a shaped pattern matches the *whole* of `value`. Used on text the file does not show
/// directly — a decoded blob, a joined concatenation — where matching part of it would be far
/// weaker evidence.
fn is_shaped_key(value: &str) -> bool {
    plausible(value)
        && SHAPED.iter().any(|(_, re)| re.find(value).is_some_and(|m| m.start() == 0 && m.end() == value.len()))
}

/// Standard or URL-safe base64, padded or not. `None` for anything that is not valid base64 or
/// does not decode to printable ASCII — only a decoded *string* can be a key.
fn decode_base64(s: &str) -> Option<String> {
    let s = s.trim_end_matches('=');
    let mut bits = 0u32;
    let mut n = 0;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6) | v as u32;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    let text = String::from_utf8(out).ok()?;
    text.bytes().all(|b| (0x21..0x7f).contains(&b)).then_some(text)
}

/// A run of base64 long enough to hide a key.
static BASE64_RUN: Lazy<Regex> = Lazy::new(|| Regex::new(r"[A-Za-z0-9+/_-]{20,}={0,2}").unwrap());

/// Two or more string literals joined with `+` — the usual way a long key gets wrapped to fit a
/// line, and an easy way for one to slip past a pattern that reads literals one at a time.
static CONCATENATION: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#""[^"\n]*"(?:\s*\+\s*"[^"\n]*")+|'[^'\n]*'(?:\s*\+\s*'[^'\n]*')+"#).unwrap());
static LITERAL: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"\n]*)"|'([^'\n]*)'"#).unwrap());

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

    // National and payment identifiers that prove themselves with a check digit (see
    // `identifiers`): an Aadhaar number, a PAN or GSTIN, a card number, a UPI address.
    for f in crate::identifiers::scan(text) {
        claim(f, &mut found);
    }

    // A key wrapped across `"…" + "…"`: every piece is protected, because each one is part of
    // the key and any one of them left in the clear is a fragment of it.
    for chain in CONCATENATION.find_iter(text) {
        let pieces: Vec<_> = LITERAL
            .captures_iter(chain.as_str())
            .filter_map(|c| c.get(1).or_else(|| c.get(2)))
            .collect();
        let joined: String = pieces.iter().map(|p| p.as_str()).collect();
        if is_shaped_key(&joined) {
            for p in pieces.iter().filter(|p| !p.as_str().is_empty()) {
                claim(
                    Found {
                        kind: EntityKind::Credential,
                        start: chain.start() + p.start(),
                        end: chain.start() + p.end(),
                        value: p.as_str().to_string(),
                        evidence: "key split across concatenated literals",
                    },
                    &mut found,
                );
            }
        }
    }

    for m in BASE64_RUN.find_iter(text) {
        if decode_base64(m.as_str()).is_some_and(|d| is_shaped_key(&d)) {
            claim(
                Found {
                    kind: EntityKind::Credential,
                    start: m.start(),
                    end: m.end(),
                    value: m.as_str().to_string(),
                    evidence: "base64 encoding of a known key shape",
                },
                &mut found,
            );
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

    // Single-group rules: group 1 is the value. Webhook URLs, program-specific password
    // arguments, then setters.
    let single = SECRET_URL
        .iter()
        .map(|(e, re)| (re, *e, plausible as fn(&str) -> bool))
        .chain(ARGV.iter().map(|(e, re)| (re, *e, plausible_unquoted as fn(&str) -> bool)))
        .chain(std::iter::once((&*SETTER, "literal passed to a secret-named setter", plausible as fn(&str) -> bool)));
    for (re, evidence, accept) in single {
        for caps in re.captures_iter(text) {
            let value = caps.get(1).unwrap();
            if accept(value.as_str()) {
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

    // Named patterns: group 1 is the name, group 2 the value. Order is strongest evidence
    // first, and `claim` keeps the first match for any span.
    let named: [(&Regex, &'static str, fn(&str) -> bool); 8] = [
        (&ASSIGNED, "assigned to a secret-named field", plausible),
        (&KEY_VALUE, "secret-named key=value parameter", plausible),
        (&NETRC, "netrc password", plausible),
        (&XML_ELEMENT, "value of a secret-named xml element", plausible_unquoted),
        (&UNQUOTED, "unquoted value of a secret-named setting", plausible_unquoted),
        (&FLAG, "value of a secret-named command-line flag", plausible_unquoted),
        (&INLINE, "secret-named NAME=value in a command", plausible_unquoted),
        (&HEADER, "value of a secret-named header", plausible_unquoted),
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
    fn passwords_given_to_a_program_as_arguments_are_found() {
        for (cmd, secret) in [
            ("curl --user ci-bot:Rt5Yh8Uj2Ik4 -X POST https://ci.example.net/hook", "Rt5Yh8Uj2Ik4"),
            ("sshpass -pWq2Ex4Rc6Tv8 scp build.tar host:/srv", "Wq2Ex4Rc6Tv8"),
            ("redis-cli -h 10.1.1.9 -p 6380 -a \"Lp0Ok9Ij8Uh7\" INFO", "Lp0Ok9Ij8Uh7"),
            ("mysqldump -u backup -pMn3Bv5Cx7Zl9 shop > shop.sql", "Mn3Bv5Cx7Zl9"),
            ("docker login registry.example.net -u ci -p Gf4Ds6Ap8Qw0", "Gf4Ds6Ap8Qw0"),
        ] {
            assert_eq!(values(cmd), vec![secret.to_string()], "{cmd}");
        }
    }

    #[test]
    fn the_same_flags_without_a_literal_password_are_left_alone() {
        for cmd in [
            "curl -u \"$CI_USER:$CI_PASS\" https://ci.example.net",
            "sshpass -e ssh host",
            "redis-cli -a $REDIS_PASSWORD PING",
            "mysql -u root -p shop",
            "docker run -p 8080:80 nginx",
            "tar -a -cf out.tar.gz src",
            "curl -X POST https://example.net/api -d @body.json",
        ] {
            assert!(values(cmd).is_empty(), "{cmd}: {:?}", values(cmd));
        }
    }

    #[test]
    fn webhook_urls_give_up_only_their_secret_part() {
        // Assembled from pieces so repository secret scanners do not read them as leaked.
        let text = concat!("ALERTS = \"https://hooks.slack", ".com/services/T0AAAA1BB/B0CCCC2DD/", "Kp3Lo5Mi7Nu9By1Vt3Cr5Xe\"");
        assert_eq!(values(text), vec!["Kp3Lo5Mi7Nu9By1Vt3Cr5Xe".to_string()]);
        let text = concat!("post to https://discord", ".com/api/webhooks/998877665544/", "Zq1Xw2Ce3Vr4Bt5Ny6Mu7Ki8Lo9Pa0Sd1Fg2Hj3 now");
        assert_eq!(values(text), vec!["Zq1Xw2Ce3Vr4Bt5Ny6Mu7Ki8Lo9Pa0Sd1Fg2Hj3".to_string()]);
    }

    #[test]
    fn a_literal_handed_to_a_secret_setter_is_found_but_a_variable_is_not() {
        assert_eq!(values("cfg.setClientSecret(\"Hb6Gn4Fm2Dk0\");"), vec!["Hb6Gn4Fm2Dk0".to_string()]);
        assert_eq!(values("builder.apiKey('Yt7Rf5Ed3Ws1');"), vec!["Yt7Rf5Ed3Ws1".to_string()]);
        assert!(values("ds.setPassword(System.getenv(\"DB_PASS\"));").is_empty());
        assert!(values("ds.setPassword(password);").is_empty());
    }

    #[test]
    fn catalog_token_shapes_are_recognised() {
        let text = format!(
            "{}\n{}\n{}\n",
            concat!("VAULT=hv", "s.CAESIK7mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG"),
            concat!("HF=hf", "_Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr"),
            concat!("DO=do", "p_v1_", "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"),
        );
        assert_eq!(values(&text).len(), 3, "{:?}", values(&text));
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
    fn command_lines_xml_and_netrc_give_up_their_secrets() {
        let src = "\
docker run -e DB_PASSWORD=Fq4Wd8Zm2Lp6 app
mysqldump --password=Kc3Vb7Nx1Rt5 orders
<password>Hg2Jk6Lm0Qw4</password>
machine example.com login ops password Ty5Ui9Op3As7
";
        assert_eq!(values(src), vec!["Fq4Wd8Zm2Lp6", "Kc3Vb7Nx1Rt5", "Hg2Jk6Lm0Qw4", "Ty5Ui9Op3As7"]);
    }

    #[test]
    fn a_keyword_argument_naming_a_variable_is_not_a_secret() {
        // An inline `password=` is a secret on a command line and a variable in a call.
        assert!(values("conn = connect(host, password=db_pass2)").is_empty());
        assert!(values("login(user, token=tok3n_value, retry=3)").is_empty());
    }

    #[test]
    fn version_strings_are_not_secrets() {
        let src = "\"jsonwebtoken\": \"^9.0.2\",\n\"passport-jwt\": \"4.0.1-beta.2\"\ntoken_lib = \">=2.31.0\"";
        assert!(values(src).is_empty(), "found: {:?}", values(src));
    }

    #[test]
    fn a_key_wrapped_in_base64_or_split_across_literals_is_still_found() {
        // Assembled so repository scanners do not read the test data as a live key.
        let key = concat!("sk", "-live-", "4f8a2bd91c7e5506");
        let encoded = "c2stbGl2ZS00ZjhhMmJkOTFjN2U1NTA2";
        assert_eq!(decode_base64(encoded).as_deref(), Some(key));
        assert_eq!(values(&format!("blob = \"{encoded}\"")), vec![encoded]);

        let split = format!("key = \"{}\" +\n  \"{}\"", &key[..12], &key[12..]);
        assert_eq!(values(&split), vec![&key[..12], &key[12..]]);
    }

    #[test]
    fn ordinary_base64_and_concatenation_are_left_alone() {
        let src = "\
msg = \"hello, \" + name + \"!\"
path = \"/usr/\" + \"local\"
\"integrity\": \"sha512-Tm9wZS1ub3QtYS1rZXkgYnV0IGEgaGFzaA==\"
";
        assert!(values(src).is_empty(), "found: {:?}", values(src));
    }

    #[test]
    fn spans_point_at_the_value_not_the_assignment() {
        let src = "SECRET_TOKEN = \"abc123XYZ789qrs\"";
        let found = scan(src);
        assert_eq!(&src[found[0].start..found[0].end], "abc123XYZ789qrs");
    }
}
