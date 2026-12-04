//! The disguises a protected value can wear on its way out.
//!
//! A value the vault holds is recognised in the clear by an exact match. Text that carries it
//! out on purpose — an injected instruction, a tool that "helpfully" encodes its output — does
//! not have to use the clear form: it can percent-encode it, hex it, base64 it alone or inside a
//! larger blob (`Authorization: Basic base64(user:pass)`), or break it up with characters that
//! render as nothing (zero-width spaces, soft hyphens) or look the same (full-width letters).
//!
//! This module turns those back into something an exact match can see. It is used twice: by
//! output protection, which replaces a disguised copy of a known value with its reference, and
//! by the final check before a request leaves ([`crate::model::ModelRequest::assert_clean`]),
//! which refuses the request if one is still there. It is not a decoder of everything: a value
//! that has been encrypted, compressed or rewritten word by word is out of its reach, and the
//! documentation says so rather than this code pretending otherwise.

/// Characters that render as nothing and are used to split a value so a match fails.
fn invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}' | '\u{180E}' | '\u{034F}')
}

/// Full-width ASCII (`ｓｋ－ｌｉｖｅ`) folded to ASCII; everything else unchanged.
fn fold(c: char) -> char {
    match c {
        '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
        '\u{3000}' => ' ',
        other => other,
    }
}

/// `text` as it reads to a person: invisible characters removed, full-width folded. Returned
/// with, for each byte of the result, the byte range in `text` it came from, so a match in the
/// visible text maps back to a span of the original.
pub fn visible(text: &str) -> (String, Vec<(usize, usize)>) {
    let mut out = String::with_capacity(text.len());
    let mut map = Vec::with_capacity(text.len());
    for (at, c) in text.char_indices() {
        if invisible(c) {
            continue;
        }
        let f = fold(c);
        let start = out.len();
        out.push(f);
        for _ in start..out.len() {
            map.push((at, at + c.len_utf8()));
        }
    }
    (out, map)
}

/// The spans of `text` that read as `value` once invisible characters are removed and full-width
/// letters folded — including the plain occurrences.
pub fn find_disguised(text: &str, value: &str) -> Vec<(usize, usize)> {
    if value.is_empty() {
        return Vec::new();
    }
    let (shown, map) = visible(text);
    let mut spans = Vec::new();
    let mut from = 0;
    while let Some(at) = shown[from..].find(value) {
        let start = from + at;
        let end = start + value.len();
        spans.push((map[start].0, map[end - 1].1));
        from = end;
    }
    spans
}

/// The forms of `value` that are the same characters in another spelling: JSON-escaped,
/// percent-encoded, hex. Only forms that differ from `value` itself, and the base64 forms are
/// handled separately by [`base64_runs_containing`] because base64 depends on alignment.
pub fn spellings(value: &str) -> Vec<String> {
    let mut out = Vec::new();
    let json = serde_json::to_string(value).unwrap_or_default();
    let json = json.trim_matches('"').to_string();
    if json != value {
        out.push(json);
    }
    let pct = percent(value);
    if pct != value {
        out.push(pct.clone());
        out.push(pct.to_ascii_lowercase());
    }
    let hex: String = value.bytes().map(|b| format!("{b:02x}")).collect();
    out.push(hex.to_ascii_uppercase());
    out.push(hex);
    out.dedup();
    out
}

fn percent(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decode standard or URL-safe base64, padded or not; `None` if it is not base64 at all.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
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
    Some(out)
}

/// The base64 runs in `text` (at least 12 characters) whose decoded bytes contain `value`.
/// Decoding the run, rather than encoding the value, finds a value encoded together with other
/// text, whatever its alignment.
pub fn base64_runs_containing(text: &str, value: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    // `=` is padding: it only ever ends a run (so `data=c2st…` is the name, then the run).
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    let mut i = 0;
    while i < bytes.len() {
        if !is_b64(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_b64(bytes[i]) {
            i += 1;
        }
        while i < bytes.len() && bytes[i] == b'=' {
            i += 1;
        }
        let run = &text[start..i];
        if run.len() >= 12 {
            // A run may start mid-way through an encoded block; try the alignments that matter.
            for skip in 0..4.min(run.len()) {
                if let Some(decoded) = decode_base64(&run[skip..]) {
                    if contains_bytes(&decoded, value.as_bytes()) {
                        spans.push((start, i));
                        break;
                    }
                }
            }
        }
    }
    spans
}

/// The percent-encoded tokens in `text` (any run without whitespace or quotes that holds a `%XX`)
/// whose decoded bytes contain `value`. Decoding, rather than encoding the value, finds a value
/// however much of it was encoded, including characters that never need it (`sk%2Dlive…`).
pub fn percent_runs_containing(text: &str, value: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let bytes = text.as_bytes();
    let boundary = |b: u8| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'<' | b'>' | b'`');
    let mut i = 0;
    while i < bytes.len() {
        if boundary(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && !boundary(bytes[i]) {
            i += 1;
        }
        let token = &bytes[start..i];
        if !token.contains(&b'%') {
            continue;
        }
        let mut decoded = Vec::with_capacity(token.len());
        let mut k = 0;
        while k < token.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            if token[k] == b'%' && k + 2 < token.len() {
                if let (Some(h), Some(l)) = (hex(token[k + 1]), hex(token[k + 2])) {
                    decoded.push((h * 16 + l) as u8);
                    k += 3;
                    continue;
                }
            }
            decoded.push(token[k]);
            k += 1;
        }
        if contains_bytes(&decoded, value.as_bytes()) {
            spans.push((start, i));
        }
    }
    spans
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Whether `text` carries `value` in the clear or in any disguise this module knows.
pub fn carries(text: &str, value: &str) -> bool {
    if text.contains(value) || !find_disguised(text, value).is_empty() {
        return true;
    }
    if spellings(value).iter().any(|s| text.contains(s.as_str())) {
        return true;
    }
    !base64_runs_containing(text, value).is_empty() || !percent_runs_containing(text, value).is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "sk-live-4f8a2bd91c7e5506";

    fn b64(bytes: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    #[test]
    fn a_value_split_by_invisible_characters_is_found_and_mapped_back() {
        let text = "key: sk-li\u{200B}ve-4f8a2bd9\u{00AD}1c7e5506 end";
        let spans = find_disguised(text, KEY);
        assert_eq!(spans.len(), 1);
        let (s, e) = spans[0];
        assert!(text[s..e].starts_with("sk-li") && text[s..e].ends_with("5506"));
        assert!(carries("ｓｋ－ｌｉｖｅ－４ｆ８ａ２ｂｄ９１ｃ７ｅ５５０６", KEY), "full-width letters");
    }

    #[test]
    fn encoded_copies_are_found() {
        assert!(carries(&format!("data={}", b64(KEY.as_bytes())), KEY), "base64 alone");
        let basic = b64(format!("deploy:{KEY}").as_bytes());
        assert!(carries(&format!("Authorization: Basic {basic}"), KEY), "base64 inside a larger blob");
        let hex: String = KEY.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(carries(&hex, KEY));
        assert!(carries(&percent("p@ss word/12"), "p@ss word/12"));
        assert!(carries("https://x.example/?k=sk%2Dlive%2D4f8a2bd91c7e5506&x=1", KEY), "over-encoded");
        assert!(carries(r#"{"v":"a\"quoted\\value"}"#, "a\"quoted\\value"), "JSON-escaped");
    }

    #[test]
    fn ordinary_text_is_not_mistaken_for_a_disguise() {
        assert!(!carries("TIMEOUT = 30\nDEBUG = True\nhttps://example.com/docs", KEY));
        assert!(!carries("aGVsbG8gd29ybGQgdGhpcyBpcyBmaW5l", KEY), "base64 of something else");
    }
}
