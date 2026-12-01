//! Structured identifiers: Indian national and payment identifiers, and card numbers.
//!
//! A pattern alone is not enough for any of these. Twelve digits are an Aadhaar number about as
//! often as they are an order id, a timestamp or a phone number with its country code; sixteen
//! digits are as often a database key as a card. What makes them identifiable is that each one
//! carries its own proof: Aadhaar and its Virtual ID end in a Verhoeff check digit and never
//! start with 0 or 1, a card number passes the Luhn check and starts with a network's prefix, a
//! GSTIN ends in a mod-36 check character and embeds a PAN, a PAN's fourth letter says what kind
//! of holder it belongs to, and a UPI address ends in a payment provider's handle rather than a
//! domain. Every match here has to pass that proof before it is protected, which is what keeps
//! the false-positive rate low enough to run on every file.
//!
//! IFSC codes are deliberately not protected: an IFSC names a bank branch, it is published by
//! the RBI, and a model needs it to reason about a payment.

use once_cell::sync::Lazy;
use regex::Regex;

use crate::context_ir::EntityKind;
use crate::secrets::Found;

/// 12 digits as people write them: grouped 4-4-4, or run together.
static AADHAAR: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[2-9]\d{3}([ -]?)\d{4}([ -]?)\d{4}\b").unwrap());
/// A Virtual ID: 16 digits, Verhoeff-checked like Aadhaar.
static VID: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d{4}([ -]?)\d{4}([ -]?)\d{4}([ -]?)\d{4}\b").unwrap());
/// A masked Aadhaar (`XXXX XXXX 1234`). UIDAI holds masked numbers to the same storage rules.
static MASKED_AADHAAR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)[x*]{4}[ -]?[x*]{4}[ -]?\d{4}\b").unwrap());
/// Words that make a run-together 12-digit number an Aadhaar candidate.
static AADHAAR_CONTEXT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)aadh?aa?r|\buid(?:ai)?\b|\bvid\b").unwrap());
static PAN: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b").unwrap());
static GSTIN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b\d{2}[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b").unwrap());
/// 13 to 19 digits, run together or grouped by spaces or dashes.
static CARD: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b\d(?:[ -]?\d){12,18}\b").unwrap());
static UPI: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[A-Za-z0-9][A-Za-z0-9._-]{1,63}@([A-Za-z]{2,20})\b").unwrap());

/// UPI handles (the part after `@`) of the large payment apps and banks. A handle that is not
/// here is far more likely to be the start of an email domain.
const UPI_HANDLES: &[&str] = &[
    "okaxis", "okhdfcbank", "okicici", "oksbi", "ybl", "ibl", "axl", "paytm", "pthdfc", "ptsbi", "ptaxis",
    "ptyes", "upi", "apl", "yapl", "rapl", "abfspay", "axisbank", "hdfcbank", "icici", "sbi", "kotak",
    "kmbl", "pnb", "boi", "barodampay", "unionbank", "cnrb", "idfcbank", "idfcfirst", "indus", "yesbank",
    "federal", "fbl", "freecharge", "jio", "jupiteraxis", "airtel", "mobikwik", "ikwik", "slice", "timecosmos",
    "waaxis", "wahdfcbank", "wasbi", "waicici", "naviaxis", "superyes", "amazonpay", "aubank", "dbs", "hsbc",
    "sc", "citi", "rbl", "aubank", "equitas", "fino", "postbank", "airtelpaymentsbank",
];

/// Every structured identifier in `text` that passes its own check.
pub fn scan(text: &str) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    let mut claim = |kind: EntityKind, start: usize, end: usize, evidence: &'static str| {
        if out.iter().any(|f| start < f.end && f.start < end) {
            return;
        }
        out.push(Found { kind, start, end, value: text[start..end].to_string(), evidence });
    };

    for m in GSTIN.find_iter(text) {
        if gstin_valid(m.as_str()) {
            claim(EntityKind::TaxId, m.start(), m.end(), "GSTIN with a valid check character");
        }
    }
    for m in PAN.find_iter(text) {
        claim(EntityKind::TaxId, m.start(), m.end(), "PAN (holder-type letter in place)");
    }
    for m in MASKED_AADHAAR.find_iter(text) {
        claim(EntityKind::Aadhaar, m.start(), m.end(), "masked Aadhaar number");
    }
    for caps in VID.captures_iter(text) {
        let m = caps.get(0).unwrap();
        let digits = digits_of(m.as_str());
        if consistent_groups(&caps) && verhoeff_valid(&digits) && !luhn_valid(&digits) && near(text, m.start(), &AADHAAR_CONTEXT) {
            claim(EntityKind::Aadhaar, m.start(), m.end(), "Aadhaar Virtual ID with a valid Verhoeff check digit");
        }
    }
    for caps in CARD.find_iter(text) {
        let raw = caps.as_str();
        let digits = digits_of(raw);
        if (13..=19).contains(&digits.len())
            && uniform_grouping(raw)
            && card_network(&digits)
            && luhn_valid(&digits)
            && !too_regular(&digits)
        {
            claim(EntityKind::Card, caps.start(), caps.end(), "card number: known network prefix, valid Luhn check");
        }
    }
    for caps in AADHAAR.captures_iter(text) {
        let m = caps.get(0).unwrap();
        let grouped = !caps[1].is_empty();
        let digits = digits_of(m.as_str());
        // Twelve digits that are part of a longer grouped number (a card, a VID) are not one.
        let longer = |s: &str| {
            let mut c = s.chars();
            matches!(c.next(), Some(' ' | '-')) && c.next().is_some_and(|d| d.is_ascii_digit())
        };
        if longer(&text[m.end()..]) || longer(&text[..m.start()].chars().rev().collect::<String>()) {
            continue;
        }
        // Grouped 4-4-4 is how Aadhaar is printed; a run of 12 digits also needs the word
        // nearby, because 12-digit ids of other kinds pass a check digit one time in ten.
        if consistent_groups(&caps)
            && verhoeff_valid(&digits)
            && !too_regular(&digits)
            && (grouped || near(text, m.start(), &AADHAAR_CONTEXT))
        {
            claim(EntityKind::Aadhaar, m.start(), m.end(), "Aadhaar number with a valid Verhoeff check digit");
        }
    }
    for caps in UPI.captures_iter(text) {
        let m = caps.get(0).unwrap();
        let handle = caps[1].to_ascii_lowercase();
        // `name@okaxis.com` is an email at a domain, not a payment address.
        let continues = text[m.end()..].starts_with('.') && text[m.end() + 1..].starts_with(|c: char| c.is_ascii_alphanumeric());
        if UPI_HANDLES.contains(&handle.as_str()) && !continues {
            claim(EntityKind::Upi, m.start(), m.end(), "UPI address at a payment provider's handle");
        }
    }
    out.sort_by_key(|f| f.start);
    out
}

fn digits_of(s: &str) -> Vec<u8> {
    s.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect()
}

/// The same separator throughout: `2345 6789 0124` or `234567890124`, not `2345 67890124`.
fn consistent_groups(caps: &regex::Captures) -> bool {
    let seps: Vec<&str> = (1..caps.len()).filter_map(|i| caps.get(i)).map(|m| m.as_str()).collect();
    seps.windows(2).all(|w| w[0] == w[1])
}

/// A grouped card number uses one separator, in groups of 4 (or Amex's 4-6-5).
fn uniform_grouping(raw: &str) -> bool {
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    let sep = if raw.contains(' ') { ' ' } else { '-' };
    if raw.contains(' ') && raw.contains('-') {
        return false;
    }
    let groups: Vec<usize> = raw.split(sep).map(str::len).collect();
    groups == [4, 6, 5] || (groups.len() >= 3 && groups[..groups.len() - 1].iter().all(|&g| g == 4) && (1..=4).contains(groups.last().unwrap()))
}

/// `1111…`, `1234…` and similar pass checksums now and then and are never real numbers.
fn too_regular(digits: &[u8]) -> bool {
    let distinct: std::collections::HashSet<u8> = digits.iter().copied().collect();
    let ascending = digits.windows(2).all(|w| (w[0] + 1) % 10 == w[1]);
    distinct.len() < 4 || ascending
}

fn near(text: &str, at: usize, context: &Regex) -> bool {
    let mut from = at.saturating_sub(48);
    while !text.is_char_boundary(from) {
        from -= 1;
    }
    context.is_match(&text[from..at])
}

/// The issuer prefixes of the networks a card number can belong to: Visa, Mastercard, American
/// Express, Discover, Diners, JCB, RuPay, Maestro, UnionPay.
fn card_network(d: &[u8]) -> bool {
    let n = |k: usize| d.iter().take(k).fold(0u32, |acc, &x| acc * 10 + x as u32);
    let len = d.len();
    match d[0] {
        4 => matches!(len, 13 | 16 | 19),
        2 => (2221..=2720).contains(&n(4)) && len == 16,
        5 => ((51..=55).contains(&n(2)) && len == 16) || (n(2) == 50 || (56..=58).contains(&n(2))) && len >= 12,
        3 => (matches!(n(2), 34 | 37) && len == 15) || (n(2) == 35 && len >= 16) || (matches!(n(2), 36 | 38 | 39) && len >= 14) || (300..=305).contains(&n(3)),
        6 => n(4) == 6011 || n(2) == 65 || (644..=649).contains(&n(3)) || matches!(n(2), 60 | 62 | 63 | 67),
        8 => matches!(n(2), 81 | 82) && len == 16,
        _ => false,
    }
}

pub fn luhn_valid(d: &[u8]) -> bool {
    let sum: u32 = d
        .iter()
        .rev()
        .enumerate()
        .map(|(i, &x)| {
            let x = x as u32;
            if i % 2 == 1 {
                let y = x * 2;
                if y > 9 { y - 9 } else { y }
            } else {
                x
            }
        })
        .sum();
    sum % 10 == 0
}

const VERHOEFF_D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];
const VERHOEFF_P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// The Verhoeff check UIDAI uses for the last digit of an Aadhaar number and a Virtual ID.
pub fn verhoeff_valid(d: &[u8]) -> bool {
    let mut c = 0u8;
    for (i, &x) in d.iter().rev().enumerate() {
        c = VERHOEFF_D[c as usize][VERHOEFF_P[i % 8][x as usize] as usize];
    }
    c == 0
}

/// GSTIN: the 15th character is a mod-36 check over the first 14.
pub fn gstin_valid(g: &str) -> bool {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let b = g.as_bytes();
    if b.len() != 15 {
        return false;
    }
    let idx = |c: u8| CHARS.iter().position(|&x| x == c);
    let mut sum = 0usize;
    for (i, &c) in b[..14].iter().enumerate() {
        let Some(v) = idx(c) else { return false };
        let p = v * if i % 2 == 0 { 1 } else { 2 };
        sum += p / 36 + p % 36;
    }
    let check = (36 - sum % 36) % 36;
    b[14] == CHARS[check]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Append the Verhoeff check digit to `body`.
    fn with_verhoeff(body: &str) -> String {
        let d: Vec<u8> = digits_of(body);
        (0..10u8).map(|c| { let mut v = d.clone(); v.push(c); (c, v) }).find(|(_, v)| verhoeff_valid(v)).map(|(c, _)| format!("{body}{c}")).unwrap()
    }

    fn kinds(text: &str) -> Vec<(EntityKind, String)> {
        scan(text).into_iter().map(|f| (f.kind, f.value)).collect()
    }

    #[test]
    fn verhoeff_and_luhn_agree_with_published_examples() {
        assert!(verhoeff_valid(&digits_of("2363")), "Verhoeff's own worked example: 236 -> 3");
        assert!(!verhoeff_valid(&digits_of("2364")));
        assert!(luhn_valid(&digits_of("4111111111111111")), "the standard Visa test number");
        assert!(!luhn_valid(&digits_of("4111111111111112")));
    }

    #[test]
    fn an_aadhaar_number_is_found_when_its_check_digit_holds() {
        let id = with_verhoeff("49182736451");
        let grouped = format!("{} {} {}", &id[..4], &id[4..8], &id[8..]);
        assert_eq!(kinds(&format!("Customer: {grouped}.")), vec![(EntityKind::Aadhaar, grouped.clone())]);
        // The same digits with a wrong check digit are just a number.
        let wrong = format!("{} {} {}{}", &id[..4], &id[4..8], &id[8..11], (id.as_bytes()[11] - b'0' + 1) % 10);
        assert!(kinds(&format!("Customer: {wrong}.")).is_empty());
        // Run together, it needs the word nearby: 12-digit ids are common in code.
        assert!(kinds(&format!("order_id = {id}")).is_empty());
        assert_eq!(kinds(&format!("aadhaar_no = {id}")), vec![(EntityKind::Aadhaar, id)]);
        assert_eq!(kinds("Aadhaar: XXXX XXXX 4321")[0].0, EntityKind::Aadhaar, "masked numbers are covered too");
    }

    #[test]
    fn pan_and_gstin_are_found_and_a_bad_gstin_check_is_not() {
        assert_eq!(kinds("PAN: ABCPE1234F"), vec![(EntityKind::TaxId, "ABCPE1234F".into())]);
        assert!(kinds("CODE: ABCDE1234F").is_empty(), "D is not a PAN holder type");
        // 27AAPFU0939F1ZV is the GSTN's own published example.
        assert_eq!(kinds("GSTIN 27AAPFU0939F1ZV"), vec![(EntityKind::TaxId, "27AAPFU0939F1ZV".into())]);
        let found = kinds("GSTIN 27AAPFU0939F1ZW");
        assert!(found.iter().all(|(_, v)| v != "27AAPFU0939F1ZW"), "{found:?}");
    }

    #[test]
    fn card_numbers_need_a_network_prefix_and_luhn() {
        assert_eq!(kinds("card 4539 1488 0343 6467")[0].0, EntityKind::Card);
        assert_eq!(kinds("amex 3782-822463-10005")[0].0, EntityKind::Card);
        assert!(kinds("card 4539 1488 0343 6468").is_empty(), "Luhn fails");
        assert!(kinds("id 9539148803436467").is_empty(), "no network starts with 9");
        assert!(kinds("4111 1111 1111 1111").is_empty(), "too regular to be a real card");
    }

    #[test]
    fn upi_addresses_are_told_apart_from_emails() {
        assert_eq!(kinds("pay ravi.k@okaxis today"), vec![(EntityKind::Upi, "ravi.k@okaxis".into())]);
        assert_eq!(kinds("UPI: 9876543210@ybl")[0].0, EntityKind::Upi);
        assert!(kinds("mail ravi@okaxis.com").is_empty(), "that is a domain");
        assert!(kinds("mail ravi@gmail.com").is_empty());
    }

    #[test]
    fn ifsc_codes_and_ordinary_numbers_are_left_alone() {
        assert!(kinds("IFSC SBIN0001234, branch Chennai").is_empty());
        assert!(kinds("timestamp 1700000000123, port 5432, version 20260101").is_empty());
    }
}
