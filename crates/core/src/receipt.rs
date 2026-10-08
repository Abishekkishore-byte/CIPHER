//! CIPHER Receipts (blueprint §24): the audit trail made tamper-evident.
//!
//! Each receipt commits to its event *and* to the receipt before it:
//!
//! ```text
//! hash_n = SHA-256( "cipher-receipt-v1" ‖ n ‖ hash_{n-1} ‖ canonical_json(record_n) )
//! ```
//!
//! so changing, removing, inserting or reordering any record breaks every hash after it, and
//! [`verify`] names the first receipt that no longer checks out. The chain inherits the audit
//! trail's central property for free: an [`crate::audit::Event`] has no field that can hold a
//! raw value, so neither can a receipt.
//!
//! What a hash chain proves, and what it does not: it proves the trail was not edited *after*
//! the fact by someone who could not also recompute every later hash. Whoever holds the whole
//! file can rewrite it end to end. Anchoring the head hash somewhere the writer does not
//! control (a signed release, a ticket, a remote log) is what turns tamper-evident into
//! tamper-proof; [`head`] is the value to anchor.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::audit::Record;
use crate::intent_lock::hex;

const DOMAIN: &[u8] = b"cipher-receipt-v1";

/// The hash every chain starts from.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: u64,
    pub record: Record,
    pub prev: String,
    pub hash: String,
}

fn link(seq: u64, prev: &str, record: &Record) -> String {
    let mut h = Sha256::new();
    h.update(DOMAIN);
    h.update(seq.to_be_bytes());
    h.update(prev.as_bytes());
    h.update(serde_json::to_vec(record).unwrap_or_default());
    hex(&h.finalize())
}

/// Chain a trail into receipts.
pub fn issue(records: &[Record]) -> Vec<Receipt> {
    let mut prev = GENESIS.to_string();
    records
        .iter()
        .enumerate()
        .map(|(i, record)| {
            let seq = i as u64 + 1;
            let hash = link(seq, &prev, record);
            let receipt = Receipt { seq, record: record.clone(), prev: prev.clone(), hash: hash.clone() };
            prev = hash;
            receipt
        })
        .collect()
}

/// The hash of the last receipt — the one value that commits to the whole trail.
pub fn head(receipts: &[Receipt]) -> &str {
    receipts.last().map(|r| r.hash.as_str()).unwrap_or(GENESIS)
}

/// Where a chain stopped checking out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Broken {
    /// The 1-based position in the file of the first receipt that fails.
    pub at: u64,
    pub reason: &'static str,
}

/// Re-derive every hash and check every link. `Ok` means no record was altered, dropped,
/// inserted or reordered since the chain was issued.
pub fn verify(receipts: &[Receipt]) -> Result<(), Broken> {
    let mut prev = GENESIS.to_string();
    for (i, r) in receipts.iter().enumerate() {
        let at = i as u64 + 1;
        if r.seq != at {
            return Err(Broken { at, reason: "sequence number out of place" });
        }
        if r.prev != prev {
            return Err(Broken { at, reason: "does not follow the receipt before it" });
        }
        if link(r.seq, &r.prev, &r.record) != r.hash {
            return Err(Broken { at, reason: "contents do not match the hash" });
        }
        prev = r.hash.clone();
    }
    Ok(())
}

/// One receipt per line.
pub fn to_jsonl(receipts: &[Receipt]) -> String {
    receipts.iter().filter_map(|r| serde_json::to_string(r).ok()).collect::<Vec<_>>().join("\n")
}

/// Parse [`to_jsonl`] output. A line that does not parse is itself evidence of tampering, so it
/// is reported as a break rather than skipped.
pub fn from_jsonl(text: &str) -> Result<Vec<Receipt>, Broken> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .enumerate()
        .map(|(i, l)| serde_json::from_str(l).map_err(|_| Broken { at: i as u64 + 1, reason: "not a receipt" }))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Audit, Event};
    use crate::context_ir::{EntityKind, EntityRef};

    fn trail() -> Vec<Record> {
        let mut a = Audit::new();
        let account = EntityRef("ACCOUNT_01".into());
        a.record(Event::VaultStored { reference: account.clone(), kind: EntityKind::BankAccount });
        a.record(Event::Minimized { reference: EntityRef("ADDRESS_01".into()) });
        a.record(Event::Rehydrated { reference: account, target: "tool:payments".into() });
        a.records().to_vec()
    }

    #[test]
    fn an_untouched_chain_verifies_and_round_trips() {
        let receipts = issue(&trail());
        assert!(verify(&receipts).is_ok());
        let back = from_jsonl(&to_jsonl(&receipts)).unwrap();
        assert_eq!(back, receipts);
        assert!(verify(&back).is_ok());
        assert_eq!(head(&back), receipts[2].hash);
    }

    #[test]
    fn editing_a_record_is_caught_at_that_record() {
        let mut receipts = issue(&trail());
        receipts[1].record.event = Event::Minimized { reference: EntityRef("PHONE_01".into()) };
        assert_eq!(verify(&receipts).unwrap_err().at, 2);
    }

    #[test]
    fn dropping_or_reordering_a_record_is_caught() {
        let mut dropped = issue(&trail());
        dropped.remove(1);
        assert!(verify(&dropped).is_err());

        let mut swapped = issue(&trail());
        swapped.swap(0, 1);
        assert_eq!(verify(&swapped).unwrap_err().at, 1);
    }

    #[test]
    fn rehashing_one_record_still_breaks_the_next() {
        let mut receipts = issue(&trail());
        receipts[0].record.event = Event::Minimized { reference: EntityRef("PHONE_01".into()) };
        receipts[0].hash = link(1, GENESIS, &receipts[0].record);
        assert_eq!(verify(&receipts).unwrap_err().at, 2, "the forger must rewrite every later hash");
    }

    #[test]
    fn a_garbled_line_is_a_break_not_a_skip() {
        let text = to_jsonl(&issue(&trail())).replacen("{", "{oops", 1);
        assert_eq!(from_jsonl(&text).unwrap_err().at, 1);
    }
}
