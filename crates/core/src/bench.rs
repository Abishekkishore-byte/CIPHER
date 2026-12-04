//! Measuring the secret detector against a labeled corpus.
//!
//! The corpus (`benchdata/secrets.json`) lists, for each snippet, exactly which values a
//! correct detector must protect — and, just as importantly, snippets where nothing is secret.
//! [`run`] scores [`crate::secrets::scan`] against it and reports every miss and every false
//! alarm by case id, so a number is always traceable to the cases behind it.
//!
//! Two limits on what these numbers mean, stated where the numbers are produced:
//!
//! * **The corpus was written by the same hands as the detector.** That biases it toward
//!   shapes the detector already knows. The `hard` category exists to push back — encoded,
//!   split and shapeless secrets that pattern matching is not expected to catch — and those
//!   cases stay in the score as misses rather than being quietly left out.
//! * **It is small.** Precision and recall over ~60 cases are a regression guard and a map of
//!   known gaps, not a claim about how the detector performs on code in general.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// The corpus the detector was tuned against.
pub const CORPUS: &str = include_str!("../benchdata/secrets.json");

/// Cases written after tuning and scored without tuning against them. Their score is the
/// honest estimate of how the detector generalizes; `CORPUS` alone would flatter it.
pub const HOLDOUT: &str = include_str!("../benchdata/holdout.json");

#[derive(Clone, Debug, Deserialize)]
pub struct Case {
    pub id: String,
    pub category: String,
    pub text: String,
    pub secrets: Vec<String>,
}

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

/// Parse a corpus, removing the `§` breaks that keep synthetic tokens from matching
/// repository secret scanners.
pub fn load(json: &str) -> Result<Vec<Case>, String> {
    let file: File = serde_json::from_str(json).map_err(|e| e.to_string())?;
    Ok(file
        .cases
        .into_iter()
        .map(|mut c| {
            c.text = c.text.replace('§', "");
            c.secrets = c.secrets.into_iter().map(|s| s.replace('§', "")).collect();
            c
        })
        .collect())
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Score {
    pub cases: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
}

impl Score {
    /// Of what was flagged, how much was really secret. `None` when nothing was flagged.
    pub fn precision(&self) -> Option<f64> {
        let flagged = self.true_positives + self.false_positives;
        (flagged > 0).then(|| self.true_positives as f64 / flagged as f64)
    }

    /// Of what was really secret, how much was flagged. `None` when nothing was secret.
    pub fn recall(&self) -> Option<f64> {
        let real = self.true_positives + self.false_negatives;
        (real > 0).then(|| self.true_positives as f64 / real as f64)
    }

    /// The harmonic mean of precision and recall. `None` when either is undefined.
    pub fn f1(&self) -> Option<f64> {
        let (p, r) = (self.precision()?, self.recall()?);
        Some(if p + r == 0.0 { 0.0 } else { 2.0 * p * r / (p + r) })
    }

    fn add(&mut self, other: &Score) {
        self.cases += other.cases;
        self.true_positives += other.true_positives;
        self.false_positives += other.false_positives;
        self.false_negatives += other.false_negatives;
    }
}

/// A secret the detector did not protect.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Miss {
    pub case: String,
    pub category: String,
    /// Length only — even synthetic values are not echoed into reports.
    pub length: usize,
}

/// Something the detector flagged that is not secret.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct FalseAlarm {
    pub case: String,
    pub category: String,
    pub evidence: String,
    pub length: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// Per category, in corpus order of first appearance.
    pub categories: Vec<(String, Score)>,
    pub total: Score,
    pub misses: Vec<Miss>,
    pub false_alarms: Vec<FalseAlarm>,
    /// Bytes scanned per second, over repeated passes of the whole corpus.
    pub bytes_per_sec: f64,
    pub corpus_bytes: usize,
}

/// Two spans refer to the same secret when one contains the other: a detector that protects
/// `postgres://user:PASS@host` whole, or only `PASS`, has protected the password either way.
fn same_secret(found: &str, expected: &str) -> bool {
    found == expected || found.contains(expected) || expected.contains(found)
}

pub fn run(cases: &[Case]) -> Report {
    let mut categories: Vec<(String, Score)> = Vec::new();
    let mut misses = Vec::new();
    let mut false_alarms = Vec::new();

    for case in cases {
        let found = crate::secrets::scan(&case.text);
        let mut score = Score { cases: 1, ..Score::default() };

        for expected in &case.secrets {
            if found.iter().any(|f| same_secret(&f.value, expected)) {
                score.true_positives += 1;
            } else {
                score.false_negatives += 1;
                misses.push(Miss {
                    case: case.id.clone(),
                    category: case.category.clone(),
                    length: expected.len(),
                });
            }
        }
        for f in &found {
            if !case.secrets.iter().any(|e| same_secret(&f.value, e)) {
                score.false_positives += 1;
                false_alarms.push(FalseAlarm {
                    case: case.id.clone(),
                    category: case.category.clone(),
                    evidence: f.evidence.to_string(),
                    length: f.value.len(),
                });
            }
        }

        match categories.iter_mut().find(|(c, _)| c == &case.category) {
            Some((_, s)) => s.add(&score),
            None => categories.push((case.category.clone(), score)),
        }
    }

    let mut total = Score::default();
    for (_, s) in &categories {
        total.add(s);
    }

    // Throughput: whole-corpus passes until at least 200ms has elapsed.
    let joined: String = cases.iter().map(|c| c.text.as_str()).collect::<Vec<_>>().join("\n");
    let started = Instant::now();
    let mut passes = 0u32;
    while started.elapsed() < Duration::from_millis(200) || passes < 3 {
        std::hint::black_box(crate::secrets::scan(std::hint::black_box(&joined)));
        passes += 1;
    }
    let secs = started.elapsed().as_secs_f64();

    Report {
        categories,
        total,
        misses,
        false_alarms,
        bytes_per_sec: (joined.len() as f64 * f64::from(passes)) / secs,
        corpus_bytes: joined.len(),
    }
}

/// A plain-text table, for `cipher bench` and for pasting into a review.
pub fn render(report: &Report) -> String {
    let pct = |v: Option<f64>| v.map(|x| format!("{:5.1}%", x * 100.0)).unwrap_or("    —".into());
    let mut out = String::new();
    out.push_str(&format!(
        "{:<17} {:>5} {:>4} {:>4} {:>4} {:>9} {:>7} {:>7}\n",
        "category", "cases", "TP", "FP", "FN", "precision", "recall", "F1"
    ));
    let row = |name: &str, s: &Score| {
        // A category with nothing secret in it has no meaningful precision: "0 of 1 flagged"
        // printed as 0% says less than the FP column beside it.
        let precision =
            if s.true_positives + s.false_negatives == 0 { None } else { s.precision() };
        let f1 = precision.and(s.f1());
        format!(
            "{:<17} {:>5} {:>4} {:>4} {:>4} {:>9} {:>7} {:>7}\n",
            name,
            s.cases,
            s.true_positives,
            s.false_positives,
            s.false_negatives,
            pct(precision),
            pct(s.recall()),
            pct(f1)
        )
    };
    for (name, s) in &report.categories {
        out.push_str(&row(name, s));
    }
    out.push_str(&row("TOTAL", &report.total));

    if !report.misses.is_empty() {
        out.push_str("\nmissed (secret not protected):\n");
        for m in &report.misses {
            out.push_str(&format!("  {:<22} {:<11} {} chars\n", m.case, m.category, m.length));
        }
    }
    if !report.false_alarms.is_empty() {
        out.push_str("\nfalse alarms (protected, but not secret):\n");
        for f in &report.false_alarms {
            out.push_str(&format!(
                "  {:<22} {:<11} {} chars, by {}\n",
                f.case, f.category, f.length, f.evidence
            ));
        }
    }
    out.push_str(&format!(
        "\nthroughput  {:.1} MB/s over a {} byte corpus{}\n",
        report.bytes_per_sec / 1_000_000.0,
        report.corpus_bytes,
        if cfg!(debug_assertions) { " (debug build — release is much faster)" } else { "" }
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_corpus_loads_and_its_scanner_breaks_are_removed() {
        let cases = load(CORPUS).unwrap();
        assert!(cases.len() >= 50, "{} cases", cases.len());
        assert!(cases.iter().all(|c| !c.text.contains('§') && c.secrets.iter().all(|s| !s.contains('§'))));
        for c in &cases {
            for s in &c.secrets {
                assert!(c.text.contains(s.as_str()), "{}: labeled secret is not in its own text", c.id);
            }
        }
        let ids: std::collections::HashSet<_> = cases.iter().map(|c| &c.id).collect();
        assert_eq!(ids.len(), cases.len(), "case ids must be unique");
    }

    #[test]
    fn overlap_counts_as_the_same_secret() {
        assert!(same_secret("user:PASS", "PASS"));
        assert!(same_secret("PASS", "user:PASS"));
        assert!(!same_secret("PASS", "OTHER"));
    }

    #[test]
    fn a_report_never_echoes_a_value() {
        let report = run(&load(CORPUS).unwrap());
        let text = render(&report);
        assert!(!text.contains("h7Qm2xVr9t"), "a synthetic secret appeared in the report");
    }
}
