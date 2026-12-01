//! The detector's measured quality, pinned so it cannot quietly regress.
//!
//! The floors are the values measured when they were last set (2026-10-20), not targets. Raising
//! one is fine after an improvement; lowering one needs a reason in the commit that does it.
//! The held-out floors guard against regression only — the held-out cases must not be used to
//! tune the detector, or they stop measuring anything.

use cipher_core::bench::{load, render, run, CORPUS, HOLDOUT};

#[test]
fn the_tuning_corpus_holds_its_measured_recall_with_no_false_alarms() {
    let report = run(&load(CORPUS).unwrap());
    let recall = report.total.recall().unwrap();
    assert!(recall >= 0.96, "recall fell to {recall:.3}\n{}", render(&report));
    let negatives = report
        .categories
        .iter()
        .find(|(c, _)| c == "negative")
        .map(|(_, s)| s.false_positives)
        .unwrap();
    assert_eq!(negatives, 0, "a negative case was flagged\n{}", render(&report));
}

#[test]
fn every_non_hard_category_is_fully_recalled() {
    let report = run(&load(CORPUS).unwrap());
    for (category, score) in &report.categories {
        if category == "hard" || category == "negative" {
            continue;
        }
        assert_eq!(score.false_negatives, 0, "{category} regressed\n{}", render(&report));
    }
}

#[test]
fn the_held_out_set_does_not_regress() {
    let report = run(&load(HOLDOUT).unwrap());
    let recall = report.total.recall().unwrap();
    // The cases left in the held-out set were all caught before the 2026-12-01 rules (the
    // ones it caught being missed moved to the tuning corpus), so nothing here may be missed.
    // This is a regression guard, not a recall estimate: the last blind figure is 77.4%.
    assert!(recall >= 1.0, "held-out recall fell to {recall:.3}\n{}", render(&report));
    assert_eq!(
        report.total.false_positives,
        0,
        "a held-out negative was flagged\n{}",
        render(&report)
    );
}

#[test]
fn the_hard_cases_are_reported_as_misses_not_dropped() {
    // If a change starts catching one of these, great — move it to a category it is now fully
    // recalled in, and update this count and the docs. What must not happen is the category
    // vanishing from the score.
    let report = run(&load(CORPUS).unwrap());
    let hard = report.categories.iter().find(|(c, _)| c == "hard").expect("hard category");
    assert_eq!(hard.1.cases, 2);
}
