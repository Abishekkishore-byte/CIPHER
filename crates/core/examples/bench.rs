//! Score the secret detector: `cargo run --release --example bench [-- corpus.json]`.
//! With a path, score only that corpus (same format as `benchdata/*.json`).
use cipher_core::bench::{load, render, run, CORPUS, HOLDOUT};

fn main() {
    if let Some(path) = std::env::args().nth(1) {
        let text = std::fs::read_to_string(&path).expect("corpus file");
        print!("{}", render(&run(&load(&text).expect("corpus"))));
        return;
    }
    println!("== tuning corpus (the detector was fitted to these) ==");
    print!("{}", render(&run(&load(CORPUS).expect("corpus"))));
    println!("
== held-out (scored without tuning against them) ==");
    print!("{}", render(&run(&load(HOLDOUT).expect("holdout"))));
}
