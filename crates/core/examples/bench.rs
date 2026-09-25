//! Score the secret detector: `cargo run --release --example bench`.
use cipher_core::bench::{load, render, run, CORPUS, HOLDOUT};

fn main() {
    println!("== tuning corpus (the detector was fitted to these) ==");
    print!("{}", render(&run(&load(CORPUS).expect("corpus"))));
    println!("
== held-out (scored without tuning against them) ==");
    print!("{}", render(&run(&load(HOLDOUT).expect("holdout"))));
}
