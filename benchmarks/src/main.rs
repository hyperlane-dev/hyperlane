//! The command line entry point of the hyperlane benchmarks runner.

use hyperlane_benchmarks::BenchmarkRunner;

use std::{env, process::exit};

/// Parses the command line and runs the requested benchmark operation.
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    match BenchmarkRunner::run(&args) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("error: {error}");
            exit(1);
        }
    }
}
