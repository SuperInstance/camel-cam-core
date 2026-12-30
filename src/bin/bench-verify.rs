//! `bench-verify <file.pair>` — latency measurement of `verify_text` on a valid
//! pair (pre-registered T3: 100-move pair, release build, >=100 warm-up,
//! >=1000 timed iterations; median <= 50 us, p99 <= 100 us).
//!
//! Usage: bench-verify [--warmup N] [--iters N] <file.pair>

use std::time::{Duration, Instant};

use camel_cam_core::verify_text;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut warmup = 100usize;
    let mut iters = 1000usize;
    let mut path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--warmup" => {
                warmup = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(100);
                i += 2;
            }
            "--iters" => {
                iters = args.get(i + 1).and_then(|s| s.parse().ok()).unwrap_or(1000);
                i += 2;
            }
            other => {
                path = Some(other.to_string());
                i += 1;
            }
        }
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("usage: bench-verify [--warmup N] [--iters N] <file.pair>");
            std::process::exit(2);
        }
    };
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    // Fail fast if the fixture is not a valid pair.
    match verify_text(&text) {
        camel_cam_core::Verdict::Accept(_) => {}
        camel_cam_core::Verdict::Reject(vs) => {
            eprintln!(
                "fixture rejected: {}",
                vs.iter()
                    .map(|v| v.code.keyword())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            std::process::exit(1);
        }
    }
    for _ in 0..warmup {
        std::hint::black_box(verify_text(&text));
    }
    let mut times: Vec<Duration> = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        std::hint::black_box(verify_text(&text));
        times.push(t0.elapsed());
    }
    let mut ns: Vec<u64> = times.iter().map(|d| d.as_nanos() as u64).collect();
    ns.sort_unstable();
    let median = ns[ns.len() / 2];
    let p99 = ns[(ns.len() - 1) * 99 / 100];
    // Integer-only reporting (the crate bans float types in src/); sub-microsecond
    // resolution is kept in the nanosecond fields.
    println!(
        "verify_text median_ns={} p99_ns={} median_us={} p99_us={} iterations={} warmup={} file={}",
        median,
        p99,
        median / 1000,
        p99 / 1000,
        iters,
        warmup,
        path
    );
}
