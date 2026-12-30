//! `canon-dump <file.pair>` — parse a pair file and print its canonical bytes
//! (lines 1-10, LF-terminated, without the digest line). Debug/tooling aid for
//! canonical re-encoding checks.

use camel_cam_core::{canon::canonical_bytes, parse};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        eprintln!("usage: canon-dump <file.pair>");
        std::process::exit(2);
    }
    let text = std::fs::read_to_string(&args[0]).expect("file readable");
    match parse(&text) {
        Ok(parsed) => {
            let bytes = canonical_bytes(&parsed.pair, &parsed.limits);
            std::io::Write::write_all(&mut std::io::stdout(), &bytes).expect("stdout write");
        }
        Err(violations) => {
            for v in &violations {
                eprintln!("[{}] {}", v.code.keyword(), v.detail);
            }
            std::process::exit(1);
        }
    }
}
