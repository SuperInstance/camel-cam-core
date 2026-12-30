//! `camel-verify <file.pair> [...]` — CLI over the exact 2.5D pair verifier.
//!
//! stdout: one line per file, `accept <path> <hex64 digest>` or
//! `reject <path> <CODE>[,<CODE>...]` (codes in pinned order, primary first).
//! Exit codes: 0 if all accepted, 1 if any rejected, 2 on I/O error.
//! Diagnostics go to stderr only.

use std::process::ExitCode;

use camel_cam_core::{digest::to_hex, verify::verify_text};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: camel-verify <file.pair> [...]");
        return ExitCode::from(2);
    }
    let mut all_accepted = true;
    let mut io_error = false;
    for path in &args {
        match std::fs::read_to_string(path) {
            Ok(text) => match verify_text(&text) {
                camel_cam_core::Verdict::Accept(cert) => {
                    println!("accept {} {}", path, to_hex(&cert.pair_digest));
                }
                camel_cam_core::Verdict::Reject(violations) => {
                    let codes: Vec<String> = violations
                        .iter()
                        .map(|v| v.code.keyword().to_string())
                        .collect();
                    println!("reject {} {}", path, codes.join(","));
                    for v in &violations {
                        eprintln!("  [{}] index {}: {}", v.code.keyword(), v.index, v.detail);
                    }
                    all_accepted = false;
                }
            },
            Err(e) => {
                eprintln!("error: cannot read {}: {}", path, e);
                io_error = true;
            }
        }
    }
    if io_error {
        ExitCode::from(2)
    } else if all_accepted {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
