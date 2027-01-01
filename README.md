# camel-cam-core

`camel-cam-core` checks a `camel/cam-pair@0` file. The file is one 2.5D CAM pair: stock, part outline, holes, forbidden regions, a contiguous rational toolpath, and a T-minus trigger table, plus a SHA-256 digest of the canonical prefix.

You pass the pair text. The crate answers `Accept(Certificate)` or `Reject` with named violations. Check order is pinned. There are 15 violation codes.

This is a **std host crate**. The library uses the Rust standard library. The command-line tools use `std`. `Cargo.toml` declares no `[features]` and no `no_std` build. A `no_std` carve-out, if it is built later, belongs to `camel-exact`. This crate does not offer one.

The crate depends only on `camel-exact`. It uses no floating point on any decision path, and it forbids unsafe code.

## Use

```rust
use camel_cam_core::{verify_text, Verdict};

let pair = "camel/cam-pair@0\n\
id p0001\n\
depth 10/1\n\
limits 0/1 100/1 0/1 100/1 5000/1 64\n\
stock\n\
0/1 0/1\n\
100/1 0/1\n\
100/1 100/1\n\
0/1 100/1\n\
end\n\
outline\n\
10/1 10/1\n\
90/1 10/1\n\
90/1 90/1\n\
10/1 90/1\n\
end\n\
hole\n\
40/1 40/1\n\
60/1 40/1\n\
60/1 60/1\n\
40/1 60/1\n\
end\n\
forbidden\n\
20/1 20/1\n\
35/1 20/1\n\
35/1 35/1\n\
20/1 35/1\n\
end\n\
moves 5\n\
move rapid 5/1 5/1 10/1 10/1 0/1 -\n\
move cut 10/1 10/1 90/1 10/1 10/1 1200/1\n\
move cut 90/1 10/1 90/1 90/1 10/1 1200/1\n\
move cut 90/1 90/1 10/1 90/1 10/1 1200/1\n\
move cut 10/1 90/1 10/1 10/1 10/1 1200/1\n\
triggers 1\n\
trigger 1 spindle_on -20\n\
digest 1bfe285084ddea5e1e03a8bcb095f28ffa9d8dcb67f6699376397e066aae0058\n";

match verify_text(pair) {
    Verdict::Accept(cert) => {
        assert_eq!(cert.schema, "camel/cam-pair@0");
    }
    Verdict::Reject(vs) => panic!("golden pair rejected: {vs:?}"),
}
```

The command-line tool:

```text
cargo run --bin camel-verify -- path/to/pair.pair    # exit 0 accept, 1 reject, 2 usage/schema
```

## What was measured

P1 (`camel/RESULTS-D1.md`) scored the D1 corpus of 223 fixtures: 0 false accepts / 223, 0 false rejects / 223, 0 code mismatches / 223 `[measured]`. Digest matched Python `hashlib` on 101/101 accepted fixtures `[measured]`.

On the hole-free 100-move fixture `fixtures/valid/v1000.pair`, release `verify_text`, 2000 timed iterations after 200 warm-up: median 43.5 µs, p99 69.5 µs `[measured]` on that 2026-12-29 run. This patch re-runs both gates and prints the new numbers with the same denominators. See `RESULTS.md`.

Version 0.1.2 fixed an unsound convex fast path on non-simple stock. That fix stays. This 0.1.3 patch does not change verifier code.

## Honest limits

- The crate verifies pairs. It does not generate toolpaths, and it does not import G-code or CL.
- Not certified: tool radius, arcs and helices, 3D / B-rep / NURBS, robot IK, dynamics, material removal, controller post-processing.
- Latency numbers are for one machine, a release build, and the named fixture shape. Larger rings cost more.
- The held-out 100-move fixture with holes missed the P7 50 µs / 100 µs timing thresholds. That fail is recorded in the research report and is not retuned here.
- `camel-exact` is the exact kernel this crate composes. This README does not claim that kernel is `no_std` today.

## License

MIT OR Apache-2.0. The crate ships `LICENSE-MIT` and `LICENSE-APACHE`.
