# RESULTS — camel-cam-core 0.1.3

Honesty patch. The README no longer claims `no_std core + CLI`. This crate is a std host crate. No `src/` change and no `tests/` change. Verdicts, the 15 violation codes, and the golden digest are unchanged.

Evidence labels: `[measured]` observed on this machine; `[design]` a choice, not an observation; `[inferred]` a reading of sources.

PRE-REGISTRATION sha256: `5a05ff576c7180b0011ed2c181a8ae83cf58069b8a3c2822b9a584387845bb72`.

## What this version corrects

Published 0.1.2 README sentence, still live on crates.io at the start of this patch `[measured]`:

> Depends only on `camel-exact` (zero external deps). `no_std` core + CLI. `forbid(unsafe_code)`.

Truth, from the sources `[measured]` by reading:

- `src/lib.rs` states that the crate uses the Rust standard library.
- `Cargo.toml` has no `[features]`.
- CLI bins `camel-verify`, `bench-verify`, and `canon-dump` use `std`.
- There is no `#![no_std]`.

The 0.1.3 README states that this is a std host crate. A `no_std` carve-out, if built later, belongs to `camel-exact`. This patch does not implement `no_std`.

## Tests `[measured]`

| gate | result |
|---|---|
| `cargo test --locked` stable rustc 1.99.1 | 38/38 (4 digest unit + 3 gen_valid + 6 golden + 3 nonsimple_stock + 22 tamper); 0 doctests |
| `cargo +1.70.0 test --locked` | 38/38; 0 doctests |
| `cargo +1.101.0 clippy --all-targets -- -D warnings` | clean |
| `cargo fmt --check` | clean |
| README example compiled as a standalone crate test | 1/1 |

`src/` and `tests/` hashes match the 0.1.2 sources copied into this worktree.

Golden digest remains `1bfe285084ddea5e1e03a8bcb095f28ffa9d8dcb67f6699376397e066aae0058` (golden tests 6/6).

MSRV cargo 1.70 cannot read lockfile version 4. The v4 lock was moved aside, a v3 lock was generated, tests ran `--locked`, and the v4 lock was restored.

## D1. 223-fixture gate `[measured]`

Release `camel-verify` scored the existing P1 manifest. Fixtures were not regenerated.

| metric | historical P1 | this run |
|---|---|---|
| checked | 223 | 223/223 |
| false accepts | 0 | 0/223 |
| false rejects | 0 | 0/223 |
| code mismatches | 0 | 0/223 |
| digest mismatches | 0 | 0/223 |
| Python digest agreement | 101/101 accepted | 101/101 accepted |

`camel-verify` exit code 1 is the expected CLI status when any fixture is a reject. Verdict drift: none.

## D2. Median verify bench `[measured]`

Frozen command: `bench-verify --warmup 200 --iters 2000 fixtures/valid/v1000.pair`, release build, rustc 1.99.1.

Denominator: 2000 timed iterations after 200 warm-up.

| run | median_ns | p99_ns | median µs | p99 µs |
|---|---|---|---|---|
| P1 historical 2026-12-29 | — | — | 43.5 | 69.5 |
| this patch, first frozen run | 64713 | 265252 | 64.713 | 265.252 |
| repeat 1 | 71265 | 378235 | 71.265 | 378.235 |
| repeat 2 | 63670 | 184730 | 63.670 | 184.730 |
| repeat 3 | 70845 | 293526 | 70.845 | 293.526 |

The binary prints truncated integer microseconds (`median_us=64` on the first run). The nanosecond fields are the measured values.

Drift, disclosed, not tuned:

- median 43.5 µs → 64.713 µs on the first frozen run (denominator 2000)
- p99 69.5 µs → 265.252 µs on the first frozen run (denominator 2000)
- all four runs on this box missed the P1 thresholds median ≤ 50 µs and p99 ≤ 100 µs
- host load average at the repeat series was 7.98 / 7.58 / 4.64

The verifier, the fixture, and the warmup/iters counts were not changed to recover 43.5. The 0.1.3 patch does not touch `src/`, so this timing drift is a machine/load finding, not a code change in this patch. `[inferred]`

Held-out T3 on `heldout/valid/v0005.pair` already failed in `camel/results/REPORT.md` (frozen median 76.155 µs / p99 125.137 µs over 1000 iterations). That fail was not reopened.

## Blast radius `[measured]`

`camel-guard` 0.1.0 was re-gated against this candidate with:

```toml
[dev-dependencies]
camel-cam-core = "0.1.2"

[patch.crates-io]
camel-cam-core = { path = ".../camel-cam-core" }
```

Resolved `camel-cam-core` version in that consumer lock: 0.1.3. `cargo test`: 13/13 (2 evidence + 5 interleavings + 2 stress + 4 trigger_table).

The `camel` umbrella crate on crates.io 0.1.3 vendors the verifier. It was not rebuilt here.

## Honest limits

- Std host crate. Not `no_std`.
- Verifies pairs. Does not generate toolpaths or import G-code/CL.
- Not certified: tool radius, arcs/helices, 3D, robot IK, dynamics, material removal, post-processing.
- Local workspace still path-depends on `camel-exact` 0.1.1. crates.io max for `camel-exact` is 0.1.2. This patch does not retarget that dependency.
- `camel-exact` README still says `no_std` while its `src/lib.rs` says the crate uses std. That crate is out of scope here.
- crates.io publish is not done by this lane.
