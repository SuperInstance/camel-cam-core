# Changelog

All notable changes to this project will be documented in this file.

## 0.1.3 — 2027-01-01

### Fixed

- Honesty: the README claimed `no_std core + CLI`. The library uses the Rust
  standard library, the CLI bins use `std`, and `Cargo.toml` has no
  `[features]`. The README now states that this is a std host crate.
  `no_std` is left as `camel-exact`'s future carve-out. This patch does not
  implement `no_std`.

### Changed

- README and RESULTS rewritten for a crates.io reader. No `src/` change and
  no `tests/` change. Verdicts, violation codes, the golden digest, and the
  0.1.2 non-simple-stock fix are unchanged.

## 0.1.2 — 2026-12-30

### Fixed

Convex containment fast-path was unsound for non-simple stock polygons: consistent turn signs do not imply half-plane containment when the outline self-intersects. The fast path now requires polygon simplicity. Found by differential fuzzing against an independent oracle (100 disagreements / 50,000 pairs); all 5 repros now verdict-correct.
