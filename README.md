# camel-cam-core

The `camel/cam-pair@0` schema: strict parser, canonical encoding, pure-Rust SHA-256, and an
**exact 2.5D CAM pair verifier** — given a (toolpath, polygon) pair it answers
`Accepted(Certificate)` or `Reject(Vec<Violation>)` with pinned check order and 15 violation codes.

```text
cargo run --bin camel-verify -- path/to/pair.cam    # exit 0 accept, 1 reject, 2 usage/schema
```

- Canonical encoding + digest: same semantic pair => byte-identical encoding, digest matches
  Python `hashlib` on all 101 accepted fixtures [measured, cam-03].
- Verifier median 43.5 us / p99 69.5 us per 100-move pair (release, host) [measured].
- 0 false accepts / 0 false rejects / 0 code mismatches across 223 fixtures [measured].
- Depends only on `camel-exact` (zero external deps). `no_std` core + CLI. `forbid(unsafe_code)`.

## Honest status

D1 MVP of the Camel research line (see the repository's research notes when they land — schema
normative source is `camel/cam-pair@0`, SPEC.md). No live CAM engine integration; this verifies
pairs, it does not generate toolpaths. G-code/CL importer: not in scope (prompt P4+).

## Scope

The `camel/cam-pair@0` schema and verifier are published as a citable, consumable interface:
a pair either verifies against a content digest or fails with named, ordered codes. This crate
verifies pairs; it does not generate toolpaths. G-code/CL import is out of scope.

## License

MIT OR Apache-2.0.
