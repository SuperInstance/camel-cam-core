#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]
#![deny(missing_docs)]

//! `camel-cam-core`: the `camel/cam-pair@0` exact 2.5D CAM pair schema, verifier,
//! canonical encoding, and pure-Rust SHA-256 digest.
//!
//! The crate uses the Rust standard library and depends only on `camel-exact`.
//! No floating-point type appears in any decision path. The normative grammar is
//! AGENT-PROMPTS.md section 4.1 (restated in `camel/SPEC.md`); if the two ever
//! disagree, section 4.1 wins.

pub mod canon;
pub mod digest;
pub mod schema;
pub mod verify;

pub use canon::{canonical_bytes, pair_digest, parse};
pub use schema::{
    Certificate, Limits, Move, MoveKind, Pair, ParsedPair, Trigger, Verdict, Violation,
    ViolationCode, RAT_LIMIT, SCHEMA,
};
pub use verify::{verify, verify_text};
