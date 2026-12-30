//! Schema types for the `camel/cam-pair@0` canonical format.
//!
//! The normative grammar lives in `camel/AGENT-PROMPTS.md` section 4.1 and is
//! restated in `camel/SPEC.md`. All arithmetic is checked i128 rational
//! arithmetic via [`camel_exact::Rat`]; no floating point appears anywhere.

use camel_exact::{Pt2, Rat};

/// The schema version line, shared with the canonical file format.
pub const SCHEMA: &str = "camel/cam-pair@0";

/// Magnitude bound for every canonical rational in a pair file:
/// `RAT_LIMIT = 2^31 = 2147483648`. A rational with `|num| > RAT_LIMIT` or
/// `den > RAT_LIMIT` is [`ViolationCode::ArithmeticOverflow`] (fail-closed).
pub const RAT_LIMIT: i128 = 1_i128 << 31;

/// Kind of a toolpath move.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MoveKind {
    /// Positioning move; carries no feed.
    Rapid,
    /// Cutting move; carries a positive feed within `limits.max_feed`.
    Cut,
}

impl MoveKind {
    /// Canonical keyword.
    pub const fn keyword(&self) -> &'static str {
        match self {
            MoveKind::Rapid => "rapid",
            MoveKind::Cut => "cut",
        }
    }
}

/// One toolpath move: `move <rapid|cut> <fx> <fy> <tx> <ty> <layer_z> <feed|->`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Move {
    /// Move kind.
    pub kind: MoveKind,
    /// Start point (exact).
    pub from: Pt2,
    /// End point (exact).
    pub to: Pt2,
    /// Feed in mm/min for cuts; `None` for rapids.
    pub feed_mm_per_min: Option<Rat>,
    /// Layer height in mm, `0 <= layer_z <= depth`.
    pub layer_z_mm: Rat,
}

/// One T-minus trigger row: `trigger <at_move> <action> <lead_ticks>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trigger {
    /// Index of the move the trigger fires at (0-based; `0..=M`).
    pub at_move: u32,
    /// Lead in ticks, `-max_lead_ticks <= lead_ticks <= 0`.
    pub lead_ticks: i32,
    /// Action name matching `[a-z][a-z0-9_]{0,31}`.
    pub action: String,
}

/// A parsed pair: geometry plus toolpath, without limits or digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Pair identifier matching `[A-Za-z0-9._-]{1,64}`.
    pub pair_id: String,
    /// Stock polygon ring (closed implicitly; no repeated closing vertex).
    pub stock: Vec<Pt2>,
    /// Part outline polygon ring.
    pub outline: Vec<Pt2>,
    /// Hole polygons in file order.
    pub holes: Vec<Vec<Pt2>>,
    /// Forbidden-region polygons in file order.
    pub forbidden: Vec<Vec<Pt2>>,
    /// Stock depth in mm; must be positive.
    pub depth_mm: Rat,
    /// Contiguous toolpath moves.
    pub moves: Vec<Move>,
    /// Trigger rows, sorted by `(at_move, action, lead_ticks)`.
    pub triggers: Vec<Trigger>,
}

/// Bounds and process limits carried inside the canonical file (`limits` line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Minimum x of the closed bounding rectangle.
    pub min_x: Rat,
    /// Maximum x of the closed bounding rectangle.
    pub max_x: Rat,
    /// Minimum y of the closed bounding rectangle.
    pub min_y: Rat,
    /// Maximum y of the closed bounding rectangle.
    pub max_y: Rat,
    /// Maximum cut feed in mm/min; must be positive.
    pub max_feed: Rat,
    /// Maximum absolute trigger lead in ticks.
    pub max_lead_ticks: i32,
}

/// The 15 violation codes of AGENT-PROMPTS.md section 4.2 (DESIGN section 5.4's
/// 14 codes plus the additive fail-closed [`ViolationCode::ArithmeticOverflow`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ViolationCode {
    /// Syntax, canonical form, section order, counts, trigger ordering, limits sanity.
    Schema,
    /// A rational exceeds `RAT_LIMIT`, or a checked operation overflowed.
    ArithmeticOverflow,
    /// Recorded digest differs from the recomputed SHA-256 of the prefix.
    DigestMismatch,
    /// Degenerate geometry or empty move list.
    EmptyGeometry,
    /// A polygon ring is not simple.
    NonSimpleOutline,
    /// A move endpoint lies outside the limits rectangle.
    MoveOutOfBounds,
    /// A hole is not strictly inside the outline, or holes touch/cross.
    HoleOutside,
    /// Consecutive moves are not contiguous.
    Discontinuity,
    /// Feed missing, zero, negative, or above `max_feed`.
    FeedInvalid,
    /// Depth or layer height out of range.
    DepthInvalid,
    /// A cut segment is not contained in the closed stock polygon.
    CutOutsideStock,
    /// A cut segment intersects a forbidden region or a hole.
    CutInForbidden,
    /// A trigger's `at_move >= M`.
    TriggerIndex,
    /// A trigger's lead ticks are out of range.
    TriggerLead,
    /// Two triggers share `(at_move, action)`.
    TriggerDuplicate,
}

impl ViolationCode {
    /// Pinned check-order rank (lower first). The primary code of a rejection is
    /// the violation with the lowest rank.
    pub const fn order(&self) -> u8 {
        match self {
            ViolationCode::Schema => 0,
            ViolationCode::ArithmeticOverflow => 1,
            ViolationCode::DigestMismatch => 2,
            ViolationCode::EmptyGeometry => 3,
            ViolationCode::NonSimpleOutline => 4,
            ViolationCode::MoveOutOfBounds => 5,
            ViolationCode::HoleOutside => 6,
            ViolationCode::Discontinuity => 7,
            ViolationCode::FeedInvalid => 8,
            ViolationCode::DepthInvalid => 9,
            ViolationCode::CutOutsideStock => 10,
            ViolationCode::CutInForbidden => 11,
            ViolationCode::TriggerIndex => 12,
            ViolationCode::TriggerLead => 13,
            ViolationCode::TriggerDuplicate => 14,
        }
    }

    /// Canonical keyword used in CLI output and manifests.
    pub const fn keyword(&self) -> &'static str {
        match self {
            ViolationCode::Schema => "Schema",
            ViolationCode::ArithmeticOverflow => "ArithmeticOverflow",
            ViolationCode::DigestMismatch => "DigestMismatch",
            ViolationCode::EmptyGeometry => "EmptyGeometry",
            ViolationCode::NonSimpleOutline => "NonSimpleOutline",
            ViolationCode::MoveOutOfBounds => "MoveOutOfBounds",
            ViolationCode::HoleOutside => "HoleOutside",
            ViolationCode::Discontinuity => "Discontinuity",
            ViolationCode::FeedInvalid => "FeedInvalid",
            ViolationCode::DepthInvalid => "DepthInvalid",
            ViolationCode::CutOutsideStock => "CutOutsideStock",
            ViolationCode::CutInForbidden => "CutInForbidden",
            ViolationCode::TriggerIndex => "TriggerIndex",
            ViolationCode::TriggerLead => "TriggerLead",
            ViolationCode::TriggerDuplicate => "TriggerDuplicate",
        }
    }
}

/// One violation: a typed code, an index into the relevant collection (0 when
/// the violation is not tied to an element), and a human-readable detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Violation {
    /// Typed code.
    pub code: ViolationCode,
    /// Element index (move index, hole index, trigger index, ...).
    pub index: u32,
    /// Human-readable detail.
    pub detail: String,
}

/// Certificate emitted on acceptance: schema version, pair digest, and exactly
/// the predicates that were checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    /// Always `SCHEMA`.
    pub schema: &'static str,
    /// SHA-256 of the canonical prefix (lines 1-10, each LF-terminated).
    pub pair_digest: [u8; 32],
    /// Exactly the checked predicate list of AGENT-PROMPTS.md section 4.2.
    pub checked: Vec<&'static str>,
}

/// Verifier verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Accepted with certificate.
    Accept(Certificate),
    /// Rejected with all violations found, sorted by pinned order.
    Reject(Vec<Violation>),
}

/// Result of a strict canonical parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPair {
    /// The parsed pair.
    pub pair: Pair,
    /// The parsed limits.
    pub limits: Limits,
    /// The recorded digest line, when present.
    pub recorded_digest: Option<[u8; 32]>,
}

/// Sort violations by pinned check order, then index, then detail (deterministic).
pub fn sort_violations(violations: &mut [Violation]) {
    violations.sort_by(|a, b| {
        a.code
            .order()
            .cmp(&b.code.order())
            .then(a.index.cmp(&b.index))
            .then(a.detail.cmp(&b.detail))
    });
}

/// Primary code of a rejection: the first violation in pinned order.
pub fn primary_code(violations: &[Violation]) -> Option<ViolationCode> {
    violations.first().map(|v| v.code)
}
