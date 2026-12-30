//! Semantic verification of a parsed pair, in the pinned check order of
//! AGENT-PROMPTS.md section 4.2. All predicates are exact checked i128 rational
//! tests from `camel-exact`; any overflow is fail-closed
//! [`ViolationCode::ArithmeticOverflow`].

use camel_exact::{
    orient, point_in_polygon, polygon_area_sign, polygon_is_simple, segments_intersect,
};
use camel_exact::{Containment, ExactError, Pt2, Rat};

use crate::canon::{canonical_bytes, pair_digest, parse};
use crate::digest::sha256;
use crate::schema::{
    sort_violations, Certificate, Limits, Move, MoveKind, Pair, Trigger, Verdict, Violation,
    ViolationCode, SCHEMA,
};

/// The exact checked-predicate list carried by every acceptance certificate
/// (AGENT-PROMPTS.md section 4.2).
pub const CHECKED: [&str; 11] = [
    "schema",
    "digest",
    "polygon_simplicity",
    "hole_containment",
    "move_bounds",
    "contiguity",
    "feeds",
    "depth",
    "cut_in_stock",
    "cut_avoid_forbidden",
    "triggers",
];

fn viol(code: ViolationCode, index: u32, detail: impl Into<String>) -> Violation {
    Violation {
        code,
        index,
        detail: detail.into(),
    }
}

/// Axis-aligned bounding box (min_x, min_y, max_x, max_y) with exact rational
/// comparisons; used only as a conservative pre-filter (a crossing implies
/// overlapping bounding boxes, so skipping disjoint boxes is exact).
type Bbox = (Rat, Rat, Rat, Rat);

fn min_rat(a: Rat, b: Rat) -> Rat {
    if a < b {
        a
    } else {
        b
    }
}

fn max_rat(a: Rat, b: Rat) -> Rat {
    if a > b {
        a
    } else {
        b
    }
}

fn seg_bbox(p: Pt2, q: Pt2) -> Bbox {
    (
        min_rat(p.x, q.x),
        min_rat(p.y, q.y),
        max_rat(p.x, q.x),
        max_rat(p.y, q.y),
    )
}

fn ring_bbox(ring: &[Pt2]) -> Bbox {
    let mut bb = (ring[0].x, ring[0].y, ring[0].x, ring[0].y);
    for p in &ring[1..] {
        bb = (
            min_rat(bb.0, p.x),
            min_rat(bb.1, p.y),
            max_rat(bb.2, p.x),
            max_rat(bb.3, p.y),
        );
    }
    bb
}

fn bbox_overlaps(a: &Bbox, b: &Bbox) -> bool {
    a.0 <= b.2 && b.0 <= a.2 && a.1 <= b.3 && b.1 <= a.3
}

/// True iff the closed segment `[p, q]` lies inside the closed polygon `poly`:
/// both endpoints are not `Outside`, and either `poly` is convex (then the
/// segment between two points of the closed convex hull is contained), or the
/// segment has no proper (transversal) crossing of any polygon edge. Lying on
/// the boundary is allowed; crossing to the outside is not. `edge_bboxes[i]`
/// is the bounding box of edge `i` (precomputed by the caller); the bounding-box
/// test is an exact pre-filter (a crossing implies overlapping boxes).
fn segment_in_closed_polygon(
    p: Pt2,
    q: Pt2,
    poly: &[Pt2],
    edge_bboxes: &[Bbox],
    convex: bool,
) -> Result<bool, ExactError> {
    let cp = point_in_polygon(p, poly)?;
    let cq = point_in_polygon(q, poly)?;
    if cp == Containment::Outside || cq == Containment::Outside {
        return Ok(false);
    }
    if convex {
        // A segment between two points of a closed convex set is contained.
        return Ok(true);
    }
    let n = poly.len();
    let seg_bb = seg_bbox(p, q);
    for i in 0..n {
        let c = poly[i];
        let d = poly[(i + 1) % n];
        if !bbox_overlaps(&seg_bb, &edge_bboxes[i]) {
            continue;
        }
        let o1 = orient(c, d, p)?;
        let o2 = orient(c, d, q)?;
        let o3 = orient(p, q, c)?;
        let o4 = orient(p, q, d)?;
        let cross12 = (o1 > 0 && o2 < 0) || (o1 < 0 && o2 > 0);
        let cross34 = (o3 > 0 && o4 < 0) || (o3 < 0 && o4 > 0);
        if cross12 && cross34 {
            return Ok(false);
        }
    }
    Ok(true)
}

/// True iff the ring is weakly convex (consistent orientation signs on all
/// consecutive triples; collinear triples are allowed). Exact; overflow is an
/// error (callers fail closed).
fn ring_is_convex(ring: &[Pt2]) -> Result<bool, ExactError> {
    let n = ring.len();
    if n < 3 {
        return Ok(false);
    }
    let mut sign: i8 = 0;
    for i in 0..n {
        let o = orient(ring[i], ring[(i + 1) % n], ring[(i + 2) % n])?;
        if o != 0 {
            if sign == 0 {
                sign = o;
            } else if sign != o {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

/// True iff the closed segment `[p, q]` intersects the closed region `region`:
/// an endpoint inside counts, and touching or crossing any edge counts.
fn segment_hits_closed_region(p: Pt2, q: Pt2, region: &[Pt2]) -> Result<bool, ExactError> {
    if point_in_polygon(p, region)? == Containment::Inside {
        return Ok(true);
    }
    if point_in_polygon(q, region)? == Containment::Inside {
        return Ok(true);
    }
    let n = region.len();
    for i in 0..n {
        let c = region[i];
        let d = region[(i + 1) % n];
        if segments_intersect(p, q, c, d)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_move_bounds(m: &Move, limits: &Limits) -> Option<Violation> {
    for (name, pt) in [("from", m.from), ("to", m.to)] {
        if pt.x < limits.min_x || pt.x > limits.max_x || pt.y < limits.min_y || pt.y > limits.max_y
        {
            return Some(viol(
                ViolationCode::MoveOutOfBounds,
                0,
                format!(
                    "move {} point ({}, {}) outside limits rectangle",
                    name, pt.x, pt.y
                ),
            ));
        }
    }
    None
}

/// Run the semantic checks of section 4.2 in pinned order and collect ALL
/// violations. Accept only when none are found.
///
/// The certificate's `checked` list is the fixed 11-predicate list of section
/// 4.2; `schema` and `digest` are established by the caller (`verify_text`) before
/// `verify` can accept, and are recorded here so the certificate is complete.
pub fn verify(pair: &Pair, limits: &Limits) -> Verdict {
    verify_with_digest(pair, limits, None)
}

/// Semantic checks with an optionally precomputed pair digest (the caller
/// verify_text already canonicalized and hashed the prefix; passing the digest
/// avoids a second canonical encoding on the accept path).
fn verify_with_digest(pair: &Pair, limits: &Limits, digest: Option<[u8; 32]>) -> Verdict {
    let mut violations: Vec<Violation> = Vec::new();
    let mut overflow = false;

    // 4. EmptyGeometry.
    // Additive fail-closed rule (SPEC.md, "deviations"): a zero-area stock or
    // outline polygon is degenerate geometry and reports EmptyGeometry; section
    // 4.2 lists zero-area only for holes/forbidden, which reads as an omission.
    if pair.stock.len() < 3 {
        violations.push(viol(
            ViolationCode::EmptyGeometry,
            0,
            "stock has fewer than 3 points",
        ));
    } else {
        match polygon_area_sign(&pair.stock) {
            Ok(0) => violations.push(viol(
                ViolationCode::EmptyGeometry,
                0,
                "zero-area (degenerate) stock polygon",
            )),
            Ok(_) => {}
            Err(_) => overflow = true,
        }
    }
    if pair.outline.len() < 3 {
        violations.push(viol(
            ViolationCode::EmptyGeometry,
            0,
            "outline has fewer than 3 points",
        ));
    } else {
        match polygon_area_sign(&pair.outline) {
            Ok(0) => violations.push(viol(
                ViolationCode::EmptyGeometry,
                0,
                "zero-area (degenerate) outline polygon",
            )),
            Ok(_) => {}
            Err(_) => overflow = true,
        }
    }
    for (k, h) in pair.holes.iter().enumerate() {
        if h.len() < 3 {
            violations.push(viol(
                ViolationCode::EmptyGeometry,
                k as u32,
                "hole has fewer than 3 points",
            ));
        } else {
            match polygon_area_sign(h) {
                Ok(0) => violations.push(viol(
                    ViolationCode::EmptyGeometry,
                    k as u32,
                    "zero-area (degenerate) hole polygon",
                )),
                Ok(_) => {}
                Err(_) => overflow = true,
            }
        }
    }
    for (k, f) in pair.forbidden.iter().enumerate() {
        if f.len() < 3 {
            violations.push(viol(
                ViolationCode::EmptyGeometry,
                k as u32,
                "forbidden region has fewer than 3 points",
            ));
        } else {
            match polygon_area_sign(f) {
                Ok(0) => violations.push(viol(
                    ViolationCode::EmptyGeometry,
                    k as u32,
                    "zero-area (degenerate) forbidden polygon",
                )),
                Ok(_) => {}
                Err(_) => overflow = true,
            }
        }
    }
    if pair.moves.is_empty() {
        violations.push(viol(ViolationCode::EmptyGeometry, 0, "pair has no moves"));
    }

    // 5. NonSimpleOutline (outline, holes, forbidden).
    if pair.outline.len() >= 3 {
        match polygon_is_simple(&pair.outline) {
            Ok(false) => violations.push(viol(
                ViolationCode::NonSimpleOutline,
                0,
                "outline polygon is not simple",
            )),
            Ok(true) => {}
            Err(_) => overflow = true,
        }
    }
    for (k, h) in pair.holes.iter().enumerate() {
        if h.len() >= 3 {
            match polygon_is_simple(h) {
                Ok(false) => violations.push(viol(
                    ViolationCode::NonSimpleOutline,
                    k as u32,
                    "hole polygon is not simple",
                )),
                Ok(true) => {}
                Err(_) => overflow = true,
            }
        }
    }
    for (k, f) in pair.forbidden.iter().enumerate() {
        if f.len() >= 3 {
            match polygon_is_simple(f) {
                Ok(false) => violations.push(viol(
                    ViolationCode::NonSimpleOutline,
                    k as u32,
                    "forbidden polygon is not simple",
                )),
                Ok(true) => {}
                Err(_) => overflow = true,
            }
        }
    }
    // 6. MoveOutOfBounds.
    for (i, m) in pair.moves.iter().enumerate() {
        if let Some(mut v) = check_move_bounds(m, limits) {
            v.index = i as u32;
            violations.push(v);
        }
    }

    // 7. HoleOutside: hole vertices strictly inside the outline; hole edges do not
    // touch/cross the outline; holes are pairwise disjoint.
    if pair.outline.len() >= 3 {
        for (k, h) in pair.holes.iter().enumerate() {
            if h.len() < 3 {
                continue;
            }
            let mut bad = false;
            for (vi, v) in h.iter().enumerate() {
                match point_in_polygon(*v, &pair.outline) {
                    Ok(Containment::Inside) => {}
                    Ok(_) => {
                        violations.push(viol(
                            ViolationCode::HoleOutside,
                            k as u32,
                            format!(
                                "hole {} vertex {} is not strictly inside the outline",
                                k, vi
                            ),
                        ));
                        bad = true;
                        break;
                    }
                    Err(_) => overflow = true,
                }
            }
            if bad {
                continue;
            }
            let nh = pair.outline.len();
            'edges: for i in 0..h.len() {
                let a = h[i];
                let b = h[(i + 1) % h.len()];
                for j in 0..nh {
                    let c = pair.outline[j];
                    let d = pair.outline[(j + 1) % nh];
                    match segments_intersect(a, b, c, d) {
                        Ok(true) => {
                            violations.push(viol(
                                ViolationCode::HoleOutside,
                                k as u32,
                                format!("hole {} edge touches or crosses the outline", k),
                            ));
                            break 'edges;
                        }
                        Ok(false) => {}
                        Err(_) => overflow = true,
                    }
                }
            }
        }
        for k in 0..pair.holes.len() {
            for j in (k + 1)..pair.holes.len() {
                let (hk, hj) = (&pair.holes[k], &pair.holes[j]);
                if hk.len() < 3 || hj.len() < 3 {
                    continue;
                }
                'pairwise: for i in 0..hk.len() {
                    let a = hk[i];
                    let b = hk[(i + 1) % hk.len()];
                    for l in 0..hj.len() {
                        let c = hj[l];
                        let d = hj[(l + 1) % hj.len()];
                        match segments_intersect(a, b, c, d) {
                            Ok(true) => {
                                violations.push(viol(
                                    ViolationCode::HoleOutside,
                                    k as u32,
                                    format!("holes {} and {} touch or intersect", k, j),
                                ));
                                break 'pairwise;
                            }
                            Ok(false) => {}
                            Err(_) => overflow = true,
                        }
                    }
                }
            }
        }
    }

    // 8. Discontinuity.
    for i in 1..pair.moves.len() {
        if pair.moves[i].from != pair.moves[i - 1].to {
            violations.push(viol(
                ViolationCode::Discontinuity,
                i as u32,
                format!(
                    "move {} starts at ({}, {}) but move {} ended at ({}, {})",
                    i,
                    pair.moves[i].from.x,
                    pair.moves[i].from.y,
                    i - 1,
                    pair.moves[i - 1].to.x,
                    pair.moves[i - 1].to.y
                ),
            ));
        }
    }

    // 9. FeedInvalid.
    for (i, m) in pair.moves.iter().enumerate() {
        match m.kind {
            MoveKind::Rapid => {
                if m.feed_mm_per_min.is_some() {
                    violations.push(viol(
                        ViolationCode::FeedInvalid,
                        i as u32,
                        "rapid move carries a numeric feed",
                    ));
                }
            }
            MoveKind::Cut => match m.feed_mm_per_min {
                None => violations.push(viol(
                    ViolationCode::FeedInvalid,
                    i as u32,
                    "cut move has feed '-'",
                )),
                Some(f) => {
                    if !f.is_pos() {
                        violations.push(viol(
                            ViolationCode::FeedInvalid,
                            i as u32,
                            format!("cut feed {} is not positive", f),
                        ));
                    } else if f > limits.max_feed {
                        violations.push(viol(
                            ViolationCode::FeedInvalid,
                            i as u32,
                            format!("cut feed {} exceeds max_feed {}", f, limits.max_feed),
                        ));
                    }
                }
            },
        }
    }

    // 10. DepthInvalid.
    if !pair.depth_mm.is_pos() {
        violations.push(viol(
            ViolationCode::DepthInvalid,
            0,
            format!("depth {} is not positive", pair.depth_mm),
        ));
    }
    for (i, m) in pair.moves.iter().enumerate() {
        if m.layer_z_mm.is_neg() || m.layer_z_mm > pair.depth_mm {
            violations.push(viol(
                ViolationCode::DepthInvalid,
                i as u32,
                format!("layer_z {} outside [0, {}]", m.layer_z_mm, pair.depth_mm),
            ));
        }
    }

    // 11. CutOutsideStock (closed stock; boundary lying allowed). Edge bounding
    // boxes and convexity are computed once per pair.
    if pair.stock.len() >= 3 {
        let stock_edge_bboxes: Vec<Bbox> = (0..pair.stock.len())
            .map(|i| seg_bbox(pair.stock[i], pair.stock[(i + 1) % pair.stock.len()]))
            .collect();
        // The convex containment fast path is only sound for a SIMPLE stock:
        // consistent turn signs do not imply half-plane containment when the
        // outline self-intersects (a pentagram-ordered ring has all-consistent
        // signs but its interior is not an intersection of half-planes). Any
        // error fails closed to the slow path.
        let stock_convex = polygon_is_simple(&pair.stock).unwrap_or(false)
            && ring_is_convex(&pair.stock).unwrap_or(false);
        for (i, m) in pair.moves.iter().enumerate() {
            if m.kind != MoveKind::Cut {
                continue;
            }
            match segment_in_closed_polygon(
                m.from,
                m.to,
                &pair.stock,
                &stock_edge_bboxes,
                stock_convex,
            ) {
                Ok(false) => violations.push(viol(
                    ViolationCode::CutOutsideStock,
                    i as u32,
                    "cut segment is not contained in the closed stock polygon",
                )),
                Ok(true) => {}
                Err(_) => overflow = true,
            }
        }
    }

    // 12. CutInForbidden (cut segments vs forbidden regions and holes, closed
    // sets). Region bounding boxes are computed once; a segment whose bounding
    // box is disjoint from a region's cannot touch or cross it (exact filter).
    let forb_bboxes: Vec<Option<Bbox>> = pair
        .forbidden
        .iter()
        .map(|f| {
            if f.len() >= 3 {
                Some(ring_bbox(f))
            } else {
                None
            }
        })
        .collect();
    let hole_bboxes: Vec<Option<Bbox>> = pair
        .holes
        .iter()
        .map(|h| {
            if h.len() >= 3 {
                Some(ring_bbox(h))
            } else {
                None
            }
        })
        .collect();
    for (i, m) in pair.moves.iter().enumerate() {
        if m.kind != MoveKind::Cut {
            continue;
        }
        let sb = seg_bbox(m.from, m.to);
        for (k, f) in pair.forbidden.iter().enumerate() {
            if f.len() < 3 {
                continue;
            }
            let Some(fbb) = forb_bboxes[k] else { continue };
            if !bbox_overlaps(&sb, &fbb) {
                continue;
            }
            match segment_hits_closed_region(m.from, m.to, f) {
                Ok(true) => violations.push(viol(
                    ViolationCode::CutInForbidden,
                    i as u32,
                    format!("cut segment intersects forbidden {}", k),
                )),
                Ok(false) => {}
                Err(_) => overflow = true,
            }
        }
        for (k, h) in pair.holes.iter().enumerate() {
            if h.len() < 3 {
                continue;
            }
            let Some(hbb) = hole_bboxes[k] else { continue };
            if !bbox_overlaps(&sb, &hbb) {
                continue;
            }
            match segment_hits_closed_region(m.from, m.to, h) {
                Ok(true) => violations.push(viol(
                    ViolationCode::CutInForbidden,
                    i as u32,
                    format!("cut segment intersects hole {}", k),
                )),
                Ok(false) => {}
                Err(_) => overflow = true,
            }
        }
    }

    // 13-15. Triggers.
    let m_count = pair.moves.len() as u32;
    let mut seen: Vec<(u32, String)> = Vec::with_capacity(pair.triggers.len());
    for (i, t) in pair.triggers.iter().enumerate() {
        check_trigger(t, m_count, limits, i as u32, &seen, &mut violations);
        seen.push((t.at_move, t.action.clone()));
    }

    if overflow {
        violations.push(viol(
            ViolationCode::ArithmeticOverflow,
            0,
            "a checked geometric operation overflowed i128",
        ));
    }

    sort_violations(&mut violations);
    if violations.is_empty() {
        Verdict::Accept(Certificate {
            schema: SCHEMA,
            pair_digest: digest.unwrap_or_else(|| pair_digest(pair, limits)),
            checked: CHECKED.to_vec(),
        })
    } else {
        Verdict::Reject(violations)
    }
}

#[allow(clippy::too_many_arguments)]
fn check_trigger(
    t: &Trigger,
    m_count: u32,
    limits: &Limits,
    index: u32,
    seen: &[(u32, String)],
    violations: &mut Vec<Violation>,
) {
    if t.at_move >= m_count {
        violations.push(viol(
            ViolationCode::TriggerIndex,
            index,
            format!("trigger at_move {} >= move count {}", t.at_move, m_count),
        ));
    }
    if t.lead_ticks > 0 || t.lead_ticks < -limits.max_lead_ticks {
        violations.push(viol(
            ViolationCode::TriggerLead,
            index,
            format!(
                "trigger lead_ticks {} outside [-{}, 0]",
                t.lead_ticks, limits.max_lead_ticks
            ),
        ));
    }
    for (j, (am, ac)) in seen.iter().enumerate() {
        if *am == t.at_move && ac == &t.action {
            violations.push(viol(
                ViolationCode::TriggerDuplicate,
                index,
                format!(
                    "trigger ({}, {}) duplicates trigger {}",
                    t.at_move, t.action, j
                ),
            ));
            break;
        }
    }
}

/// Parse, check canonical re-encoding equality, verify the digest, then run the
/// semantic checks. This is the canonical entry point used by the CLI and tests.
pub fn verify_text(text: &str) -> Verdict {
    let parsed = match parse(text) {
        Ok(p) => p,
        Err(mut violations) => {
            sort_violations(&mut violations);
            return Verdict::Reject(violations);
        }
    };
    let pair = &parsed.pair;
    let limits = &parsed.limits;

    // Canonical re-encoding must be byte-identical to the input prefix (lines 1-10).
    let reencoded = canonical_bytes(pair, limits);
    // The digest line is the final line (the parser guarantees it); the prefix is
    // everything before it.
    let last_lf = text.len() - 1; // index of the trailing LF
    let prefix_len = match text[..last_lf].rfind('\n') {
        Some(p) => p + 1,
        None => 0,
    };
    if reencoded.len() != prefix_len || reencoded.as_slice() != &text.as_bytes()[..prefix_len] {
        return Verdict::Reject(vec![viol(ViolationCode::Schema, 0, "non-canonical")]);
    }

    // Digest check (single canonical encoding: the re-encoded bytes serve both
    // the re-encode equality check and the digest).
    let computed = sha256(&reencoded);
    match parsed.recorded_digest {
        Some(recorded) if recorded == computed => {}
        _ => {
            return Verdict::Reject(vec![viol(
                ViolationCode::DigestMismatch,
                0,
                "recorded digest differs from recomputed SHA-256 of the prefix",
            )])
        }
    }

    verify_with_digest(pair, limits, Some(computed))
}
