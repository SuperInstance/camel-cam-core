//! Regression suite for the non-simple-stock containment fast path
//! (camel/RESULTS-P3.md sections 7.1 and 7.2; camel/RESULTS-P3-FIX.md).
//!
//! Background: camel-cam-core 0.1.1 decided cut containment with a convex
//! fast path gated on `ring_is_convex` alone. Consistent turn signs do not
//! imply half-plane containment when the stock polygon is NON-SIMPLE (a
//! pentagram-ordered star has all-consistent turn signs but its interior is
//! not an intersection of half-planes), so the fast path accepted cuts that
//! leave the stock. Section 4.2 of the grammar requires simplicity only of
//! the outline, the holes and the forbidden regions -- never of the stock --
//! so a self-intersecting stock is a legal input and the shortcut was unsound
//! on it. Found by differential fuzzing against an independent Python oracle
//! (100 disagreements / 50,000 pairs).
//!
//! The fix gates the fast path on `polygon_is_simple(&pair.stock)` as well as
//! `ring_is_convex(&pair.stock)`; a non-simple stock now takes the exact slow
//! path (endpoint containment plus the proper-transversal-crossing test),
//! which is the rule documented in SPEC.md section 3 item 11 and in verify.rs
//! (`segment_in_closed_polygon`).
//!
//! The five pairs below are the five unique repros of camel/results/repros/,
//! embedded byte-exact; their recorded digests are valid, so a stale digest
//! cannot mask the semantic verdict.

use camel_cam_core::{verify_text, Verdict, ViolationCode};

/**
 * Repro `repro-924e2118b500-rust_camel_cam_core.pair` from
 * `camel/results/repros/` (camel/RESULTS-P3.md section 7.1), byte-exact.
 * Stock: the self-intersecting pentagram `[(0,10), (-6,-8), (9,3),
 * (-9,3), (6,-8)]`; the cut `(-7,2) -> (-3,-2)` leaves the star (the midpoint
 * has winding number 0, i.e. it is outside under every fill convention).
 */
const REPRO_NOTCH_A: &str = concat!(
    "camel/cam-pair@0\n",
    "id b0001\n",
    "depth 10/1\n",
    "limits -20/1 20/1 -20/1 20/1 5000/1 64\n",
    "stock\n",
    "0/1 10/1\n",
    "-6/1 -8/1\n",
    "9/1 3/1\n",
    "-9/1 3/1\n",
    "6/1 -8/1\n",
    "end\n",
    "outline\n",
    "-20/1 -20/1\n",
    "20/1 -20/1\n",
    "20/1 20/1\n",
    "-20/1 20/1\n",
    "end\n",
    "moves 1\n",
    "move cut -7/1 2/1 -3/1 -2/1 10/1 1200/1\n",
    "triggers 0\n",
    "digest ff08a02fcbbfd637ddf896d1447f5b09ecbf1baa4c0b38ec83df6df86a797066\n",
);

/**
 * Repro `repro-11853676665e-rust_camel_cam_core.pair` from
 * `camel/results/repros/` (camel/RESULTS-P3.md section 7.1), byte-exact.
 * Same star stock; the cut `(-7,2) -> (-4,-6)` leaves the star.
 */
const REPRO_NOTCH_B: &str = concat!(
    "camel/cam-pair@0\n",
    "id b0001\n",
    "depth 10/1\n",
    "limits -20/1 20/1 -20/1 20/1 5000/1 64\n",
    "stock\n",
    "0/1 10/1\n",
    "-6/1 -8/1\n",
    "9/1 3/1\n",
    "-9/1 3/1\n",
    "6/1 -8/1\n",
    "end\n",
    "outline\n",
    "-20/1 -20/1\n",
    "20/1 -20/1\n",
    "20/1 20/1\n",
    "-20/1 20/1\n",
    "end\n",
    "moves 1\n",
    "move cut -7/1 2/1 -4/1 -6/1 10/1 1200/1\n",
    "triggers 0\n",
    "digest ab27969e04b9d062abd9378bf7e4b5b3960b9db34716a65742173c695df99465\n",
);

/**
 * Repro `repro-fb5adf399ba7-rust_camel_cam_core.pair` from
 * `camel/results/repros/` (camel/RESULTS-P3.md section 7.1), byte-exact.
 * Same star stock; the cut `(-7,2) -> (-5,-7)` leaves the star.
 */
const REPRO_NOTCH_C: &str = concat!(
    "camel/cam-pair@0\n",
    "id b0001\n",
    "depth 10/1\n",
    "limits -20/1 20/1 -20/1 20/1 5000/1 64\n",
    "stock\n",
    "0/1 10/1\n",
    "-6/1 -8/1\n",
    "9/1 3/1\n",
    "-9/1 3/1\n",
    "6/1 -8/1\n",
    "end\n",
    "outline\n",
    "-20/1 -20/1\n",
    "20/1 -20/1\n",
    "20/1 20/1\n",
    "-20/1 20/1\n",
    "end\n",
    "moves 1\n",
    "move cut -7/1 2/1 -5/1 -7/1 10/1 1200/1\n",
    "triggers 0\n",
    "digest 7a04e9098d35ed7ac7fb8ad1c6c7f887b8aadd732b02b3248f937314654547de\n",
);

/**
 * Repro `repro-e68fe3499efc-grammar_does_not_decide.pair` from
 * `camel/results/repros/` (camel/RESULTS-P3.md section 7.2), byte-exact.
 * Same star stock; the cut `(0,0) -> (9,3)` runs from the centre of the
 * star to a tip.
 */
const REPRO_AMBIGUOUS_TO_TIP: &str = concat!(
    "camel/cam-pair@0\n",
    "id b0001\n",
    "depth 10/1\n",
    "limits -20/1 20/1 -20/1 20/1 5000/1 64\n",
    "stock\n",
    "0/1 10/1\n",
    "-6/1 -8/1\n",
    "9/1 3/1\n",
    "-9/1 3/1\n",
    "6/1 -8/1\n",
    "end\n",
    "outline\n",
    "-20/1 -20/1\n",
    "20/1 -20/1\n",
    "20/1 20/1\n",
    "-20/1 20/1\n",
    "end\n",
    "moves 1\n",
    "move cut 0/1 0/1 9/1 3/1 10/1 1200/1\n",
    "triggers 0\n",
    "digest d321800f58156de70827e61f3c2df33f3c7845ef64ee1feba146e57409fbbb8f\n",
);

/**
 * Repro `repro-e1f5718b4cb1-grammar_does_not_decide.pair` from
 * `camel/results/repros/` (camel/RESULTS-P3.md section 7.2), byte-exact.
 * Same star stock; the cut `(9,3) -> (-9,3)` lies along one star edge.
 */
const REPRO_AMBIGUOUS_ALONG_EDGE: &str = concat!(
    "camel/cam-pair@0\n",
    "id b0001\n",
    "depth 10/1\n",
    "limits -20/1 20/1 -20/1 20/1 5000/1 64\n",
    "stock\n",
    "0/1 10/1\n",
    "-6/1 -8/1\n",
    "9/1 3/1\n",
    "-9/1 3/1\n",
    "6/1 -8/1\n",
    "end\n",
    "outline\n",
    "-20/1 -20/1\n",
    "20/1 -20/1\n",
    "20/1 20/1\n",
    "-20/1 20/1\n",
    "end\n",
    "moves 1\n",
    "move cut 9/1 3/1 -9/1 3/1 10/1 1200/1\n",
    "triggers 0\n",
    "digest d684cffa7dea000d70c74486b16d08de1af830f5f0b6c876d5e83488963a1d1e\n",
);

/// The primary violation code of a rejected pair, or a panic.
fn primary_code(text: &str, case: &str) -> ViolationCode {
    match verify_text(text) {
        Verdict::Accept(_) => panic!("{}: pair was ACCEPTED", case),
        Verdict::Reject(vs) => {
            assert_eq!(
                vs.len(),
                1,
                "{}: expected exactly one violation, got {:?}",
                case,
                vs
            );
            vs[0].code
        }
    }
}

/// The five repro pairs are rejected with `CutOutsideStock` and with no other
/// code: a self-intersecting stock is legal input (section 4.2 item 5 never
/// requires the stock to be simple), so `NonSimpleOutline` must not appear.
fn expect_cut_outside_stock(text: &str, case: &str) {
    assert_eq!(
        primary_code(text, case),
        ViolationCode::CutOutsideStock,
        "{}: wrong primary code",
        case
    );
}

/// The three VERIFIER_BUG repros of camel/RESULTS-P3.md section 7.1: the cut
/// leaves the star under every fill convention, so the grammar decides and
/// the verdict must be `Reject` / `CutOutsideStock`.
#[test]
fn nonsimple_stock_notch_cuts_are_rejected() {
    expect_cut_outside_stock(REPRO_NOTCH_A, "notch_a");
    expect_cut_outside_stock(REPRO_NOTCH_B, "notch_b");
    expect_cut_outside_stock(REPRO_NOTCH_C, "notch_c");
}

/// The two AMBIGUOUS repros of camel/RESULTS-P3.md section 7.2. The grammar
/// does not decide the interior of a self-intersecting stock (no fill
/// convention is specified), so the crate's OWN documented rule decides:
/// verify.rs documents the slow path as "both endpoints are not `Outside`,
/// and ... the segment has no proper (transversal) crossing of any polygon
/// edge. Lying on the boundary is allowed; crossing to the outside is not",
/// and SPEC.md section 3 item 11 states the same rule. Applied to the star
/// stock that rule rejects both cuts (`(0,0) -> (9,3)` properly crosses a
/// star edge at `(3,1)`; `(9,3) -> (-9,3)` lies along one star edge but
/// properly crosses two others at `(7/3,3)` and `(-7/3,3)`), so both are
/// `Reject` / `CutOutsideStock`.
///
/// This test pins the observed slow-path outcome, so that a future change to
/// the fill convention has to be a deliberate, documented change. The choice
/// is recorded in camel/RESULTS-P3-FIX.md.
#[test]
fn ambiguous_fill_convention_pinned() {
    expect_cut_outside_stock(REPRO_AMBIGUOUS_TO_TIP, "ambiguous_to_tip");
    expect_cut_outside_stock(REPRO_AMBIGUOUS_ALONG_EDGE, "ambiguous_along_edge");
}

/// The fix must not disturb the fast path for a SIMPLE convex stock: the
/// golden pair's stock is a rectangle, so its cut is still accepted.
#[test]
fn simple_convex_stock_still_accepts() {
    let golden = concat!(
        "camel/cam-pair@0
",
        "id p0001
",
        "depth 10/1
",
        "limits 0/1 100/1 0/1 100/1 5000/1 64
",
        "stock
",
        "0/1 0/1
",
        "100/1 0/1
",
        "100/1 100/1
",
        "0/1 100/1
",
        "end
",
        "outline
",
        "10/1 10/1
",
        "90/1 10/1
",
        "90/1 90/1
",
        "10/1 90/1
",
        "end
",
        "hole
",
        "40/1 40/1
",
        "60/1 40/1
",
        "60/1 60/1
",
        "40/1 60/1
",
        "end
",
        "forbidden
",
        "20/1 20/1
",
        "35/1 20/1
",
        "35/1 35/1
",
        "20/1 35/1
",
        "end
",
        "moves 5
",
        "move rapid 5/1 5/1 10/1 10/1 0/1 -
",
        "move cut 10/1 10/1 90/1 10/1 10/1 1200/1
",
        "move cut 90/1 10/1 90/1 90/1 10/1 1200/1
",
        "move cut 90/1 90/1 10/1 90/1 10/1 1200/1
",
        "move cut 10/1 90/1 10/1 10/1 10/1 1200/1
",
        "triggers 1
",
        "trigger 1 spindle_on -20
",
        "digest 1bfe285084ddea5e1e03a8bcb095f28ffa9d8dcb67f6699376397e066aae0058
",
    );
    match verify_text(golden) {
        Verdict::Accept(_) => {}
        Verdict::Reject(vs) => panic!(
            "simple convex stock rejected: {:?}",
            vs.iter().map(|v| v.code).collect::<Vec<_>>()
        ),
    }
}
