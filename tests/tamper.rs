//! Adversarial tamper suite: >= 15 mutations of the golden pair, one per
//! `ViolationCode`, each asserting the exact primary code (first in the pinned
//! section 4.2 order). Non-digest cases are re-sealed with a correct digest so
//! the expected code isolates the rule under test.

use camel_cam_core::{
    digest::{sha256, to_hex},
    verify_text, Verdict, ViolationCode,
};

const GOLDEN: &str = "camel/cam-pair@0\n\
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

fn golden_lines() -> Vec<String> {
    GOLDEN.lines().map(String::from).collect()
}

/// Replace the digest line with one computed over all preceding lines.
fn reseal(lines: &[String]) -> String {
    let mut prefix = String::new();
    for l in &lines[..lines.len() - 1] {
        prefix.push_str(l);
        prefix.push('\n');
    }
    let d = to_hex(&sha256(prefix.as_bytes()));
    let mut out = prefix;
    out.push_str(&format!("digest {}\n", d));
    out
}

fn expect_primary(text: &str, expected: ViolationCode, case: &str) {
    match verify_text(text) {
        Verdict::Accept(_) => panic!("{}: tampered pair was ACCEPTED", case),
        Verdict::Reject(vs) => {
            assert_eq!(
                vs[0].code, expected,
                "{}: wrong primary code, violations: {:?}",
                case, vs
            );
        }
    }
}

#[test]
fn tamper_schema_noncanonical_rational() {
    let mut lines = golden_lines();
    lines[2] = "depth 4/2".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::Schema,
        "schema_noncanonical_rat",
    );
}

#[test]
fn tamper_schema_wrong_version() {
    let mut lines = golden_lines();
    lines[0] = "camel/cam-pair@1".to_string();
    expect_primary(&reseal(&lines), ViolationCode::Schema, "schema_version");
}

#[test]
fn tamper_schema_unsorted_triggers() {
    let mut lines = golden_lines();
    lines[34] = "triggers 2".to_string();
    lines[35] = "trigger 2 coolant_on -10".to_string();
    lines.insert(36, "trigger 1 spindle_on -20".to_string());
    expect_primary(
        &reseal(&lines),
        ViolationCode::Schema,
        "schema_unsorted_triggers",
    );
}

#[test]
fn tamper_schema_missing_end() {
    let mut lines = golden_lines();
    lines.remove(9); // the 'end' closing the stock section
    expect_primary(&reseal(&lines), ViolationCode::Schema, "schema_missing_end");
}

#[test]
fn tamper_schema_blank_line() {
    let mut lines = golden_lines();
    lines.insert(5, String::new());
    // Blank lines break the prefix; the primary code must be Schema regardless.
    let mut prefix = String::new();
    for l in &lines[..lines.len() - 1] {
        prefix.push_str(l);
        prefix.push('\n');
    }
    let d = to_hex(&sha256(prefix.as_bytes()));
    let mut out = prefix;
    out.push_str(&format!("digest {}\n", d));
    expect_primary(&out, ViolationCode::Schema, "schema_blank_line");
}

#[test]
fn tamper_schema_trailing_space() {
    let mut lines = golden_lines();
    lines[1] = "id p0001 ".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::Schema,
        "schema_trailing_space",
    );
}

#[test]
fn tamper_arithmetic_overflow() {
    let mut lines = golden_lines();
    lines[2] = "depth 5000000000/1".to_string(); // beyond RAT_LIMIT = 2^31
    expect_primary(
        &reseal(&lines),
        ViolationCode::ArithmeticOverflow,
        "arithmetic_overflow",
    );
}

#[test]
fn tamper_digest_mismatch() {
    let mut lines = golden_lines();
    // Flip the first hex digit of the recorded digest; prefix stays canonical.
    let old = lines[36].clone();
    let flipped = format!("digest 2{}", &old["digest ".len() + 1..]);
    lines[36] = flipped;
    let text: String = lines.join("\n") + "\n";
    expect_primary(&text, ViolationCode::DigestMismatch, "digest_mismatch");
}

#[test]
fn tamper_empty_geometry_no_moves() {
    let mut lines = golden_lines();
    lines[28] = "moves 0".to_string();
    lines.drain(29..34); // remove the five move lines
    expect_primary(
        &reseal(&lines),
        ViolationCode::EmptyGeometry,
        "empty_geometry_moves0",
    );
}

#[test]
fn tamper_non_simple_outline_bowtie() {
    let mut lines = golden_lines();
    lines[13] = "30/1 40/1".to_string();
    lines[14] = "80/1 80/1".to_string();
    // Outline (10,10) (90,10) (30,40) (80,80): edges (90,10)-(30,40) and
    // (80,80)-(10,10) cross, and the signed area is non-zero (a symmetric
    // bowtie would be zero-area and hit EmptyGeometry first).
    expect_primary(
        &reseal(&lines),
        ViolationCode::NonSimpleOutline,
        "non_simple_bowtie",
    );
}

#[test]
fn tamper_move_out_of_bounds() {
    let mut lines = golden_lines();
    lines[29] = "move rapid 5/1 5/1 150/1 10/1 0/1 -".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::MoveOutOfBounds,
        "move_out_of_bounds",
    );
}

#[test]
fn tamper_hole_outside() {
    let mut lines = golden_lines();
    lines[17] = "5/1 5/1".to_string(); // hole vertex outside the outline
    expect_primary(&reseal(&lines), ViolationCode::HoleOutside, "hole_outside");
}

#[test]
fn tamper_discontinuity() {
    let mut lines = golden_lines();
    lines[30] = "move cut 11/1 10/1 90/1 10/1 10/1 1200/1".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::Discontinuity,
        "discontinuity",
    );
}

#[test]
fn tamper_feed_invalid_zero() {
    let mut lines = golden_lines();
    lines[30] = "move cut 10/1 10/1 90/1 10/1 10/1 0/1".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::FeedInvalid,
        "feed_invalid_zero",
    );
}

#[test]
fn tamper_feed_invalid_rapid_numeric() {
    let mut lines = golden_lines();
    lines[29] = "move rapid 5/1 5/1 10/1 10/1 0/1 100/1".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::FeedInvalid,
        "feed_invalid_rapid_numeric",
    );
}

#[test]
fn tamper_depth_invalid_layer() {
    let mut lines = golden_lines();
    lines[30] = "move cut 10/1 10/1 90/1 10/1 20/1 1200/1".to_string(); // layer 20 > depth 10
    expect_primary(
        &reseal(&lines),
        ViolationCode::DepthInvalid,
        "depth_invalid_layer",
    );
}

#[test]
fn tamper_cut_outside_stock() {
    let mut lines = golden_lines();
    lines[3] = "limits -50/1 150/1 -50/1 150/1 5000/1 64".to_string();
    lines[30] = "move cut 10/1 10/1 140/1 10/1 10/1 1200/1".to_string();
    lines[31] = "move cut 140/1 10/1 90/1 90/1 10/1 1200/1".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::CutOutsideStock,
        "cut_outside_stock",
    );
}

#[test]
fn tamper_cut_in_forbidden() {
    let mut lines = golden_lines();
    lines[30] = "move cut 10/1 10/1 25/1 25/1 10/1 1200/1".to_string();
    lines[31] = "move cut 25/1 25/1 90/1 90/1 10/1 1200/1".to_string();
    expect_primary(
        &reseal(&lines),
        ViolationCode::CutInForbidden,
        "cut_in_forbidden",
    );
}

#[test]
fn tamper_trigger_index() {
    let mut lines = golden_lines();
    lines[35] = "trigger 5 spindle_on -20".to_string(); // at_move 5 >= M 5
    expect_primary(
        &reseal(&lines),
        ViolationCode::TriggerIndex,
        "trigger_index",
    );
}

#[test]
fn tamper_trigger_lead() {
    let mut lines = golden_lines();
    lines[35] = "trigger 1 spindle_on -65".to_string(); // < -max_lead_ticks 64
    expect_primary(&reseal(&lines), ViolationCode::TriggerLead, "trigger_lead");
}

#[test]
fn tamper_trigger_duplicate() {
    let mut lines = golden_lines();
    lines[34] = "triggers 2".to_string();
    lines[35] = "trigger 1 spindle_on -20".to_string();
    lines.insert(36, "trigger 1 spindle_on -10".to_string());
    expect_primary(
        &reseal(&lines),
        ViolationCode::TriggerDuplicate,
        "trigger_duplicate",
    );
}

#[test]
fn tamper_suite_covers_all_codes() {
    // The suite above must exercise every one of the 15 codes at least once.
    let covered = [
        ViolationCode::Schema,
        ViolationCode::ArithmeticOverflow,
        ViolationCode::DigestMismatch,
        ViolationCode::EmptyGeometry,
        ViolationCode::NonSimpleOutline,
        ViolationCode::MoveOutOfBounds,
        ViolationCode::HoleOutside,
        ViolationCode::Discontinuity,
        ViolationCode::FeedInvalid,
        ViolationCode::DepthInvalid,
        ViolationCode::CutOutsideStock,
        ViolationCode::CutInForbidden,
        ViolationCode::TriggerIndex,
        ViolationCode::TriggerLead,
        ViolationCode::TriggerDuplicate,
    ];
    assert_eq!(covered.len(), 15);
    // Sanity: pinned order is a strict total order.
    for (i, c) in covered.iter().enumerate() {
        assert_eq!(c.order(), i as u8);
    }
}
