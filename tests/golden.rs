//! Golden valid pair tests (AGENT-PROMPTS.md section 4.3).

use camel_cam_core::{
    canon::{canonical_bytes, pair_digest, parse},
    digest::to_hex,
    schema::{Certificate, ViolationCode},
    verify::CHECKED,
    verify_text, Verdict, SCHEMA,
};

/// The normative golden pair, byte-exact (594 bytes including the trailing LF).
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

const GOLDEN_DIGEST_HEX: &str = "1bfe285084ddea5e1e03a8bcb095f28ffa9d8dcb67f6699376397e066aae0058";

#[test]
fn golden_text_is_byte_exact() {
    assert_eq!(GOLDEN.len(), 594);
    assert!(GOLDEN.ends_with('\n'));
    assert!(!GOLDEN.ends_with("\n\n"));
}

#[test]
fn golden_pair_accepts_with_spec_digest() {
    match verify_text(GOLDEN) {
        Verdict::Accept(cert) => {
            assert_eq!(cert.schema, SCHEMA);
            assert_eq!(to_hex(&cert.pair_digest), GOLDEN_DIGEST_HEX);
            assert_eq!(cert.checked, CHECKED.to_vec());
        }
        Verdict::Reject(vs) => panic!("golden pair rejected: {:?}", vs),
    }
}

#[test]
fn golden_digest_line_matches_recomputed() {
    let parsed = parse(GOLDEN).expect("golden parses");
    let d = pair_digest(&parsed.pair, &parsed.limits);
    assert_eq!(to_hex(&d), GOLDEN_DIGEST_HEX);
    assert_eq!(parsed.recorded_digest, Some(d));
}

#[test]
fn golden_canonical_reencode_is_byte_identical() {
    let parsed = parse(GOLDEN).expect("golden parses");
    let reencoded = canonical_bytes(&parsed.pair, &parsed.limits);
    // Prefix = everything before the final (digest) line.
    let last_nl = GOLDEN.rfind('\n').expect("trailing LF");
    let prev_nl = GOLDEN[..last_nl].rfind('\n').expect("second-to-last LF");
    let prefix = &GOLDEN.as_bytes()[..=prev_nl];
    assert_eq!(reencoded.as_slice(), prefix);
}

#[test]
fn golden_certificate_shape() {
    let parsed = parse(GOLDEN).expect("golden parses");
    let v = camel_cam_core::verify(&parsed.pair, &parsed.limits);
    match v {
        Verdict::Accept(Certificate {
            schema,
            pair_digest,
            checked,
        }) => {
            assert_eq!(schema, SCHEMA);
            assert_eq!(to_hex(&pair_digest), GOLDEN_DIGEST_HEX);
            assert_eq!(
                checked,
                vec![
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
                ]
            );
        }
        Verdict::Reject(vs) => panic!("golden rejected: {:?}", vs),
    }
}

#[test]
fn golden_parse_yields_expected_struct() {
    let parsed = parse(GOLDEN).expect("golden parses");
    assert_eq!(parsed.pair.pair_id, "p0001");
    assert_eq!(parsed.pair.stock.len(), 4);
    assert_eq!(parsed.pair.outline.len(), 4);
    assert_eq!(parsed.pair.holes.len(), 1);
    assert_eq!(parsed.pair.forbidden.len(), 1);
    assert_eq!(parsed.pair.moves.len(), 5);
    assert_eq!(parsed.pair.triggers.len(), 1);
    assert_eq!(parsed.pair.triggers[0].action, "spindle_on");
    assert_eq!(parsed.pair.triggers[0].lead_ticks, -20);
    assert_eq!(parsed.limits.max_lead_ticks, 64);
    // ViolationCode keyword sanity (used by the CLI).
    assert_eq!(ViolationCode::Schema.keyword(), "Schema");
}
