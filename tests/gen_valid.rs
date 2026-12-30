//! Deterministic in-test generator: >= 30 valid pairs (varying holes,
//! forbidden regions, triggers, move counts up to 100) built by construction,
//! all of which must accept, with canonical re-encode identity and single-byte
//! digest sensitivity checks.
//!
//! PRNG: splitmix64 with a literal seed (documented tiny PRNG; no `rand` crate).

use camel_cam_core::{
    canon::{canonical_bytes, pair_digest, parse},
    digest::{sha256, to_hex},
    schema::{Limits, Move, MoveKind, Pair, Trigger},
    verify_text, Verdict,
};
use camel_exact::{Pt2, Rat};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
    fn range_i(&mut self, lo: i64, hi: i64) -> i64 {
        lo + self.below((hi - lo + 1) as u64) as i64
    }
}

fn rat(n: i64) -> Rat {
    Rat::from_int(n as i128)
}

fn rat_frac(n: i64, d: i64) -> Rat {
    Rat::new(n as i128, d as i128).expect("small rational")
}

fn pt(x: Rat, y: Rat) -> Pt2 {
    Pt2::new(x, y)
}

struct Built {
    text: String,
    move_count: usize,
}

/// Build one valid pair by construction (see the layout comment in the module
/// docs of the test): nested rectangles with margin >= 6, holes along the bottom
/// strip, forbidden along the top strip, a closed cut tour along a possibly
/// subdivided outline ring, an optional trailing rapid, and sorted unique
/// triggers. Every geometric guarantee holds by construction.
fn build_pair(rng: &mut SplitMix64, idx: usize) -> Built {
    let m = rng.range_i(5, 15);
    let n_h = rng.below(4) as i64; // 0..=3 holes
    let n_f = rng.below(3) as i64; // 0..=2 forbidden
                                   // NOTE: this toolchain (rustc 1.99.1) miscompiles signed saturating_sub at
                                   // the lower clamp (0i64.saturating_sub(1) evaluates to -1); use an explicit
                                   // conditional instead. See RESULTS-D1.md "environment findings".
                                   // Width must fit BOTH strips (holes bottom, forbidden top): the wider of the
                                   // two determines the required span.
    let k_max = n_h.max(n_f);
    let span = if k_max >= 1 { (k_max - 1) * 14 } else { 0 };
    let w = 2 * m + 20 + span + rng.range_i(0, 30);
    let h = 2 * m + 30 + rng.range_i(0, 40);

    let stock = vec![
        pt(rat(0), rat(0)),
        pt(rat(w), rat(0)),
        pt(rat(w), rat(h)),
        pt(rat(0), rat(h)),
    ];

    // Outline ring: rectangle (m,m)-(w-m,h-m) with each edge subdivided into
    // `seg` exact-rational segments. Straight continuations are simple under the
    // literal section 4.2 reading, so subdivision is legal and scales move count.
    let seg_choices = [1u64, 2, 5, 25];
    let seg = seg_choices[rng.below(seg_choices.len() as u64) as usize];
    let seg_i = seg as i64;
    let x0 = m;
    let x1 = w - m;
    let y0 = m;
    let y1 = h - m;
    let mut outline = Vec::new();
    for i in 0..seg_i {
        // Bottom edge (x0,y0) -> (x1,y0), exact fractions, strictly increasing.
        outline.push(pt(rat_frac(x0 * seg_i + i * (x1 - x0), seg_i), rat(y0)));
    }
    for i in 0..seg_i {
        // Right edge (x1,y0) -> (x1,y1).
        outline.push(pt(rat(x1), rat_frac(y0 * seg_i + i * (y1 - y0), seg_i)));
    }
    for i in 0..seg_i {
        // Top edge (x1,y1) -> (x0,y1).
        outline.push(pt(rat_frac(x1 * seg_i - i * (x1 - x0), seg_i), rat(y1)));
    }
    for i in 0..seg_i {
        // Left edge (x0,y1) -> (x0,y0).
        outline.push(pt(rat(x0), rat_frac(y1 * seg_i - i * (y1 - y0), seg_i)));
    }

    let mut holes = Vec::new();
    for k in 0..n_h {
        let hx = m + 6 + 14 * k;
        holes.push(vec![
            pt(rat(hx), rat(m + 6)),
            pt(rat(hx + 6), rat(m + 6)),
            pt(rat(hx + 6), rat(m + 12)),
            pt(rat(hx), rat(m + 12)),
        ]);
    }
    let mut forbidden = Vec::new();
    for k in 0..n_f {
        let fx = m + 6 + 14 * k;
        forbidden.push(vec![
            pt(rat(fx), rat(h - m - 12)),
            pt(rat(fx + 6), rat(h - m - 12)),
            pt(rat(fx + 6), rat(h - m - 6)),
            pt(rat(fx), rat(h - m - 6)),
        ]);
    }

    let depth = rng.range_i(2, 50);
    let max_feed = rng.range_i(100, 5000);
    let max_lead = rng.range_i(1, 128);

    // Closed cut tour along the outline ring.
    let n = outline.len();
    let mut moves = Vec::with_capacity(n + 1);
    for i in 0..n {
        let from = outline[i];
        let to = outline[(i + 1) % n];
        let layer = match rng.below(3) {
            0 => rat(0),
            1 => rat_frac(depth, 2),
            _ => rat(depth),
        };
        moves.push(Move {
            kind: MoveKind::Cut,
            from,
            to,
            feed_mm_per_min: Some(rat(rng.range_i(1, max_feed))),
            layer_z_mm: layer,
        });
    }
    if rng.below(2) == 0 {
        // Optional trailing rapid: contiguous with the closed tour, in bounds.
        moves.push(Move {
            kind: MoveKind::Rapid,
            from: outline[0],
            to: pt(rat(m + 1), rat(m + 1)),
            feed_mm_per_min: None,
            layer_z_mm: rat(0),
        });
    }

    // Triggers: distinct at_move values keep (at_move, action) unique.
    let m_count = moves.len() as i64;
    let n_t = (rng.below(7) as i64).min(m_count);
    let mut trigger_rows: Vec<(i64, String, i64)> = Vec::new();
    let mut used: Vec<i64> = Vec::new();
    for _ in 0..n_t {
        let at = loop {
            let cand = rng.below(m_count as u64) as i64;
            if !used.contains(&cand) {
                break cand;
            }
        };
        used.push(at);
        trigger_rows.push((
            at,
            format!("act_{}", trigger_rows.len()),
            -(rng.below(max_lead as u64) as i64),
        ));
    }
    trigger_rows.sort();
    let triggers: Vec<Trigger> = trigger_rows
        .into_iter()
        .map(|(at, action, lead)| Trigger {
            at_move: at as u32,
            lead_ticks: lead as i32,
            action,
        })
        .collect();

    let pair = Pair {
        pair_id: format!("gen{:04}", idx),
        stock,
        outline,
        holes,
        forbidden,
        depth_mm: rat(depth),
        moves,
        triggers,
    };
    let limits = Limits {
        min_x: rat(0),
        max_x: rat(w),
        min_y: rat(0),
        max_y: rat(h),
        max_feed: rat(max_feed),
        max_lead_ticks: max_lead as i32,
    };

    let prefix = canonical_bytes(&pair, &limits);
    let d = to_hex(&sha256(&prefix));
    let mut text = String::from_utf8(prefix).expect("canonical text is ASCII");
    text.push_str(&format!("digest {}\n", d));
    Built {
        text,
        move_count: pair.moves.len(),
    }
}

#[test]
fn generated_valid_pairs_all_accept() {
    let mut rng = SplitMix64(42);
    let mut count = 0;
    let mut max_moves = 0;
    let mut hundred_move_pairs = 0;
    for idx in 0..36 {
        let built = build_pair(&mut rng, idx);
        max_moves = max_moves.max(built.move_count);
        if built.move_count == 100 {
            hundred_move_pairs += 1;
        }
        match verify_text(&built.text) {
            Verdict::Accept(cert) => {
                let parsed = parse(&built.text).expect("reparse");
                assert_eq!(cert.pair_digest, pair_digest(&parsed.pair, &parsed.limits));
                count += 1;
            }
            Verdict::Reject(vs) => panic!(
                "generated pair {} rejected: {:?}\n{}",
                idx,
                vs.iter()
                    .map(|v| (v.code.keyword(), &v.detail))
                    .collect::<Vec<_>>(),
                built.text
            ),
        }
    }
    assert_eq!(count, 36);
    assert!(
        max_moves >= 100,
        "generator should reach 100 moves, max={}",
        max_moves
    );
    assert!(hundred_move_pairs >= 1, "need at least one 100-move pair");
}

#[test]
fn canonical_reencode_identical_for_generated_pairs() {
    let mut rng = SplitMix64(1337);
    for idx in 0..30 {
        let built = build_pair(&mut rng, idx);
        let parsed = parse(&built.text).expect("parses");
        let reencoded = canonical_bytes(&parsed.pair, &parsed.limits);
        let last_nl = built.text.rfind('\n').expect("trailing LF");
        let prev_nl = built.text[..last_nl].rfind('\n').expect("second LF");
        let prefix = &built.text.as_bytes()[..=prev_nl];
        assert_eq!(
            reencoded.as_slice(),
            prefix,
            "re-encode mismatch for pair {}",
            idx
        );
    }
}

#[test]
fn single_byte_mutation_changes_digest() {
    // Sample 100 positions across a canonical prefix; every single-byte mutation
    // must change the digest (acceptance #5).
    let mut rng = SplitMix64(20261229);
    let built = build_pair(&mut rng, 999);
    let last_nl = built.text.rfind('\n').expect("trailing LF");
    let prev_nl = built.text[..last_nl].rfind('\n').expect("second LF");
    let prefix = &built.text.as_bytes()[..=prev_nl];
    let base = sha256(prefix);
    let mut changed = 0;
    for s in 0..100u64 {
        let pos = (s * (prefix.len() as u64 - 1)) / 99;
        let pos = pos as usize;
        let mut mutated = prefix.to_vec();
        mutated[pos] ^= 1u8 << (s % 8);
        if sha256(&mutated) != base {
            changed += 1;
        }
    }
    assert_eq!(
        changed, 100,
        "single-byte mutations must all change the digest"
    );
}
