//! Canonical encoding and strict parser for `camel/cam-pair@0`.
//!
//! Normative grammar: AGENT-PROMPTS.md section 4.1 (restated in `camel/SPEC.md`).
//! Non-canonical text is a [`ViolationCode::Schema`] error and is never silently
//! normalized. All rationals are parsed with [`camel_exact::Rat::parse_canonical`]
//! and bounded by [`RAT_LIMIT`] (fail-closed `ArithmeticOverflow`).

use camel_exact::{Pt2, Rat};

use crate::digest::sha256;
use crate::schema::{
    sort_violations, Limits, Move, MoveKind, Pair, ParsedPair, Trigger, Violation, ViolationCode,
    RAT_LIMIT, SCHEMA,
};

/// Serialize canonical lines 1-10 of the grammar (everything before the `digest`
/// line), each line LF-terminated. This is the byte range the pair digest commits
/// to.
///
/// Deviation note (recorded in SPEC.md): the signature takes `&Limits` in addition
/// to `&Pair` because the `limits` line is part of the canonical prefix; DESIGN
/// section 5.4's sketch omitted it.
/// Serialize canonical lines 1-10 of the grammar (everything before the `digest`
/// line), each line LF-terminated. This is the byte range the pair digest commits
/// to.
///
/// Deviation note (recorded in SPEC.md): the signature takes `&Limits` in addition
/// to `&Pair` because the `limits` line is part of the canonical prefix; DESIGN
/// section 5.4's sketch omitted it. The encoder writes directly into one buffer
/// (no per-rational String allocation) on the latency path.
pub fn canonical_bytes(pair: &Pair, limits: &Limits) -> Vec<u8> {
    let mut out = Vec::with_capacity(2048);
    let push_str = |out: &mut Vec<u8>, s: &str| out.extend_from_slice(s.as_bytes());

    push_str(&mut out, SCHEMA);
    out.push(b'\n');
    push_str(&mut out, "id ");
    push_str(&mut out, &pair.pair_id);
    out.push(b'\n');

    push_str(&mut out, "depth ");
    pair.depth_mm.write_canonical(&mut out);
    out.push(b'\n');

    push_str(&mut out, "limits ");
    limits.min_x.write_canonical(&mut out);
    out.push(b' ');
    limits.max_x.write_canonical(&mut out);
    out.push(b' ');
    limits.min_y.write_canonical(&mut out);
    out.push(b' ');
    limits.max_y.write_canonical(&mut out);
    out.push(b' ');
    limits.max_feed.write_canonical(&mut out);
    out.push(b' ');
    push_str(&mut out, &limits.max_lead_ticks.to_string());
    out.push(b'\n');

    let push_ring = |out: &mut Vec<u8>, ring: &[Pt2]| {
        for p in ring {
            p.x.write_canonical(out);
            out.push(b' ');
            p.y.write_canonical(out);
            out.push(b'\n');
        }
    };

    push_str(&mut out, "stock\n");
    push_ring(&mut out, &pair.stock);
    push_str(&mut out, "end\n");
    push_str(&mut out, "outline\n");
    push_ring(&mut out, &pair.outline);
    push_str(&mut out, "end\n");
    for h in &pair.holes {
        push_str(&mut out, "hole\n");
        push_ring(&mut out, h);
        push_str(&mut out, "end\n");
    }
    for f in &pair.forbidden {
        push_str(&mut out, "forbidden\n");
        push_ring(&mut out, f);
        push_str(&mut out, "end\n");
    }

    push_str(&mut out, "moves ");
    push_str(&mut out, &pair.moves.len().to_string());
    out.push(b'\n');
    for m in &pair.moves {
        match m.kind {
            MoveKind::Rapid => push_str(&mut out, "move rapid "),
            MoveKind::Cut => push_str(&mut out, "move cut "),
        }
        m.from.x.write_canonical(&mut out);
        out.push(b' ');
        m.from.y.write_canonical(&mut out);
        out.push(b' ');
        m.to.x.write_canonical(&mut out);
        out.push(b' ');
        m.to.y.write_canonical(&mut out);
        out.push(b' ');
        m.layer_z_mm.write_canonical(&mut out);
        out.push(b' ');
        match m.feed_mm_per_min {
            Some(f) => f.write_canonical(&mut out),
            None => out.push(b'-'),
        }
        out.push(b'\n');
    }

    push_str(&mut out, "triggers ");
    push_str(&mut out, &pair.triggers.len().to_string());
    out.push(b'\n');
    for t in &pair.triggers {
        push_str(&mut out, "trigger ");
        push_str(&mut out, &t.at_move.to_string());
        out.push(b' ');
        push_str(&mut out, &t.action);
        out.push(b' ');
        push_str(&mut out, &t.lead_ticks.to_string());
        out.push(b'\n');
    }
    out
}

/// SHA-256 digest of the canonical prefix (lines 1-10). The pair digest commits to
/// the whole pair including limits, not to the digest line.
pub fn pair_digest(pair: &Pair, limits: &Limits) -> [u8; 32] {
    sha256(&canonical_bytes(pair, limits))
}

/// True iff `s` is a non-negative decimal integer per section 4.1 (ASCII digits,
/// no `+`, no leading zeros except `0` itself).
fn is_uint(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !(s.len() > 1 && s.starts_with('0'))
}

/// True iff `s` is a signed decimal integer per section 4.1 (optional `-`, no `-0`,
/// no `+`, no leading zeros).
fn is_int(s: &str) -> bool {
    let d = match s.strip_prefix('-') {
        Some(d) => d,
        None => s,
    };
    is_uint(d) && !(s.starts_with('-') && d == "0")
}

/// True iff `s` matches `[A-Za-z0-9._-]{1,64}`.
fn is_pair_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// True iff `s` matches `[a-z][a-z0-9_]{0,31}`.
fn is_action(s: &str) -> bool {
    let mut it = s.bytes();
    match it.next() {
        Some(b) if b.is_ascii_lowercase() => {}
        _ => return false,
    }
    s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// True iff `s` is 64 lowercase hex digits.
fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Tokenize a line on single spaces into a fixed-size buffer (no per-line heap
/// allocation on the parse latency path). Returns the token count, or
/// `usize::MAX` when the line has more than 8 tokens — which fails every
/// field-count check below as a Schema error.
fn tokenize_line(line: &str) -> ([&str; 8], usize) {
    let mut buf = [""; 8];
    let mut n = 0;
    for t in line.split(' ') {
        if n == buf.len() {
            return (buf, usize::MAX);
        }
        buf[n] = t;
        n += 1;
    }
    (buf, n)
}

fn hex_val(b: u8) -> u8 {
    if b.is_ascii_digit() {
        b - b'0'
    } else {
        b - b'a' + 10
    }
}

/// Parse a canonical rational and apply the `RAT_LIMIT` bound. Pushes the right
/// violation on failure and returns `None`.
fn parse_rat_bound(s: &str, violations: &mut Vec<Violation>) -> Option<Rat> {
    match Rat::parse_canonical(s) {
        Ok(r) => {
            if r.num().unsigned_abs() > RAT_LIMIT as u128 || r.den() as u128 > RAT_LIMIT as u128 {
                violations.push(Violation {
                    code: ViolationCode::ArithmeticOverflow,
                    index: 0,
                    detail: format!("rational {} exceeds RAT_LIMIT", s),
                });
                None
            } else {
                Some(r)
            }
        }
        Err(camel_exact::ExactError::Malformed) => {
            violations.push(Violation {
                code: ViolationCode::Schema,
                index: 0,
                detail: format!("non-canonical rational '{}'", s),
            });
            None
        }
        Err(_) => {
            violations.push(Violation {
                code: ViolationCode::ArithmeticOverflow,
                index: 0,
                detail: format!("rational '{}' out of i128 range", s),
            });
            None
        }
    }
}

fn parse_point(line: &str, violations: &mut Vec<Violation>) -> Option<Pt2> {
    let (toks, ntok) = tokenize_line(line);
    if ntok != 2 {
        violations.push(Violation {
            code: ViolationCode::Schema,
            index: 0,
            detail: format!("point line '{}' must have exactly 2 fields", line),
        });
        return None;
    }
    let x = parse_rat_bound(toks[0], violations)?;
    let y = parse_rat_bound(toks[1], violations)?;
    Some(Pt2::new(x, y))
}

struct Parser<'a> {
    lines: Vec<&'a str>,
    pos: usize,
    violations: Vec<Violation>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.lines.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<&'a str> {
        let l = self.lines.get(self.pos).copied();
        if l.is_some() {
            self.pos += 1;
        }
        l
    }

    fn schema(&mut self, detail: impl Into<String>) {
        self.violations.push(Violation {
            code: ViolationCode::Schema,
            index: 0,
            detail: detail.into(),
        });
    }

    /// Consume a line that must be exactly `kw`.
    fn expect_keyword(&mut self, kw: &str) -> bool {
        match self.peek() {
            Some(l) if l == kw => {
                self.pos += 1;
                true
            }
            _ => {
                self.schema(format!(
                    "expected section '{}' at line {}, found {:?}",
                    kw,
                    self.pos + 1,
                    self.peek()
                ));
                false
            }
        }
    }

    /// Read a polygon ring until its `end` line.
    fn read_ring(&mut self) -> Option<Vec<Pt2>> {
        let mut ring = Vec::new();
        loop {
            match self.next() {
                Some("end") => return Some(ring),
                Some(line) => {
                    let p = parse_point(line, &mut self.violations)?;
                    ring.push(p);
                }
                None => {
                    self.schema("unterminated polygon section (missing 'end')");
                    return None;
                }
            }
        }
    }

    /// Parse `moves <M>` and consume exactly M move lines.
    fn read_moves(&mut self) -> Option<Vec<Move>> {
        let line = self.next()?;
        let (toks, ntok) = tokenize_line(line);
        if ntok != 2 || toks[0] != "moves" || !is_uint(toks[1]) {
            self.schema(format!("malformed 'moves' line '{}'", line));
            return None;
        }
        let m: u64 = toks[1].parse().unwrap_or(u64::MAX);
        if m > self.lines.len() as u64 {
            self.schema(format!("moves count {} exceeds remaining lines", m));
            return None;
        }
        let mut moves = Vec::with_capacity(m as usize);
        for _ in 0..m {
            let line = match self.next() {
                Some(l) => l,
                None => {
                    self.schema("move lines truncated");
                    return None;
                }
            };
            let (toks, ntok) = tokenize_line(line);
            if ntok != 8 || toks[0] != "move" {
                self.schema(format!("malformed move line '{}'", line));
                return None;
            }
            let kind = match toks[1] {
                "rapid" => MoveKind::Rapid,
                "cut" => MoveKind::Cut,
                _ => {
                    self.schema(format!("unknown move kind '{}' in '{}'", toks[1], line));
                    return None;
                }
            };
            let fx = parse_rat_bound(toks[2], &mut self.violations)?;
            let fy = parse_rat_bound(toks[3], &mut self.violations)?;
            let tx = parse_rat_bound(toks[4], &mut self.violations)?;
            let ty = parse_rat_bound(toks[5], &mut self.violations)?;
            let layer_z = parse_rat_bound(toks[6], &mut self.violations)?;
            let feed = if toks[7] == "-" {
                None
            } else {
                Some(parse_rat_bound(toks[7], &mut self.violations)?)
            };
            moves.push(Move {
                kind,
                from: Pt2::new(fx, fy),
                to: Pt2::new(tx, ty),
                feed_mm_per_min: feed,
                layer_z_mm: layer_z,
            });
        }
        Some(moves)
    }

    /// Parse `triggers <T>` and consume exactly T trigger lines; enforces the
    /// canonical row ordering of section 4.1 (Schema) and collects rows.
    fn read_triggers(&mut self) -> Option<Vec<Trigger>> {
        let line = self.next()?;
        let (toks, ntok) = tokenize_line(line);
        if ntok != 2 || toks[0] != "triggers" || !is_uint(toks[1]) {
            self.schema(format!("malformed 'triggers' line '{}'", line));
            return None;
        }
        let t: u64 = toks[1].parse().unwrap_or(u64::MAX);
        if t > self.lines.len() as u64 {
            self.schema(format!("triggers count {} exceeds remaining lines", t));
            return None;
        }
        let mut triggers = Vec::with_capacity(t as usize);
        for _ in 0..t {
            let line = match self.next() {
                Some(l) => l,
                None => {
                    self.schema("trigger lines truncated");
                    return None;
                }
            };
            let (toks, ntok) = tokenize_line(line);
            if ntok != 4 || toks[0] != "trigger" {
                self.schema(format!("malformed trigger line '{}'", line));
                return None;
            }
            if !is_uint(toks[1]) {
                self.schema(format!(
                    "trigger at_move '{}' not a canonical integer",
                    toks[1]
                ));
                return None;
            }
            let at_move: u64 = toks[1].parse().unwrap_or(u64::MAX);
            if at_move > u32::MAX as u64 {
                self.schema("trigger at_move out of u32 range");
                return None;
            }
            if !is_action(toks[2]) {
                self.schema(format!("trigger action '{}' malformed", toks[2]));
                return None;
            }
            if !is_int(toks[3]) {
                self.schema(format!("trigger lead_ticks '{}' malformed", toks[3]));
                return None;
            }
            let lead: i64 = toks[3].parse().unwrap_or(i64::MAX);
            if lead < i32::MIN as i64 || lead > i32::MAX as i64 {
                self.schema("trigger lead_ticks out of i32 range");
                return None;
            }
            triggers.push(Trigger {
                at_move: at_move as u32,
                lead_ticks: lead as i32,
                action: toks[2].to_string(),
            });
        }
        // Canonical ordering: (at_move asc, action asc bytewise, lead_ticks asc).
        for w in triggers.windows(2) {
            let a = &w[0];
            let b = &w[1];
            let ordered = (a.at_move, a.action.as_str(), a.lead_ticks)
                <= (b.at_move, b.action.as_str(), b.lead_ticks);
            if !ordered {
                self.schema(format!(
                    "trigger rows not sorted: ({}, {}) before ({}, {})",
                    a.at_move, a.action, b.at_move, b.action
                ));
                return None;
            }
        }
        Some(triggers)
    }
}

/// Strictly parse canonical `camel/cam-pair@0` text.
///
/// Returns every violation found at parse time (syntax, canonical form, section
/// order, counts, trigger ordering, limits sanity, `RAT_LIMIT` bound). Semantic
/// violations are the job of [`crate::verify::verify`].
pub fn parse(text: &str) -> Result<ParsedPair, Vec<Violation>> {
    let mut parser = Parser {
        lines: Vec::new(),
        pos: 0,
        violations: Vec::new(),
    };

    if !text.is_ascii() {
        parser.schema("file contains non-ASCII bytes");
        return Err(parser.violations);
    }
    if text.contains('\r') {
        parser.schema("file contains CR (LF line endings required)");
        return Err(parser.violations);
    }
    if !text.ends_with('\n') {
        parser.schema("missing trailing LF");
        return Err(parser.violations);
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    lines.pop(); // the empty piece after the final LF
    if lines.is_empty() {
        parser.schema("empty file");
        return Err(parser.violations);
    }
    for (i, l) in lines.iter().enumerate() {
        if l.is_empty() {
            parser.schema(format!("blank line at line {}", i + 1));
            return Err(parser.violations);
        }
        if l.starts_with(' ') || l.ends_with(' ') {
            parser.schema(format!("leading/trailing space at line {}", i + 1));
            return Err(parser.violations);
        }
        if !l.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            parser.schema(format!("non-printable byte at line {}", i + 1));
            return Err(parser.violations);
        }
    }
    parser.lines = lines;

    // Line 1: version.
    if parser.next() != Some(SCHEMA) {
        parser.schema("wrong or missing version line");
        return Err(parser.violations);
    }
    // Line 2: id.
    let line = match parser.next() {
        Some(l) => l,
        None => {
            parser.schema("file truncated after version line");
            return Err(parser.violations);
        }
    };
    let (toks, ntok) = tokenize_line(line);
    if ntok != 2 || toks[0] != "id" || !is_pair_id(toks[1]) {
        parser.schema(format!("malformed 'id' line '{}'", line));
        return Err(parser.violations);
    }
    let pair_id = toks[1].to_string();

    // Line 3: depth.
    let line = match parser.next() {
        Some(l) => l,
        None => {
            parser.schema("file truncated after id line");
            return Err(parser.violations);
        }
    };
    let (toks, ntok) = tokenize_line(line);
    if ntok != 2 || toks[0] != "depth" {
        parser.schema(format!("malformed 'depth' line '{}'", line));
        return Err(parser.violations);
    }
    let depth = match parse_rat_bound(toks[1], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };

    // Line 4: limits.
    let line = match parser.next() {
        Some(l) => l,
        None => {
            parser.schema("file truncated after depth line");
            return Err(parser.violations);
        }
    };
    let (toks, ntok) = tokenize_line(line);
    if ntok != 7 || toks[0] != "limits" || !is_uint(toks[6]) {
        parser.schema(format!("malformed 'limits' line '{}'", line));
        return Err(parser.violations);
    }
    let min_x = match parse_rat_bound(toks[1], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let max_x = match parse_rat_bound(toks[2], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let min_y = match parse_rat_bound(toks[3], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let max_y = match parse_rat_bound(toks[4], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let max_feed = match parse_rat_bound(toks[5], &mut parser.violations) {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let max_lead: u64 = toks[6].parse().unwrap_or(u64::MAX);
    if max_lead > i32::MAX as u64 {
        parser.schema("max_lead_ticks out of i32 range");
        return Err(parser.violations);
    }
    let limits = Limits {
        min_x,
        max_x,
        min_y,
        max_y,
        max_feed,
        max_lead_ticks: max_lead as i32,
    };
    // Limits sanity is Schema per section 4.1.
    if limits.min_x > limits.max_x {
        parser.schema("limits: min_x > max_x");
    }
    if limits.min_y > limits.max_y {
        parser.schema("limits: min_y > max_y");
    }
    if !limits.max_feed.is_pos() {
        parser.schema("limits: max_feed must be > 0");
    }

    // Sections.
    if !parser.expect_keyword("stock") {
        sort_violations(&mut parser.violations);
        return Err(parser.violations);
    }
    let stock = match parser.read_ring() {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    if !parser.expect_keyword("outline") {
        sort_violations(&mut parser.violations);
        return Err(parser.violations);
    }
    let outline = match parser.read_ring() {
        Some(r) => r,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let mut holes = Vec::new();
    while parser.peek() == Some("hole") {
        parser.pos += 1;
        match parser.read_ring() {
            Some(r) => holes.push(r),
            None => {
                sort_violations(&mut parser.violations);
                return Err(parser.violations);
            }
        }
    }
    let mut forbidden = Vec::new();
    while parser.peek() == Some("forbidden") {
        parser.pos += 1;
        match parser.read_ring() {
            Some(r) => forbidden.push(r),
            None => {
                sort_violations(&mut parser.violations);
                return Err(parser.violations);
            }
        }
    }
    let moves = match parser.read_moves() {
        Some(m) => m,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };
    let triggers = match parser.read_triggers() {
        Some(t) => t,
        None => {
            sort_violations(&mut parser.violations);
            return Err(parser.violations);
        }
    };

    // Digest line.
    let line = match parser.next() {
        Some(l) => l,
        None => {
            parser.schema("missing digest line");
            return Err(parser.violations);
        }
    };
    let (toks, ntok) = tokenize_line(line);
    if ntok != 2 || toks[0] != "digest" || !is_hex64(toks[1]) {
        parser.schema(format!("malformed 'digest' line '{}'", line));
        return Err(parser.violations);
    }
    let mut recorded = [0u8; 32];
    for (i, byte) in recorded.iter_mut().enumerate() {
        *byte = (hex_val(toks[1].as_bytes()[i * 2]) << 4) | hex_val(toks[1].as_bytes()[i * 2 + 1]);
    }
    if parser.peek().is_some() {
        parser.schema("trailing content after digest line");
        return Err(parser.violations);
    }

    let pair = Pair {
        pair_id,
        stock,
        outline,
        holes,
        forbidden,
        depth_mm: depth,
        moves,
        triggers,
    };
    if parser.violations.is_empty() {
        Ok(ParsedPair {
            pair,
            limits,
            recorded_digest: Some(recorded),
        })
    } else {
        sort_violations(&mut parser.violations);
        Err(parser.violations)
    }
}
