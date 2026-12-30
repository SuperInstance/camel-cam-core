# Changelog

All notable changes to this project will be documented in this file.

## 0.1.2 — 2026-12-30

### Fixed

Convex containment fast-path was unsound for non-simple stock polygons: consistent turn signs do not imply half-plane containment when the outline self-intersects. The fast path now requires polygon simplicity. Found by differential fuzzing against an independent oracle (100 disagreements / 50,000 pairs); all 5 repros now verdict-correct.
