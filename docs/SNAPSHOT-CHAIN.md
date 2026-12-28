# Snapshot Chains (attos-snapshots)

## Hash linking

Each record's `hash` covers its parent hash and its own payload via
FNV-1a (64-bit). The record id is **not** hashed: identical content
under identical parents hashes identically, which makes duplicate
detection cheap. The genesis record's hash covers its payload only.

## Validation

`verify(leaf)` walks parent links back to genesis and recomputes every
link. A tampered ancestor breaks validation for **every** descendant —
the walk always reaches genesis, so the reported `BrokenLink(id)` is
the first (deepest) record whose stored hash disagrees.

## Forks

A parent may have several children. `fork_points()` returns ids with
more than one child, ascending. Forks make replay/rollback branching
possible: any child is a valid continuation of the shared ancestor.

## Determinism

FNV-1a with no seed and no platform entropy: the same chain built on
two machines hashes identically, so chains can be compared byte-for-
byte across runs.

## Conventions

- Fail closed: unknown parent, second genesis, and broken links are
  errors, never silent repairs.
- Model checks are not implementation proofs: a valid chain says the
  records agree with each other, not that any record is meaningful.
