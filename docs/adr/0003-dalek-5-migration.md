# ADR-0003: Move to curve25519-dalek 5.1 for RUSTSEC-2026-0620 and RUSTSEC-2026-0626

- **Status:** proposed, pending sign-off by a reviewer other than the author (AGENTS.md section 1.2)
- **Date:** 2026-12-04
- **Related:** IDN-21 (issue 60), ADR-0001 (suite v1 is unchanged), IDN-13 (snow), IDN-14 (RNG seam)

## Context

`cargo deny check` fails on two advisories reached through this crate:

- RUSTSEC-2026-0626 in `snow 0.10.0` (handshake rollback does not restore the
  cipher state). Fixed in snow 0.10.2 and later, which require Rust 1.87.
- RUSTSEC-2026-0620 in `curve25519-dalek` up to 5.0.0 (incorrect scalar
  multiplication on the AVX-512 backend). Patched in 5.1.0. This crate reached
  4.1.3 through `ed25519-dalek 2`, `x25519-dalek 2` and `snow 0.10.0`.

On a stable compiler 4.1.3 cannot select the affected backend; it needs
nightly plus AVX-512 CPU features. The exposure of a stable build is therefore
nil, but the gate is red and a nightly or downstream build could be affected.

## Options

| Option | Security | Correctness and API | Maintenance |
|---|---|---|---|
| A. Ignore RUSTSEC-2026-0620 in `deny.toml` with a tracking issue | Relies on every consumer building on stable; does not fix 0626 on its own | No code change | Ignore must be revisited; AGENTS.md section 1.1 forbids security shortcuts |
| B. Raise the MSRV only (snow 0.10.3) | Fixes 0626; 0620 stays through `ed25519-dalek 2` and `x25519-dalek 2` | No API change | Gate stays red |
| C. Move to `ed25519-dalek 3`, `x25519-dalek 3`, `snow 0.10.3` on `curve25519-dalek 5.1` (chosen) | Fixes both advisories at the cause | Public RNG bounds move from `rand_core` 0.6 to 0.10; suite, encodings and domain strings unchanged | One curve25519 line in the tree; all three crates are the maintained dalek and Noise releases |

## Decision

Option C. Dependencies change as follows; every one is from the vetted list
(dalek, RustCrypto, snow):

| Crate | Before | After |
|---|---|---|
| `ed25519-dalek` | 2 | 3 |
| `x25519-dalek` | 2 | 3 |
| `rand_core` | 0.6 | 0.10 |
| `sha2` | 0.10 | 0.11 |
| `hkdf` | 0.12 | 0.13 |
| `snow` | 0.10.0 (resolved) | 0.10.3 (resolved) |
| MSRV | 1.85 | 1.87 |

`chacha20poly1305 0.10` and `argon2 0.5` are unchanged: neither carries an
advisory, and moving them is a separate reviewed change. They leave duplicate
`aead`, `digest` and `rand_core 0.6` (via `password-hash`) versions in the
tree, which `deny.toml` reports as warnings only.

Public API: every `R: RngCore + CryptoRng` bound becomes `R: CryptoRng` and
every `R: RngCore` bound becomes `R: Rng`, both from `rand_core` 0.10, where
`CryptoRng` implies `Rng`. The required strength of each bound is unchanged.
The handshake's `EntropySource` blanket implementation now covers
`rand_core` 0.10 `Rng`; `RngAdapter` still bridges aoMesh's 0.9 generator.
Callers that pass a `rand_core` 0.6 generator (for example `rand 0.8`'s
`StdRng`) must move to a 0.10 generator.

## Evidence

- Every integration test passes unchanged, including the pinned known-answer
  vectors (identity derivation, signatures, sealed and multi-recipient
  messages, prekeys, groups, tags, backup, handle). The deterministic test
  generator emits the same splitmix64 byte stream on the new trait line, so a
  matching vector proves the primitives produce byte-identical output.
- `cargo deny check` passes with no advisory.

## Consequences

- aoMesh and aoheyra must update their RNG types when they move to this
  revision; aoMesh's sealing streams use `rand 0.8` today.
- Revisit `chacha20poly1305 0.11` and `argon2 0.6` together in a later change
  to remove the duplicate RustCrypto versions.
