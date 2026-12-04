# Changelog

Notable changes to `ao_idents` are recorded here. The crate is
pre-alpha: there are no tagged releases yet, the public API may
change without notice until v0.1.0, and consumers pin by git tag
(AGENTS.md, section 8).

## Unreleased

Move to `curve25519-dalek 5.1` (ADR-0003): `ed25519-dalek 3`,
`x25519-dalek 3`, `rand_core 0.10`, `sha2 0.11`, `hkdf 0.13`, and snow
0.10.3, with the MSRV raised to Rust 1.87. This clears RUSTSEC-2026-0620
and RUSTSEC-2026-0626. Breaking: RNG bounds are now `rand_core` 0.10
(`CryptoRng` or `Rng`); callers passing a `rand_core` 0.6 generator must
switch. Suite v1, every encoding and every domain string are unchanged,
and all pinned vectors still match.

Initial implementation of the full `IDN-00` to `IDN-20` backlog:
identity derivation, context-separated signatures, the `KeyStore`
seam, identity cards and QR text, sealed and multi-recipient
messages, signed public blobs, rotating tags, the contact book,
the replay guard, passphrase-encrypted backup, the Noise XX hop
handshake, prekeys and X3DH initial agreement, key rotation and
revocation, sender-key group encryption, known-answer vectors and
property tests, and the threat model.

Added for aoMesh's `MeshHello` (MSH-07): `compute_node_id` and
`verify_signing_pk` are public raw-key seams, and
`aoheyra/mesh/v1/hello` is registered in the ADR-0001 domain table.

Added for aoMesh's hop encryption (IDN-14/MSH-26): card-hash-pinned
handshake constructors, the `EntropySource` / `RngAdapter` RNG seam
(no new runtime dependency), and the bounded host-owned `HopSessions`
table with typed missing-session, closed-session and bad-frame errors.
The Control/Data byte contract and cleartext fallback rule are in
`docs/host-integration.md` and registered in ADR-0001; the existing
full-card handshake API remains available.

Breaking API changes are listed here once a tag exists.
