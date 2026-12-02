# Changelog

All notable changes to Glasshouse. Versions follow [Semantic Versioning](https://semver.org); before
1.0, any minor version may change the API, as the `tlog-vindex` spec is itself a draft.

## Unreleased

- A security policy (`SECURITY.md`) describing what counts as a vulnerability and how to report
  one privately.
- The Gradle wrapper verifies the SHA-256 digest of the Gradle distribution it downloads.
- `tools/README.md` explains the reference generators, how to regenerate the test data, and why
  their versions are pinned by hand.
- Mutation testing with PIT (`./gradlew pitest`), run weekly in CI: 1,384 of 1,455 mutants in
  the eight library modules are detected. This replaces a figure for hand-made mutants that the
  repository could not reproduce. New tests close the gaps PIT found, among them the length prefix
  of entry bundle entries of 256 bytes or more.
- CI runs the spec's conformance harness, the `hammer`, against `glasshouse serve` on every
  change and weekly.

## 0.1.0 (2026-12-02)

The first release: a complete Java implementation of the draft C2SP verifiable index spec
(`tlog-vindex`), on top of the transparency log specs it builds on.

- **Transparency logs.** RFC 6962 Merkle proofs; signed notes and checkpoints with Ed25519
  signatures and Ed25519 and post-quantum ML-DSA-44 witness cosignatures; tiled logs read from
  untrusted tiles; an HTTP client with mirror failover and a witness-quorum trust policy.
- **Verifiable indexes.** A verifying client for key, prefix and value lookups; a clean-room
  auditor that replays the input log and checks every published state; an indexer and an HTTP
  index server with a signed output log that survives restarts.
- **The `glasshouse` command.** `demo`, `verify`, `lookup`, `audit`, `serve`, `keygen` and
  `version`.
- **Verified against the reference implementations.** Byte-identical responses and states to
  the reference prefix tree, agreement with the reference index client on 6,125 mutated
  responses, all 383 Wycheproof Ed25519 and ML-DSA-44 vectors, and a live Google transparency
  log.

Each release is built by GitHub Actions from its tag, with a SHA-256 checksum and a signed SLSA
build provenance attestation. The distribution zip is reproducible: building the tag yourself
gives the same checksum.
