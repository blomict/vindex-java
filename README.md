# Glasshouse (`vindex-java`)

[![CI](https://github.com/blomict/vindex-java/actions/workflows/ci.yml/badge.svg)](https://github.com/blomict/vindex-java/actions/workflows/ci.yml)
[![Conformance](https://github.com/blomict/vindex-java/actions/workflows/conformance.yml/badge.svg)](https://github.com/blomict/vindex-java/actions/workflows/conformance.yml)
[![Release](https://img.shields.io/github/v/release/blomict/vindex-java)](https://github.com/blomict/vindex-java/releases/latest)

Glasshouse is a Java implementation of the client, auditor and server roles for **transparency
logs**. A transparency log is an append-only public record whose operator cannot quietly alter
its history, show different users different contents, or withhold entries. Glasshouse does not
take the operator's word for any of these properties. It verifies each of them cryptographically.

The project implements the [C2SP](https://c2sp.org) specifications on which modern transparency
logs are built, up to and including the draft **verifiable index** specification
(`tlog-vindex`). A verifiable index makes a log searchable and proves that every search result is
complete. Glasshouse can also audit such an index to establish that the operator built it
honestly. To the author's knowledge, no other Java implementation of this specification exists.

## Security model

Glasshouse assumes that the log operator, the index operator and the network may all be
malicious. A single verification run establishes the following:

- **Authenticity.** The log's latest checkpoint carries a valid Ed25519 signature from the log's
  key.
- **No split views.** The checkpoint is cosigned by independent witnesses: in the demonstration
  below, two witnesses operated by Google and by Geomys, one of which signs with the post-quantum
  algorithm ML-DSA-44. A witness cosigns a checkpoint only if it is consistent with every
  checkpoint the witness has seen before, so a log cannot present different histories to
  different users.
- **No rewritten history.** A consistency proof links a checkpoint pinned in this repository to
  the current one.
- **Genuine entries.** Each entry is checked against the checkpoint with an inclusion proof.

For verifiable indexes, the guarantees extend further. A lookup proves that its answer reflects
the index's latest witnessed state and that no matching key or entry was omitted. An audit goes
one step beyond that and proves that each published state is a correct index of the input log.

## Installation

Glasshouse requires Java 25. Download `glasshouse-<version>.zip` from the
[latest release](https://github.com/blomict/vindex-java/releases/latest), extract it, and run
`bin/glasshouse` (`bin\glasshouse.bat` on Windows).

Every release is built by GitHub Actions from its tag and is accompanied by a signed build
provenance attestation. The following command confirms that a downloaded archive is exactly the
artifact the workflow built from this repository:

```
gh attestation verify glasshouse-0.1.0.zip --repo blomict/vindex-java
```

The build is reproducible. Running `./gradlew :cli:distZip` on a release tag produces an archive
with the same SHA-256 digest as the one listed in that release's `SHA256SUMS` file.

## Usage

### Verifying a live log

The `demo` command verifies Google's
[Android Mainline Modules Transparency Log](https://developers.google.com/android/binary_transparency/mainline_modules/overview).
To run it from source (JDK 25 required):

```
./gradlew :cli:installDist
cli/build/install/glasshouse/bin/glasshouse demo        # Windows: cli\build\install\glasshouse\bin\glasshouse.bat demo
```

```
Android Mainline Modules Transparency Log, https://www.gstatic.com/android/binary_transparency/mainline/2026/02/
[ ok ] pinned checkpoint of 2026-12-02 verified: 1398 entries
[ ok ] signed by log     android.transparency.goog/mainline/modules/2026/1 (Ed25519)
[ ok ] cosigned by witness staging.witness.transparency.goog/ring-any-bells (Ed25519, 2026-12-02T08:16:03Z)
[ ok ] cosigned by witness staging.witness.transparency.goog/ring-any-bells (ML-DSA-44, post-quantum, 2026-12-02T08:16:03Z)
[ ok ] cosigned by witness witness.navigli.sunlight.geomys.org (Ed25519, 2026-12-02T08:16:04Z)
[ ok ] latest checkpoint accepted: signed by the log and cosigned by at least 2 witnesses
[ ok ] no new entries since the pinned checkpoint, and the same root hash
[ ok ] verified all 118 entries of the newest bundle against the checkpoint; the last ones:
       #1395  com.google.mainline.go.primary version 373530000, APK SHA-256 9eeb5a67...
       #1396  com.google.android.modulemetadata version 370442000, APK SHA-256 ef977ccc...
       #1397  com.google.android.modulemetadata version 370442100, APK SHA-256 356898f7...
```

This single run performs every check listed under [Security model](#security-model). The
consistency proof connects the checkpoint pinned in this repository to the live checkpoint, and
each entry of the newest bundle is verified with its own inclusion proof.

### Monitoring any tiled log

The `verify` command performs the same checks for any c2sp.org/tlog-tiles log. With
`--state FILE`, it records the last verified checkpoint and exits with code 1 if the log ever
rewrites that history:

```
glasshouse verify --url https://log.example/ --log-key VKEY --witness VKEY --quorum 1 --state log.state
```

### Querying a verifiable index

The `lookup` command queries a c2sp.org/tlog-vindex verifiable index. It prints the matching keys
and their log entries only after it has proved two things: that the answer corresponds to the
index's latest witnessed state, and that no matching key or entry was left out.

```
glasshouse lookup --index https://index.example/ --output-log-key VKEY --witness VKEY --quorum 1 \
    --input-origin example.com/inputlog --prefix com.example.
```

### Auditing an index

The `audit` command checks the index itself. A lookup proves only that an answer matches the
state the operator committed to. The auditor proves that those states are correct. It reads the
entire input log, derives every key with its own implementation of the mapping function, rebuilds
every value log and the prefix tree, and compares the result with each state in the output log.
A false state is reported together with the output log entry that serves as evidence:

```
glasshouse audit --output-log https://index.example/output/ --output-log-key VKEY \
    --witness VKEY --quorum 1 --input-log https://log.example/ --input-log-key VKEY
...
[ ok ] state 2: entries [0, 1500) give 234 keys and MPT root Hnopp41hbJRPvTrks5nh/kH9VWb8utV3bcXW53CR0kg=
[FAIL] state 3 commits to MPT root UUTnGqMN..., but input entries [0, 3000) map to jkfIgRnn...
       the operator published a false state: entry 3 of the output log at this checkpoint is the evidence
```

### Operating an index

The `serve` command runs an index server. It follows an input log and verifies every checkpoint
and entry it receives. It publishes each new state to an output log, signed with a key created
by `glasshouse keygen`, and serves the `/keys` and `/values` endpoints together with the output
log under `/output/`. With `--output-dir`, the output log is also written to disk as a static
tiled log. After a restart, the server replays the input log and resumes only if it reproduces
its own last published state exactly.

```
glasshouse keygen --name example.com/my-index --out output.key
glasshouse serve --input-log https://log.example/ --input-log-key VKEY \
    --output-key-file output.key --output-dir output-log
```

## Design

| Module | Responsibility | Specifications |
|---|---|---|
| `codec` | Canonical decimal and base64 encoding: exactly one encoding per value, and no other is accepted | None |
| `merkle` | RFC 6962 hashing, and the construction and verification of inclusion and consistency proofs | RFC 6962, RFC 9162 |
| `note` | Signed notes, checkpoints, Ed25519 signatures, and Ed25519 and ML-DSA-44 cosignatures | c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature |
| `tiles` | Tile paths and entry bundles, with proofs built from untrusted tiles and checked against a checkpoint | c2sp.org/tlog-tiles |
| `client` | HTTP access with mirror failover, and a trust policy of log keys and a witness quorum | c2sp.org/tlog-tiles |
| `index` | Verifiable index lookups over HTTP: prefix tree proofs that a search result is complete, and paginated value logs | c2sp.org/tlog-vindex, tlog-proof |
| `auditor` | A clean-room index auditor that replays the input log through an independent mapping function and checks every published state | c2sp.org/tlog-vindex |
| `indexer` | An index server that follows a log, publishes each state to a signed output log, and answers key, prefix and value lookups with proofs over HTTP | c2sp.org/tlog-vindex, tlog-tiles, tlog-proof, signed-note |
| `cli` | The `glasshouse` command: `demo`, `verify`, `lookup`, `audit`, `serve` and `keygen` | None |

The following principles apply throughout the code base.

**Untrusted input is parsed strictly.** Every encoding must be the canonical one. Lenient parsers
allow two implementations to interpret the same bytes differently, and such disagreements are a
well-known source of vulnerabilities. Where Go's reference implementation is more permissive than
the specification (tile levels above 63, the legacy `tile/data/` path, duplicate signatures),
Glasshouse follows the specification, and each difference is recorded in a test.

**Verification fails closed, and the type system enforces it.** A `VerifiedNote` can only be
obtained from a `NoteVerifier`, and a `Checkpoint` only from a `VerifiedNote`. Any code that holds
a checkpoint can therefore rely on it having been signed by a trusted key, as the specification
requires.

**Nothing received over the network is trusted before it is checked.** Forged tiles can cause a
proof to fail, but they can never cause a false claim to be accepted. Response sizes are bounded
after decompression, and redirects are refused because the specification forbids them.

**There are no third-party runtime dependencies.** Ed25519 and ML-DSA-44 are provided by the JDK
itself, which keeps the trusted code base small and the supply chain short.

## Verification

For cryptographic code, a project's own tests are not sufficient evidence of correctness.
Glasshouse is therefore checked against independent implementations, against the specification's
own conformance harness, and against itself.

**Reference implementations.** Test vector generators in [`tools/`](tools), written in Go, use
the C2SP reference code (`golang.org/x/mod/sumdb`, `filippo.io/torchwood`, and Go's
`crypto/ed25519` and `crypto/mldsa`). Glasshouse reproduces their output byte for byte: 1,174
Merkle proofs and 42 roots, every tile of the specification's 70,000-entry example, and signed
notes with every signature type.

**Differential testing against the reference index client.** The generator in
[`tools/vindexgen`](tools/vindexgen) builds a verifiable index with the reference prefix tree
(`filippo.io/torchwood/mpt`) and records 107 key and prefix lookups and 131 value pages, all of
which the reference client in `transparency-dev/incubator` accepts. Glasshouse produces the same
results, and it reaches the same verdict as the reference client on all 6,125 single-bit
mutations of selected responses. Further tests replay valid responses against questions they do
not answer, such as an absence proof for one key presented for another, or a prefix result from
which a key has been removed.

**Honest and false indexes.** The generator in [`tools/auditgen`](tools/auditgen) builds an
index over a 3,000-entry tiled log with the reference prefix tree and serves it as a witnessed
tiled output log. It also produces three false indexes: one whose state is based on a forked
input log, one that files an entry under a key the entry does not contain, and one that omits a
single occurrence. The auditor reproduces every honest root, including that of an index starting
partway through the log, and rejects each false index at precisely the false state.

**Byte-identical output.** Given the same log, the indexer publishes exactly the reference
index's states. Its answers to 451 key and prefix lookups and to all 846 value pages are
identical, byte for byte, to the responses built with the reference prefix tree and accepted by
the reference client. Glasshouse's own verifying client additionally checks random lookups
against a brute-force answer.

**The specification's conformance harness.** On every change, and weekly, continuous integration
runs the `hammer`, the specification's own black-box test for index servers, against
`glasshouse serve` (see [`tools/conformance`](tools/conformance)). The harness writes its own
input log, computes every expected answer with an independent oracle, verifies thousands of
lookups as well as the output log, and probes the server's HTTP error handling. A single
violation fails the build.

**End-to-end testing.** `glasshouse serve` is exercised over HTTP by Glasshouse's own `lookup`
and `audit` commands. Every HTTP probe documented by the conformance harness has its own test:
malformed and repeated parameters, percent-encoding, `+` as a literal plus sign, and the 400,
404, 413 and 503 responses. Output log checkpoints are signed exactly as Go's
`golang.org/x/mod/sumdb/note` signs them. Restart tests confirm that a server continues a single
history that the auditor accepts, and that it refuses to continue if the input log has forked or
if the mapping function or start index has changed.

**Wycheproof.** All 383 Ed25519 and ML-DSA-44 verification vectors produce the same verdict in
the JDK as in Go, including the 29 Ed25519 edge cases on which implementations are permitted to
differ.

**Exhaustive checks** are used wherever the input space allows. They cover Go's definition of a
Unicode space for every code point; the auditor's word splitting compared with Go's
`bytes.Fields` for every code point and every one- to three-byte sequence (16.8 million, including
overlong and truncated UTF-8); every unused-bit pattern of short base64; and every single-bit
flip in Ed25519 signatures and timestamps (one bit per byte for ML-DSA-44).

**Mutation testing.** [PIT](https://pitest.org), the standard mutation testing tool for Java,
makes small changes to the production code of the eight library modules (inverted conditions,
shifted boundaries, removed calls, altered return values) and checks that the tests detect each
one. Of 1,455 mutants, 1,384 are detected:

| Module | Detected | Score |
|---|---|---|
| `codec` | 30 of 30 | 100% |
| `merkle` | 108 of 112 | 96% |
| `note` | 207 of 215 | 96% |
| `tiles` | 189 of 192 | 98% |
| `client` | 40 of 42 | 95% |
| `index` | 365 of 386 | 95% |
| `auditor` | 133 of 141 | 94% |
| `indexer` | 312 of 337 | 93% |
| **Total** | **1,384 of 1,455** | **95%** |

Many of the 71 surviving mutants are equivalent: they cannot change any result, such as a
boundary on a byte value that no white space character starts with. Every survivor is listed in
the report. Running `./gradlew pitest` reproduces these figures, and CI runs it weekly and
publishes the reports. The `cli` module is excluded, because its tests start real servers; its
behaviour is covered by the end-to-end tests above.

**A live log.** The Android log shown above is verified directly, and a snapshot of it is
committed as a regression fixture.

**Build gates.** Every build runs Error Prone and NullAway (in JSpecify mode) with warnings
treated as errors, enforces google-java-format, and requires at least 95% line coverage and 90%
branch coverage in every module. Continuous integration runs on Linux and Windows, with all
GitHub Actions pinned to full commit hashes and the Gradle distribution pinned to its SHA-256
digest.

The test suite contains 511 tests in total.

## Status

The implementation is complete for the current draft of the specification:

- [x] RFC 6962 Merkle proofs
- [x] Signed notes, checkpoints, and Ed25519 and post-quantum ML-DSA-44 cosignatures
- [x] Tiled logs, read from untrusted tiles
- [x] HTTP client with a witness quorum trust policy
- [x] The `glasshouse` command, verified against a live log
- [x] Verifiable index verification: key, prefix and value log proofs (`tlog-vindex`)
- [x] Verifiable index HTTP client and `glasshouse lookup`
- [x] Clean-room auditor and `glasshouse audit`
- [x] Indexer: building states and proving key, prefix and value lookups
- [x] Index server with a signed output log and HTTP endpoints, `glasshouse serve`
- [x] A persistent output log, so that a restarted server continues its history
- [x] The specification's conformance harness, run against `glasshouse serve` in CI
- [x] Reproducible releases with signed build provenance
- [x] Mutation testing with PIT, run weekly in CI

The following are deliberately out of scope.

**Executing an operator's WebAssembly mapping function.** The reference server distributes its
mapping function as WebAssembly. Glasshouse instead implements mapping functions from their prose
definitions, as the specification's design notes recommend for clean-room auditors. An auditor
that executed the operator's own bytecode would inherit any defect or backdoor in it, and would
therefore be unable to detect one.

**Production-scale storage.** The index is held in memory and the output log is stored on disk.
The reference server's database-backed storage is intended for logs of billions of entries.

Because `tlog-vindex` is still a draft, its formats may change. The conformance workflow runs
weekly so that any such change is detected promptly.

## Building

Building requires JDK 25. Gradle is provided by the wrapper.

```
./gradlew build
```

## Reporting vulnerabilities

Please report security problems privately, as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the Apache License, Version 2.0.
