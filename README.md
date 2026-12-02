# Glasshouse (`vindex-java`)

[![CI](https://github.com/blomict/vindex-java/actions/workflows/ci.yml/badge.svg)](https://github.com/blomict/vindex-java/actions/workflows/ci.yml)
[![Conformance](https://github.com/blomict/vindex-java/actions/workflows/conformance.yml/badge.svg)](https://github.com/blomict/vindex-java/actions/workflows/conformance.yml)
[![Release](https://img.shields.io/github/v/release/blomict/vindex-java)](https://github.com/blomict/vindex-java/releases/latest)

A Java client for **transparency logs**: append-only public ledgers whose operators cannot
quietly change history, show different users different contents, or hide entries. Glasshouse
checks every one of those promises cryptographically instead of trusting the operator.

It implements the [C2SP](https://c2sp.org) specifications that modern logs are built on, up to
the draft **verifiable index** spec (`tlog-vindex`): searching a log with a proof that the answer
is complete, and auditing that the index itself was built honestly. I found no other Java
implementation of that spec.

## Install

Glasshouse needs Java 25. Download `glasshouse-<version>.zip` from the
[latest release](https://github.com/blomict/vindex-java/releases/latest), unzip it, and run
`bin/glasshouse` (`bin\glasshouse.bat` on Windows).

Every release is built by GitHub Actions from its tag and comes with a signed build provenance
attestation. To check that a zip is exactly what the workflow built from this repository:

```
gh attestation verify glasshouse-0.1.0.zip --repo blomict/vindex-java
```

The build is reproducible, so `./gradlew :cli:distZip` on the release tag gives a zip with the
same SHA-256 as the one in the release's `SHA256SUMS`.

## Try it

Verify Google's live [Android Mainline Modules Transparency Log](https://developers.google.com/android/binary_transparency/mainline_modules/overview)
(JDK 25 required):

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

In one run it checks:

- **Authenticity:** the log's Ed25519 signature on its latest checkpoint.
- **No split views:** cosignatures from two independent witnesses, operated by Google and
  Geomys, one of them post-quantum (ML-DSA-44). A witness only cosigns a checkpoint that is
  consistent with everything it saw before, so a log cannot show different users different
  histories.
- **No rewritten history:** a consistency proof between a checkpoint pinned in this repository
  and the live one.
- **Real entries:** every entry of the newest bundle, each with an inclusion proof against the
  checkpoint.

`glasshouse verify` does the same for any c2sp.org/tlog-tiles log. With `--state FILE` it
remembers the last checkpoint and fails with exit code 1 if the log ever rewrites it:

```
glasshouse verify --url https://log.example/ --log-key VKEY --witness VKEY --quorum 1 --state log.state
```

`glasshouse lookup` queries a c2sp.org/tlog-vindex verifiable index. It prints the matching keys
and their log entries only after proving that the answer is the index's latest witnessed state
and that no matching key or entry was left out:

```
glasshouse lookup --index https://index.example/ --output-log-key VKEY --witness VKEY --quorum 1 \
    --input-origin example.com/inputlog --prefix com.example.
```

`glasshouse audit` checks the index itself. A lookup only proves that the answer matches the
state the operator committed to; the auditor proves the states are true. It reads the whole input
log, derives every key with its own implementation of the mapping function, rebuilds every value
log and the prefix tree, and compares the result with each state in the output log. A false state
is reported with the output log entry that proves it:

```
glasshouse audit --output-log https://index.example/output/ --output-log-key VKEY \
    --witness VKEY --quorum 1 --input-log https://log.example/ --input-log-key VKEY
...
[ ok ] state 2: entries [0, 1500) give 234 keys and MPT root Hnopp41hbJRPvTrks5nh/kH9VWb8utV3bcXW53CR0kg=
[FAIL] state 3 commits to MPT root UUTnGqMN…, but input entries [0, 3000) map to jkfIgRnn…
       the operator published a false state: entry 3 of the output log at this checkpoint is the evidence
```

`glasshouse serve` runs an index of your own. It follows an input log, verifying every
checkpoint and entry, publishes each new state to an output log signed with a key from
`glasshouse keygen`, and serves `/keys`, `/values` and the output log under `/output/`. With
`--output-dir` it also writes the output log to disk as a static tiled log, and after a restart
it replays the input log and continues only if it reproduces its own last state exactly:

```
glasshouse keygen --name example.com/my-index --out output.key
glasshouse serve --input-log https://log.example/ --input-log-key VKEY \
    --output-key-file output.key --output-dir output-log
```

## Design

| Module | What it does | Specifications |
|---|---|---|
| `codec` | Canonical decimal and base64: one encoding per value, nothing else accepted | — |
| `merkle` | RFC 6962 hashing, inclusion and consistency proofs and their verification | RFC 6962, RFC 9162 |
| `note` | Signed notes, checkpoints, Ed25519 signatures, Ed25519 and ML-DSA-44 cosignatures | c2sp.org/signed-note, tlog-checkpoint, tlog-cosignature |
| `tiles` | Tile paths and entry bundles; proofs built from untrusted tiles and checked against a checkpoint | c2sp.org/tlog-tiles |
| `client` | HTTP access with mirror failover, and a trust policy of log keys plus a witness quorum | c2sp.org/tlog-tiles |
| `index` | Verifiable-index lookups over HTTP: prefix-tree proofs that a search result is complete, and paginated value logs | c2sp.org/tlog-vindex, tlog-proof |
| `auditor` | A clean-room index auditor: replays the input log through an independent mapping function and checks every published state | c2sp.org/tlog-vindex |
| `indexer` | An index server: follows a log, publishes each state to a signed output log, and answers key, prefix and value lookups with proofs over HTTP | c2sp.org/tlog-vindex, tlog-tiles, tlog-proof, signed-note |
| `cli` | The `glasshouse` command: `demo`, `verify`, `lookup`, `audit`, `serve` and `keygen` | — |

Principles that run through all of it:

- **Untrusted input is parsed strictly.** Every encoding must be the canonical one. Lenient
  parsers let two implementations disagree about the same bytes, and that disagreement is
  exactly where attacks hide. Where Go's reference implementation is laxer than the spec (tile
  levels above 63, the legacy `tile/data/` path, duplicate signatures), Glasshouse follows the
  spec, and tests pin each difference.
- **Verification fails closed, and the types prove it.** A `VerifiedNote` can only come from a
  `NoteVerifier`, and a `Checkpoint` only from a `VerifiedNote`. Code holding a checkpoint knows it
  was signed by a trusted key, as the spec requires.
- **Nothing from the network is trusted until checked.** Forged tiles can make a proof fail but
  never make a false claim pass. Response sizes are bounded after decompression, and redirects are
  refused because the spec forbids them.
- **No third-party runtime dependencies.** Ed25519 and ML-DSA-44 come from the JDK itself.

## How it is verified

The project's own tests are not enough evidence for cryptographic code, so the code is checked
against independent implementations and against itself:

- **Reference implementations.** Go test-vector generators in [`tools/`](tools) use the C2SP
  reference code (`golang.org/x/mod/sumdb`, `filippo.io/torchwood`, Go's `crypto/ed25519` and
  `crypto/mldsa`). Glasshouse matches them byte for byte: 1,174 Merkle proofs and 42 roots, every tile
  of the spec's 70,000-entry example, and signed notes with every signature type.
- **Differential testing against the reference index client.** A Go generator in
  [`tools/vindexgen`](tools/vindexgen) builds a verifiable index with the reference prefix tree
  (`filippo.io/torchwood/mpt`) and records 107 key and prefix lookups and 131 value pages, all
  accepted by the reference client in `transparency-dev/incubator`. Glasshouse gives the same
  results, and agrees with the reference on all 6,125 single-bit mutations of selected responses.
  Further tests replay valid responses against questions they do not answer, such as an absence
  proof for one key presented for another, or a prefix result with a key dropped.
- **Honest and false indexes.** [`tools/auditgen`](tools/auditgen) builds an index over a
  3,000-entry tiled log with the reference prefix tree, and serves it as a witnessed tiled output
  log, along with three false ones: a state over a forked input log, a state that files an entry
  under a key it does not contain, and a state that leaves one occurrence out. The auditor
  reproduces every honest root, also for an index that starts mid-log, and rejects each false
  index at exactly the false state.
- **Byte-identical to the reference.** Over the same log, the indexer publishes exactly the
  reference index's states, and its answers to 451 key and prefix lookups and all 846 values
  pages are byte for byte the responses built with the reference trie and accepted by the
  reference client. Random lookups are also checked by Glasshouse's own verifying client against
  a brute-force answer.
- **The spec's conformance harness.** On every change and weekly, CI runs the spec's own
  black-box test for index servers, the `hammer`, against `glasshouse serve`
  ([`tools/conformance`](tools/conformance)). It writes its own input log, computes every answer
  with an independent oracle, verifies thousands of lookups and the output log, and probes the
  HTTP error handling; one violation fails the build.
- **End to end.** `glasshouse serve` is checked by Glasshouse's own `lookup` and `audit` over
  HTTP, and every HTTP probe the spec's conformance harness documents (malformed and repeated
  parameters, percent-encoding, `+` as a plus sign, the 400, 404, 413 and 503 cases) has a test.
  Output log checkpoints are signed exactly as Go's `golang.org/x/mod/sumdb/note` signs them.
  Restart tests check that a server continues one history the auditor accepts, and refuses to
  continue when the input log forked or the mapping function or start index changed.
- **Wycheproof.** All 383 Ed25519 and ML-DSA-44 verification vectors give the same verdict in
  the JDK as in Go, including the 29 Ed25519 edge cases where implementations are allowed to
  differ.
- **Exhaustive checks** where the input space allows: Go's definition of a Unicode space for
  every code point, the auditor's word splitting against Go's `bytes.Fields` for every code point
  and every one- to three-byte sequence (16.8 million, including overlong and truncated UTF-8),
  every unused-bit pattern of short base64, and every single-bit flip in Ed25519 signatures and
  timestamps (one bit per byte for ML-DSA-44).
- **Mutation testing.** 61 security and proof rules in the `note`, `tiles`, `client`, `index`,
  `auditor` and `indexer` modules were broken on purpose, one at a time, to confirm a test catches
  each.
- **A live log.** The Android log above, with a snapshot of it committed as a regression
  fixture.
- **Build gates.** Error Prone and NullAway (JSpecify) with warnings as errors, google-java-format,
  and at least 95% line and 90% branch coverage per module. CI runs on Linux and Windows with
  pinned actions.

508 tests in total.

## Status

Complete for the current draft of the spec:

- [x] RFC 6962 Merkle proofs
- [x] Signed notes, checkpoints, Ed25519 and post-quantum ML-DSA-44 cosignatures
- [x] Tiled logs, from untrusted tiles
- [x] HTTP client with a witness-quorum trust policy
- [x] `glasshouse` command, verified against a live log
- [x] Verifiable index verification: key, prefix and value-log proofs (`tlog-vindex`)
- [x] Verifiable index HTTP client and `glasshouse lookup`
- [x] Clean-room auditor and `glasshouse audit`
- [x] Indexer: building states and proving key, prefix and value lookups
- [x] Index server: a signed output log and the HTTP endpoints, `glasshouse serve`
- [x] A persistent output log, so that a restarted server continues its history
- [x] The spec's conformance harness, run against `glasshouse serve` in CI
- [x] Reproducible releases with signed build provenance

Deliberately out of scope:

- **Running an operator's WebAssembly mapping function.** The reference server distributes its
  mapping function as WebAssembly. Glasshouse implements mapping functions from their prose
  definitions instead, as the spec's design notes ask of clean-room auditors: an auditor that
  ran the operator's own bytecode would share any bug or backdoor in it, and could not catch it.
- **Production storage.** The index lives in memory, with the output log on disk; the reference
  server's database-backed storage is for logs of billions of entries.

`tlog-vindex` is a draft, so the formats may still change; the conformance workflow runs weekly
to notice when they do.

## Building

Requires JDK 25. Gradle is provided by the wrapper.

```
./gradlew build
```

## License

Apache License 2.0.
