# Tools

The programs in this directory produce the test data that checks Glasshouse against independent
implementations. They are written in Go because the C2SP reference implementations are written
in Go. They are not part of the Glasshouse build, and Glasshouse does not depend on them at run
time. Their output is committed to the repository, so the Java tests run without Go.

| Tool | Reference implementation | Output |
|---|---|---|
| [`vectorgen`](vectorgen) | `golang.org/x/mod/sumdb/tlog` | RFC 6962 roots, inclusion proofs and consistency proofs |
| [`notegen`](notegen) | `golang.org/x/mod/sumdb/note`, `filippo.io/torchwood`, Go's `crypto/ed25519` and `crypto/mldsa` | Signed notes, checkpoints, cosignatures, and Wycheproof verdicts |
| [`tilegen`](tilegen) | `golang.org/x/mod/sumdb/tlog`, `filippo.io/torchwood` | Tiles, entry bundles and tile paths |
| [`vindexgen`](vindexgen) | `filippo.io/torchwood/mpt`, `transparency-dev/incubator/vindex/client` | Index responses, and the reference client's verdict on each response and on its mutations |
| [`auditgen`](auditgen) | `filippo.io/torchwood/mpt`, `transparency-dev/incubator/vindex/client` | An input log, one honest and several false indexes as tiled logs, and reference responses for the indexer |
| [`conformance`](conformance) | The specification's conformance harness (`hammer`) | A pass or a failure for `glasshouse serve`, run in CI |

## Regenerating the test data

Each generator documents its exact command at the top of its `main.go`. For example:

```
cd tools/vectorgen
go run . > ../../merkle/src/test/resources/com/blomict/vindex/merkle/go-tlog-vectors.txt
```

Every generator is deterministic: keys are derived from fixed seeds and timestamps are fixed, so
running it again produces byte-identical files. A difference after regeneration therefore means
that the reference implementation has changed its behaviour.

## Pinned versions

Each tool pins the exact versions of the reference implementations in its `go.mod`, and the
conformance script pins the harness in `run.sh`. The pins are deliberate: the committed test data
records what those versions did, and updating a pin means regenerating the data and reviewing
every difference. For that reason Dependabot does not manage these modules. A pin is updated by
hand, together with the data it produced.
