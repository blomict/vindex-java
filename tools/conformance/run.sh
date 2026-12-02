#!/usr/bin/env bash
# Runs the tlog-vindex conformance harness against `glasshouse serve`.
#
# The harness (the "hammer", github.com/transparency-dev/incubator/vindex/cmd/hammer) is the
# spec's black-box test for index servers in any language. It serves its own input log of
# synthetic entries, computes every expected answer with a pure-Go oracle, and drives the
# server with verified key, prefix and value lookups and with malformed requests; it also
# follows the server's output log. Any invariant violation fails the run.
#
# Run it as `bash tools/conformance/run.sh` from the repository root. Needs Go, Java 25, and the
# distribution from `./gradlew :cli:installDist`. Linux or macOS
# only: the hammer's input log storage uses POSIX file locks.
set -euo pipefail

# The spec's editor's copy moves; this pins the harness to a known commit.
HAMMER_VERSION="v0.1.1-0.20261201115204-a800525bc447"
WRITE_GOAL="${WRITE_GOAL:-10000}"
RUNTIME="${RUNTIME:-4m}"

glasshouse="${GLASSHOUSE:-cli/build/install/glasshouse/bin/glasshouse}"
work="$(mktemp -d)"
serve_pid=""

finish() {
  status=$?
  if [ -n "$serve_pid" ]; then
    kill "$serve_pid" 2>/dev/null || true
    wait "$serve_pid" 2>/dev/null || true
  fi
  if [ "$status" -ne 0 ] && [ -f "$work/serve.log" ]; then
    echo "--- last lines of glasshouse serve ---"
    tail -n 50 "$work/serve.log"
  fi
  if [ -n "${CONFORMANCE_LOGS:-}" ]; then
    mkdir -p "$CONFORMANCE_LOGS"
    cp "$work"/*.log "$CONFORMANCE_LOGS"/ 2>/dev/null || true
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap finish EXIT

echo "Installing the hammer at $HAMMER_VERSION"
GOBIN="$work/bin" go install "github.com/transparency-dev/incubator/vindex/cmd/hammer@$HAMMER_VERSION"

verifier_key() { sed -n 's/^Verifier key: //p'; }
input_vkey="$("$glasshouse" keygen --name example.com/hammer/inputlog --out "$work/input.key" | verifier_key)"
output_vkey="$("$glasshouse" keygen --name example.com/glasshouse/conformance --out "$work/output.key" | verifier_key)"

# The hammer's raw leaves are filed under the first word of each line, so --map first-field.
"$glasshouse" serve \
  --input-log http://127.0.0.1:8085/ \
  --input-log-key "$input_vkey" \
  --output-key-file "$work/output.key" \
  --output-dir "$work/output-log" \
  --map first-field \
  --listen 127.0.0.1:8080 \
  --poll-ms 200 \
  >"$work/serve.log" 2>&1 &
serve_pid=$!

"$work/bin/hammer" \
  --storage_dir "$work/input-log" \
  --listen_addr 127.0.0.1:8085 \
  --input_log_signer_key "$(cat "$work/input.key")" \
  --vindex_url http://127.0.0.1:8080 \
  --output_log_url http://127.0.0.1:8080/output/ \
  --output_log_pubkey "$output_vkey" \
  --leaf_format raw \
  --write_goal "$WRITE_GOAL" \
  --runtime "$RUNTIME" \
  --stats_interval 15s \
  2>&1 | tee "$work/hammer.log"

echo "Conformance passed: $WRITE_GOAL entries indexed, every read verified, no violations."
