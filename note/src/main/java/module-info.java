/**
 * Signed notes (c2sp.org/signed-note), verifier keys and transparency log checkpoints
 * (c2sp.org/tlog-checkpoint), with Ed25519 signatures and Ed25519 and ML-DSA-44 checkpoint
 * cosignatures (c2sp.org/tlog-cosignature).
 */
module com.blomict.vindex.note {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.merkle;
  requires com.blomict.vindex.codec;

  exports com.blomict.vindex.note;
}
