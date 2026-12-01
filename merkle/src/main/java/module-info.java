/**
 * RFC 6962 Merkle trees: leaf and node hashing, proof generation and proof verification.
 *
 * <p>Verification never trusts its inputs: every proof is checked against the algorithms in RFC
 * 9162 §2.1.3.2 and §2.1.4.2, and the reasons a proof fails are reported precisely.
 */
module com.blomict.vindex.merkle {
  requires static transitive org.jspecify;

  exports com.blomict.vindex.merkle;
}
