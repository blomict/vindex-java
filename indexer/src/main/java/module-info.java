/**
 * A verifiable index over a transparency log (c2sp.org/tlog-vindex): builds the index states and
 * answers key, prefix and value lookups with proofs.
 */
module com.blomict.vindex.indexer {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.auditor;

  exports com.blomict.vindex.indexer;
}
