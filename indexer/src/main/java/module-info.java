/**
 * A verifiable index over a transparency log (c2sp.org/tlog-vindex): builds the index states,
 * publishes them to a signed output log, and serves key, prefix and value lookups with proofs.
 */
module com.blomict.vindex.indexer {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.auditor;
  requires com.blomict.vindex.codec;
  requires jdk.httpserver;

  exports com.blomict.vindex.indexer;
}
