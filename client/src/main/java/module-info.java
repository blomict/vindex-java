/**
 * An HTTP client for c2sp.org/tlog-tiles logs: fetches checkpoints and tiles, and accepts a
 * checkpoint only if it satisfies a trust policy of log keys and a witness quorum.
 */
module com.blomict.vindex.client {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.tiles;
  requires transitive java.net.http;

  exports com.blomict.vindex.client;
}
