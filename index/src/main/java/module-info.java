/**
 * A verifying client for verifiable indexes over transparency logs (c2sp.org/tlog-vindex): key and
 * prefix lookups whose results are proven complete against a witnessed output log.
 */
module com.blomict.vindex.index {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.client;
  requires transitive java.net.http;
  requires com.blomict.vindex.codec;

  exports com.blomict.vindex.index;
}
