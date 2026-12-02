/**
 * A clean-room auditor for verifiable indexes over transparency logs (c2sp.org/tlog-vindex): it
 * replays the input log through an independent implementation of the mapping function and checks
 * every index state the operator published.
 */
module com.blomict.vindex.auditor {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.index;

  exports com.blomict.vindex.auditor;
}
