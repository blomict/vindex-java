/**
 * Strict codecs for untrusted bytes in C2SP transparency-log formats.
 *
 * <p>Every parser in this module rejects non-canonical input instead of repairing it, so two
 * conforming implementations never disagree about what a given byte string means.
 */
module com.blomict.vindex.codec {
  requires static transitive org.jspecify;

  exports com.blomict.vindex.codec;
}
