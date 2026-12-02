package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.ArrayList;
import java.util.List;

/**
 * A key's value log (c2sp.org/tlog-vindex): the append-only RFC 6962 Merkle tree of the input log
 * entry indices at which the key occurs, in increasing order. Each leaf is the 8-byte big-endian
 * entry index.
 *
 * <p>Only the compact range is kept: one subtree hash per 1 bit of the size, so a value log of any
 * length takes at most 64 hashes of memory. Not thread-safe.
 */
public final class ValueLog {

  /** Subtree hashes of the leaves so far, largest subtree first. */
  private final List<Hash> range;

  private long size;
  private long last;

  /** Creates an empty value log. */
  public ValueLog() {
    this(new ArrayList<>(), 0, -1);
  }

  private ValueLog(List<Hash> range, long size, long last) {
    this.range = range;
    this.size = size;
    this.last = last;
  }

  /**
   * Continues a value log from the compact range of its first {@code size} leaves, as a values
   * response gives it. The caller checks that there is one hash per 1 bit of {@code size} and
   * orders the appended indices itself.
   */
  static ValueLog resume(List<Hash> compactRange, long size) {
    return new ValueLog(new ArrayList<>(compactRange), size, -1);
  }

  /**
   * Returns an independent copy of this value log.
   *
   * @return the copy
   */
  public ValueLog copy() {
    return new ValueLog(new ArrayList<>(range), size, last);
  }

  /**
   * Appends an occurrence of the key.
   *
   * @param entryIndex the input log entry index, above every index appended before
   * @throws IllegalArgumentException if {@code entryIndex} is negative or not above the previous
   */
  public void append(long entryIndex) {
    if (entryIndex <= last) {
      throw new IllegalArgumentException(
          "entry indices must be non-negative and strictly increasing");
    }
    Hash hash = Rfc6962.leafHash(uint64(entryIndex));
    // Each trailing 1 bit of the size is a complete subtree that the new leaf completes.
    for (long count = size; (count & 1) == 1; count >>>= 1) {
      hash = Rfc6962.nodeHash(range.remove(range.size() - 1), hash);
    }
    range.add(hash);
    size++;
    last = entryIndex;
  }

  /**
   * Returns the number of occurrences appended.
   *
   * @return the size
   */
  public long size() {
    return size;
  }

  /**
   * Returns the value log root: the RFC 6962 Merkle Tree Hash, folding the compact range from right
   * to left.
   *
   * @return the root
   * @throws IllegalStateException if the log is empty, since keys without occurrences are not in
   *     the index
   */
  public Hash root() {
    if (size == 0) {
      throw new IllegalStateException("an empty value log has no root in an index");
    }
    Hash hash = range.get(range.size() - 1);
    for (int i = range.size() - 2; i >= 0; i--) {
      hash = Rfc6962.nodeHash(range.get(i), hash);
    }
    return hash;
  }

  private static byte[] uint64(long value) {
    byte[] bytes = new byte[Long.BYTES];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (value >>> (56 - 8 * i));
    }
    return bytes;
  }
}
