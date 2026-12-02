package com.blomict.vindex.indexer;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.Arrays;
import java.util.List;

/**
 * Every occurrence of one key: its value log, with every leaf kept so that a server can page
 * through it backwards. The compact range of any prefix of the log takes one lookup per 1 bit of
 * its size.
 *
 * <p>All methods synchronize on the instance, so a server can read while the indexer appends.
 */
final class KeyOccurrences {

  private long[] indices = new long[1];
  private int size;
  private final MerkleLevels tree = new MerkleLevels();

  synchronized void append(long entryIndex) {
    if (entryIndex < 0 || (size > 0 && entryIndex <= indices[size - 1])) {
      throw new IllegalArgumentException("entry indices must be non-negative and increasing");
    }
    if (size == indices.length) {
      indices = Arrays.copyOf(indices, 2 * size);
    }
    indices[size] = entryIndex;
    size++;
    tree.append(Rfc6962.leafHash(uint64(entryIndex)));
  }

  synchronized int size() {
    return size;
  }

  synchronized long get(int position) {
    return indices[position];
  }

  /** The number of occurrences before an entry index. */
  synchronized int countBefore(long before) {
    int found = Arrays.binarySearch(indices, 0, size, before);
    return found >= 0 ? found : -found - 1;
  }

  /** The compact range of the first {@code count} leaves, largest subtree first. */
  synchronized List<Hash> compactRange(int count) {
    return tree.compactRange(count);
  }

  /** The value log root over the first {@code count} leaves. */
  synchronized Hash root(int count) {
    return tree.root(count);
  }

  private static byte[] uint64(long value) {
    byte[] bytes = new byte[Long.BYTES];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (value >>> (56 - 8 * i));
    }
    return bytes;
  }
}
