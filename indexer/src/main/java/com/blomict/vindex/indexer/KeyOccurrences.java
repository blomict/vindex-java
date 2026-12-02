package com.blomict.vindex.indexer;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Every occurrence of one key: its value log, with every leaf kept so that a server can page
 * through it backwards.
 *
 * <p>Alongside the entry indices, each level of complete subtree hashes is stored, 32 bytes per
 * hash, so the compact range of any prefix of the log takes one lookup per 1 bit of its size. All
 * methods synchronize on the instance, so a server can read while the indexer appends.
 */
final class KeyOccurrences {

  private long[] indices = new long[1];
  private int size;

  /** Level {@code i} holds the hashes of the complete subtrees of {@code 2^i} leaves. */
  private final List<HashArray> levels = new ArrayList<>();

  synchronized void append(long entryIndex) {
    if (entryIndex < 0 || (size > 0 && entryIndex <= indices[size - 1])) {
      throw new IllegalArgumentException("entry indices must be non-negative and increasing");
    }
    if (size == indices.length) {
      indices = Arrays.copyOf(indices, 2 * size);
    }
    indices[size] = entryIndex;
    size++;
    Hash hash = Rfc6962.leafHash(uint64(entryIndex));
    for (int level = 0; ; level++) {
      if (levels.size() == level) {
        levels.add(new HashArray());
      }
      HashArray hashes = levels.get(level);
      hashes.add(hash);
      if (hashes.size() % 2 == 1) {
        break;
      }
      hash = Rfc6962.nodeHash(hashes.get(hashes.size() - 2), hash);
    }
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
    List<Hash> range = new ArrayList<>();
    for (int level = 31; level >= 0; level--) {
      if ((count >>> level & 1) == 1) {
        int start = count >>> (level + 1) << (level + 1);
        range.add(levels.get(level).get(start >>> level));
      }
    }
    return range;
  }

  /** The value log root over the first {@code count} leaves. */
  synchronized Hash root(int count) {
    List<Hash> range = compactRange(count);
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

  /** A growable array of hashes in one byte array. */
  private static final class HashArray {
    private byte[] data = new byte[Hash.SIZE];
    private int size;

    void add(Hash hash) {
      if ((size + 1) * Hash.SIZE > data.length) {
        data = Arrays.copyOf(data, 2 * data.length);
      }
      System.arraycopy(hash.toBytes(), 0, data, size * Hash.SIZE, Hash.SIZE);
      size++;
    }

    synchronized int size() {
      return size;
    }

    Hash get(int index) {
      return Hash.of(Arrays.copyOfRange(data, index * Hash.SIZE, (index + 1) * Hash.SIZE));
    }
  }
}
