package com.blomict.vindex.indexer;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * An append-only RFC 6962 Merkle tree that keeps every complete subtree hash: level {@code h} holds
 * the hashes of the subtrees of {@code 2^h} leaves, 32 bytes each. Any root, compact range or
 * inclusion proof then takes a logarithmic number of lookups. Not thread-safe.
 */
final class MerkleLevels {

  private final List<HashArray> levels = new ArrayList<>();
  private long size;

  void append(Hash leafHash) {
    Hash hash = leafHash;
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
    size++;
  }

  long size() {
    return size;
  }

  /** The number of complete subtrees of {@code 2^level} leaves. */
  long nodes(int level) {
    return level < levels.size() ? levels.get(level).size() : 0;
  }

  /** The hash of the {@code index}-th complete subtree of {@code 2^level} leaves. */
  Hash node(int level, long index) {
    return levels.get(level).get(index);
  }

  /** The compact range of the first {@code count} leaves, largest subtree first. */
  List<Hash> compactRange(long count) {
    List<Hash> range = new ArrayList<>();
    for (int level = 62; level >= 0; level--) {
      if ((count >>> level & 1) == 1) {
        long start = count >>> (level + 1) << (level + 1);
        range.add(node(level, start >>> level));
      }
    }
    return range;
  }

  /** The root of the first {@code count} leaves; {@code count} must be positive. */
  Hash root(long count) {
    return hash(0, count);
  }

  /** The RFC 6962 inclusion proof of leaf {@code index} in the tree of the first {@code count}. */
  List<Hash> inclusionProof(long index, long count) {
    List<Hash> proof = new ArrayList<>();
    path(index, 0, count, proof);
    return proof;
  }

  private void path(long index, long lo, long hi, List<Hash> proof) {
    if (hi - lo == 1) {
      return;
    }
    long k = Long.highestOneBit(hi - lo - 1);
    if (index < lo + k) {
      path(index, lo, lo + k, proof);
      proof.add(hash(lo + k, hi));
    } else {
      path(index, lo + k, hi, proof);
      proof.add(hash(lo, lo + k));
    }
  }

  /** The hash of leaves {@code [lo, hi)}, which must lie in a balanced subtree's left edge. */
  private Hash hash(long lo, long hi) {
    long n = hi - lo;
    if (Long.bitCount(n) == 1 && lo % n == 0) {
      return node(Long.numberOfTrailingZeros(n), lo / n);
    }
    long k = Long.highestOneBit(n - 1);
    return Rfc6962.nodeHash(hash(lo, lo + k), hash(lo + k, hi));
  }

  /** A growable array of hashes in one byte array per 2^20 hashes. */
  private static final class HashArray {
    private static final int CHUNK = 1 << 20;
    private final List<byte[]> chunks = new ArrayList<>();
    private long size;

    void add(Hash hash) {
      int offset = (int) (size % CHUNK);
      if (offset == 0) {
        chunks.add(new byte[Hash.SIZE * 64]);
      }
      byte[] chunk = chunks.get(chunks.size() - 1);
      if ((offset + 1) * Hash.SIZE > chunk.length) {
        chunk = Arrays.copyOf(chunk, Math.min(2 * chunk.length, CHUNK * Hash.SIZE));
        chunks.set(chunks.size() - 1, chunk);
      }
      System.arraycopy(hash.toBytes(), 0, chunk, offset * Hash.SIZE, Hash.SIZE);
      size++;
    }

    long size() {
      return size;
    }

    Hash get(long index) {
      byte[] chunk = chunks.get((int) (index / CHUNK));
      int offset = (int) (index % CHUNK) * Hash.SIZE;
      return Hash.of(Arrays.copyOfRange(chunk, offset, offset + Hash.SIZE));
    }
  }
}
