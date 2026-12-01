package com.blomict.vindex.merkle;

import java.util.ArrayList;
import java.util.List;

/**
 * Reference RFC 6962 Merkle tree over an in-memory list of leaf hashes (RFC 9162 §2.1).
 *
 * <p>This follows the RFC's recursive definitions directly and favours clarity over speed. It is
 * the oracle that storage-backed implementations are tested against, not a production log.
 */
public final class MerkleTree {

  private final List<Hash> leaves;

  private MerkleTree(List<Hash> leaves) {
    this.leaves = leaves;
  }

  /**
   * Creates a tree from leaf hashes, in order. The list is copied.
   *
   * @param leafHashes the leaf hashes, already hashed with {@link Rfc6962#leafHash}
   * @return the tree
   */
  public static MerkleTree of(List<Hash> leafHashes) {
    return new MerkleTree(List.copyOf(leafHashes));
  }

  /**
   * Returns the number of leaves.
   *
   * @return the tree size
   */
  public int size() {
    return leaves.size();
  }

  /**
   * Computes the Merkle Tree Hash of the whole tree, MTH(D[0:n]).
   *
   * @return the root hash
   */
  public Hash root() {
    return root(0, leaves.size());
  }

  /**
   * Computes the root hash of the first {@code size} leaves.
   *
   * @param size the size of the earlier tree
   * @return MTH(D[0:size])
   * @throws IndexOutOfBoundsException if {@code size} is negative or larger than this tree
   */
  public Hash rootAt(int size) {
    checkSize(size);
    return root(0, size);
  }

  /**
   * Generates the inclusion proof PATH(index, D[0:n]), ordered from the leaf's sibling upward.
   *
   * @param index the leaf index
   * @return the audit path
   * @throws IndexOutOfBoundsException if {@code index} is not a leaf of this tree
   */
  public List<Hash> inclusionProof(int index) {
    if (index < 0 || index >= leaves.size()) {
      throw new IndexOutOfBoundsException("leaf index " + index + " not in tree of size " + size());
    }
    List<Hash> path = new ArrayList<>();
    path(index, 0, leaves.size(), path);
    return List.copyOf(path);
  }

  /**
   * Generates the consistency proof PROOF(oldSize, D[0:n]) showing that the tree of {@code oldSize}
   * leaves is a prefix of this tree.
   *
   * @param oldSize the size of the earlier tree
   * @return the consistency proof; empty if {@code oldSize} is 0 or equal to this tree's size
   * @throws IndexOutOfBoundsException if {@code oldSize} is negative or larger than this tree
   */
  public List<Hash> consistencyProof(int oldSize) {
    checkSize(oldSize);
    if (oldSize == 0 || oldSize == leaves.size()) {
      return List.of();
    }
    List<Hash> proof = new ArrayList<>();
    subproof(oldSize, 0, leaves.size(), true, proof);
    return List.copyOf(proof);
  }

  private void checkSize(int size) {
    if (size < 0 || size > leaves.size()) {
      throw new IndexOutOfBoundsException("size " + size + " not in tree of size " + size());
    }
  }

  /** MTH(D[from:to]). */
  private Hash root(int from, int to) {
    int n = to - from;
    if (n == 0) {
      return Rfc6962.EMPTY_ROOT;
    }
    if (n == 1) {
      return leaves.get(from);
    }
    int k = largestPowerOfTwoBelow(n);
    return Rfc6962.nodeHash(root(from, from + k), root(from + k, to));
  }

  /** PATH(m, D[from:to]) appended to {@code out}, leaf level first. */
  private void path(int m, int from, int to, List<Hash> out) {
    int n = to - from;
    if (n == 1) {
      return;
    }
    int k = largestPowerOfTwoBelow(n);
    if (m < k) {
      path(m, from, from + k, out);
      out.add(root(from + k, to));
    } else {
      path(m - k, from + k, to, out);
      out.add(root(from, from + k));
    }
  }

  /** SUBPROOF(m, D[from:to], b) appended to {@code out}. */
  private void subproof(int m, int from, int to, boolean b, List<Hash> out) {
    int n = to - from;
    if (m == n) {
      if (!b) {
        out.add(root(from, to));
      }
      return;
    }
    int k = largestPowerOfTwoBelow(n);
    if (m <= k) {
      subproof(m, from, from + k, b, out);
      out.add(root(from + k, to));
    } else {
      subproof(m - k, from + k, to, false, out);
      out.add(root(from, from + k));
    }
  }

  /** The largest power of two strictly less than {@code n}, for {@code n > 1}. */
  private static int largestPowerOfTwoBelow(int n) {
    return Integer.highestOneBit(n - 1);
  }
}
