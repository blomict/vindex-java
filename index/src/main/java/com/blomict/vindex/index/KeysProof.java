package com.blomict.vindex.index;

import java.util.List;

/**
 * The answer to a key or prefix lookup in a {@link PrefixTree}: the matching keys and the binary
 * MPT proof that they are all of them.
 */
public final class KeysProof {

  private final List<KeyMatch> matches;
  private final byte[] proof;

  KeysProof(List<KeyMatch> matches, byte[] proof) {
    this.matches = List.copyOf(matches);
    this.proof = proof;
  }

  /**
   * Returns the matching keys in increasing order: at most one for a key lookup.
   *
   * @return the matches
   */
  public List<KeyMatch> matches() {
    return matches;
  }

  /**
   * Returns the binary MPT proof, as the {@code proof} line of a keys response carries it.
   *
   * @return a copy of the proof bytes, empty for an empty tree, a key in a one-key tree, or a
   *     prefix that matches the whole tree
   */
  public byte[] proof() {
    return proof.clone();
  }
}
