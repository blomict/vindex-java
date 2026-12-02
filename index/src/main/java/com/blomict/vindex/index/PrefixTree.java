package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;

/**
 * The prefix tree of a verifiable index (c2sp.org/tlog-vindex): the path-compressed binary Merkle
 * Patricia Trie that maps every key with occurrences to its value log root. Its root hash is the
 * {@code mpt-root} of an index state.
 */
public final class PrefixTree {

  /** The root hash of the empty tree, SHA-256 of the empty string. */
  public static final Hash EMPTY_ROOT = Mpt.EMPTY;

  private PrefixTree() {}

  /**
   * Computes the root hash of the tree over the given keys, in one pass without recursion.
   *
   * @param valueRoots each key's value log root, iterated in increasing key order; for canonical
   *     keys, natural {@link String} order is byte order
   * @return the root hash, {@link #EMPTY_ROOT} for no keys
   * @throws IllegalArgumentException if a key is not canonical or the keys are not iterated in
   *     strictly increasing order
   */
  public static Hash rootHash(SortedMap<String, Hash> valueRoots) {
    List<KeyMatch> matches = new ArrayList<>(valueRoots.size());
    String previous = null;
    for (Map.Entry<String, Hash> entry : valueRoots.entrySet()) {
      String key = entry.getKey();
      if (!CanonicalKey.isValid(key)) {
        throw new IllegalArgumentException("not a canonical key");
      }
      if (previous != null && previous.compareTo(key) >= 0) {
        throw new IllegalArgumentException("keys are not in increasing byte order");
      }
      matches.add(new KeyMatch(key, entry.getValue()));
      previous = key;
    }
    return Mpt.treeHash(matches);
  }
}
