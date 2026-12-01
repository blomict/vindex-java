package com.blomict.vindex.merkle;

import static java.nio.charset.StandardCharsets.US_ASCII;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/** Shared helpers: the same leaves the Go vector generator uses. */
final class TestTrees {

  private TestTrees() {}

  /** Leaf {@code i} contains the ASCII bytes {@code "leaf-<i>"}, matching tools/vectorgen. */
  static MerkleTree treeOfSize(int size) {
    List<Hash> leaves = new ArrayList<>(size);
    for (int i = 0; i < size; i++) {
      leaves.add(leaf(i));
    }
    return MerkleTree.of(leaves);
  }

  static Hash leaf(int i) {
    return Rfc6962.leafHash(("leaf-" + i).getBytes(US_ASCII));
  }

  static Hash hex(String hex) {
    return Hash.of(HexFormat.of().parseHex(hex));
  }

  /** Returns a copy of {@code hash} with one bit flipped. */
  static Hash flipBit(Hash hash, int bit) {
    byte[] bytes = hash.toBytes();
    bytes[bit / 8] ^= (byte) (1 << (bit % 8));
    return Hash.of(bytes);
  }
}
