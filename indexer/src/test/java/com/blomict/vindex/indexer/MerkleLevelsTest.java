package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class MerkleLevelsTest {

  @Test
  void matchesTheReferenceTreeAtEverySize() {
    MerkleLevels levels = new MerkleLevels();
    List<Hash> leaves = new ArrayList<>();
    for (int i = 0; i < 300; i++) {
      Hash leaf = Rfc6962.leafHash(ByteBuffer.allocate(4).putInt(i).array());
      levels.append(leaf);
      leaves.add(leaf);
    }
    MerkleTree reference = MerkleTree.of(leaves);
    for (int size = 1; size <= 300; size++) {
      assertEquals(reference.rootAt(size), levels.root(size), "size " + size);
      MerkleTree prefix = MerkleTree.of(leaves.subList(0, size));
      for (int index : new int[] {0, size / 2, size - 1}) {
        assertEquals(
            prefix.inclusionProof(index),
            levels.inclusionProof(index, size),
            "index " + index + " size " + size);
      }
    }
    assertEquals(300, levels.size());
    assertEquals(300 / 4, levels.nodes(2));
    assertEquals(0, levels.nodes(40));
  }
}
