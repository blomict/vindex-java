package com.blomict.vindex.merkle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

class MerkleTreeTest {

  @Test
  void emptyTreeHasEmptyRoot() {
    MerkleTree tree = MerkleTree.of(List.of());
    assertEquals(0, tree.size());
    assertEquals(Rfc6962.EMPTY_ROOT, tree.root());
    assertEquals(List.of(), tree.consistencyProof(0));
  }

  @Test
  void singleLeafRootIsTheLeafHash() {
    assertEquals(TestTrees.leaf(0), TestTrees.treeOfSize(1).root());
  }

  @Test
  void rootAtMatchesSmallerTree() {
    MerkleTree big = TestTrees.treeOfSize(100);
    for (int size = 0; size <= 100; size++) {
      assertEquals(TestTrees.treeOfSize(size).root(), big.rootAt(size));
    }
  }

  @Test
  void consistencyProofIsEmptyForSameSize() {
    assertEquals(List.of(), TestTrees.treeOfSize(9).consistencyProof(9));
  }

  @Test
  void rejectsOutOfRangeArguments() {
    MerkleTree tree = TestTrees.treeOfSize(5);
    assertThrows(IndexOutOfBoundsException.class, () -> tree.inclusionProof(-1));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.inclusionProof(5));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.consistencyProof(-1));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.consistencyProof(6));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.rootAt(6));
  }

  @Test
  void copiesLeafList() {
    var leaves = new java.util.ArrayList<>(List.of(TestTrees.leaf(0)));
    MerkleTree tree = MerkleTree.of(leaves);
    leaves.add(TestTrees.leaf(1));
    assertEquals(1, tree.size());
  }
}
