package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

class ValueLogTest {

  private static Hash leaf(long index) {
    return Rfc6962.leafHash(ByteBuffer.allocate(Long.BYTES).putLong(index).array());
  }

  @Test
  void matchesTheMerkleTreeOfItsLeavesAtEverySize() {
    Random random = new Random(1);
    ValueLog log = new ValueLog();
    List<Hash> leaves = new ArrayList<>();
    long index = 0;
    for (int size = 1; size <= 600; size++) {
      index += 1 + random.nextInt(1000);
      log.append(index);
      leaves.add(leaf(index));
      assertEquals(size, log.size());
      assertEquals(MerkleTree.of(leaves).root(), log.root(), "size " + size);
    }
  }

  @Test
  void acceptsTheExtremeIndices() {
    ValueLog log = new ValueLog();
    log.append(0);
    log.append(Long.MAX_VALUE);
    assertEquals(MerkleTree.of(List.of(leaf(0), leaf(Long.MAX_VALUE))).root(), log.root());
  }

  @Test
  void rejectsIndicesThatAreNegativeOrNotIncreasing() {
    ValueLog log = new ValueLog();
    assertThrows(IllegalArgumentException.class, () -> log.append(-1));
    log.append(5);
    assertThrows(IllegalArgumentException.class, () -> log.append(5));
    assertThrows(IllegalArgumentException.class, () -> log.append(4));
    assertEquals(1, log.size());
  }

  @Test
  void anEmptyLogHasNoRoot() {
    assertThrows(IllegalStateException.class, () -> new ValueLog().root());
  }

  @Test
  void copiesAreIndependent() {
    ValueLog log = new ValueLog();
    log.append(1);
    log.append(2);
    log.append(3);
    ValueLog copy = log.copy();
    Hash before = copy.root();
    log.append(4);
    assertEquals(before, copy.root());
    assertEquals(3, copy.size());
    assertNotEquals(before, log.root());
    // The copy keeps the ordering rule.
    assertThrows(IllegalArgumentException.class, () -> copy.append(3));
    copy.append(4);
    assertEquals(log.root(), copy.root());
  }
}
