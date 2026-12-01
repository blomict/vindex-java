package com.blomict.vindex.merkle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HashTest {

  @ParameterizedTest
  @ValueSource(ints = {0, 1, 31, 33, 64})
  void rejectsWrongLength(int length) {
    assertThrows(IllegalArgumentException.class, () -> Hash.of(new byte[length]));
  }

  @Test
  void copiesInputAndOutput() {
    byte[] input = new byte[Hash.SIZE];
    Hash hash = Hash.of(input);
    input[0] = 1;
    byte[] output = hash.toBytes();
    output[1] = 1;
    assertEquals(Hash.of(new byte[Hash.SIZE]), hash);
  }

  @Test
  void equalityIsByValue() {
    Hash a = TestTrees.leaf(7);
    Hash b = Hash.of(a.toBytes());
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertNotEquals(a, TestTrees.leaf(8));
    assertNotEquals(a, (Object) "not a hash");
  }
}
