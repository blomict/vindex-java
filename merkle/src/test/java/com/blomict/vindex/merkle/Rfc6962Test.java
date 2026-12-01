package com.blomict.vindex.merkle;

import static com.blomict.vindex.merkle.TestTrees.hex;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import org.junit.jupiter.api.Test;

/** Expected values were computed independently with Python's hashlib. */
class Rfc6962Test {

  @Test
  void emptyRootIsSha256OfEmptyString() {
    assertEquals(
        hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        Rfc6962.EMPTY_ROOT);
  }

  @Test
  void leafHashPrefixesZeroByte() {
    assertEquals(
        hex("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"),
        Rfc6962.leafHash(new byte[0]));
  }

  @Test
  void nodeHashPrefixesOneByte() {
    Hash left = TestTrees.leaf(0);
    Hash right = TestTrees.leaf(1);
    assertEquals("MF31n5WQw8msY9KydDw4jjeSRJB4zr9/s9vmRxZDsrc=", left.toString());
    assertEquals(
        "YKU+7Q3oepDI5ZQnxZxGJTwzp2oJUCpRgBMAknt+a9w=", Rfc6962.nodeHash(left, right).toString());
  }

  @Test
  void leafAndNodeHashesAreDomainSeparated() {
    // A leaf whose contents are the concatenation of two child hashes must not hash to the
    // interior node over those children, or a leaf could impersonate a subtree.
    Hash left = TestTrees.leaf(0);
    Hash right = TestTrees.leaf(1);
    byte[] concatenated = new byte[2 * Hash.SIZE];
    System.arraycopy(left.toBytes(), 0, concatenated, 0, Hash.SIZE);
    System.arraycopy(right.toBytes(), 0, concatenated, Hash.SIZE, Hash.SIZE);
    assertNotEquals(Rfc6962.nodeHash(left, right), Rfc6962.leafHash(concatenated));
  }

  @Test
  void nodeHashIsOrderSensitive() {
    Hash a = TestTrees.leaf(0);
    Hash b = TestTrees.leaf(1);
    assertNotEquals(Rfc6962.nodeHash(a, b), Rfc6962.nodeHash(b, a));
  }
}
