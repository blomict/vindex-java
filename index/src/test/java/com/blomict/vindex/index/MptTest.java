package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

class MptTest {

  private static byte[] b(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }

  @Test
  void padsKeysWithATerminatorAndThenOnes() {
    byte[] key = {(byte) 0b1010_0101};
    int[] expected = {1, 0, 1, 0, 0, 1, 0, 1};
    for (int i = 0; i < 8; i++) {
      assertEquals(expected[i], Mpt.bit(key, i));
    }
    for (int i = 8; i < 16; i++) {
      assertEquals(0, Mpt.bit(key, i), "terminator bit " + i);
    }
    for (int i = 16; i < 40; i++) {
      assertEquals(1, Mpt.bit(key, i), "padding bit " + i);
    }
  }

  @Test
  void findsSplitBits() {
    assertEquals(6, Mpt.splitBit(b("a"), b("c"))); // 0x61 vs 0x63
    // The terminator 0x00 against 'b' (0x62 = 0110 0010): they first differ at bit 1 of byte 1.
    assertEquals(9, Mpt.splitBit(b("a"), b("ab")));
    assertEquals(8 * 1023 + 1, Mpt.splitBit(b("x".repeat(1023)), b("x".repeat(1024))));
    assertEquals(Mpt.splitBit(b("ab"), b("a")), Mpt.splitBit(b("a"), b("ab")));
    assertThrows(IllegalArgumentException.class, () -> Mpt.splitBit(b("a"), b("a")));
  }

  @Test
  void hashesTheEmptyAndSingleLeafTries() {
    assertEquals(Rfc6962.EMPTY_ROOT, Mpt.EMPTY);
    assertEquals(Mpt.EMPTY, Mpt.treeHash(List.of()));
    Hash value = Rfc6962.leafHash(new byte[] {1});
    assertEquals(
        Mpt.leafHash(b("only"), value), Mpt.treeHash(List.of(new KeyMatch("only", value))));
  }

  @Test
  void singlePassTreeHashMatchesTheRecursiveDefinition() {
    Random random = new Random(0x4d5054);
    for (int round = 0; round < 300; round++) {
      TreeSet<String> keys = new TreeSet<>();
      String alphabet = round % 2 == 0 ? "ab" : "!az~/.";
      // Short keys over "ab" allow only 2 + 4 + 8 = 14 distinct keys.
      int count = 1 + random.nextInt(round % 6 == 0 ? 14 : 40);
      while (keys.size() < count) {
        StringBuilder key = new StringBuilder();
        int length = 1 + random.nextInt(round % 3 == 0 ? 3 : 12);
        for (int i = 0; i < length; i++) {
          key.append(alphabet.charAt(random.nextInt(alphabet.length())));
        }
        keys.add(key.toString());
      }
      List<KeyMatch> matches = new ArrayList<>();
      for (String key : keys) {
        matches.add(new KeyMatch(key, Rfc6962.leafHash(b(key))));
      }
      assertEquals(recursiveTreeHash(matches), Mpt.treeHash(matches), keys.toString());
    }
  }

  /** The spec's definition: split at the smallest split bit among all pairs, and recurse. */
  private static Hash recursiveTreeHash(List<KeyMatch> matches) {
    if (matches.size() == 1) {
      return Mpt.leafHash(b(matches.get(0).key()), matches.get(0).valueRoot());
    }
    int min = Integer.MAX_VALUE;
    for (int i = 0; i < matches.size(); i++) {
      for (int j = i + 1; j < matches.size(); j++) {
        min = Math.min(min, Mpt.splitBit(b(matches.get(i).key()), b(matches.get(j).key())));
      }
    }
    List<KeyMatch> left = new ArrayList<>();
    List<KeyMatch> right = new ArrayList<>();
    for (KeyMatch match : matches) {
      (Mpt.bit(b(match.key()), min) == 0 ? left : right).add(match);
    }
    return Mpt.innerHash(min, recursiveTreeHash(left), recursiveTreeHash(right));
  }

  @Test
  void rejectsSplitBitsThatAreTooLargeOrNotDecreasing() {
    Hash node = Mpt.EMPTY;
    for (byte[] steps :
        new byte[][] {
          // 2^64 - 1, which a signed long reads as -1
          concat(hex("ffffffffffffffffff01"), new byte[32]),
          // 8193, one past the largest split bit
          concat(hex("8140"), new byte[32]),
          // 5 then 5: not strictly decreasing
          concat(new byte[] {5}, new byte[32], new byte[] {5}, new byte[32]),
        }) {
      IndexVerificationException e =
          assertThrows(
              IndexVerificationException.class,
              () -> Mpt.verifyPath(node, b("k"), b("k"), new ProofReader(steps), 8193, node));
      assertEquals("proof split bits are not strictly decreasing within bounds", e.getMessage());
    }
  }

  @Test
  void rejectsPathsThatLeaveTheTargetsBranch() {
    // Bit 6 is 1 for 'c' and 0 for 'a': a proof for one cannot be followed for the other.
    byte[] steps = concat(new byte[] {6}, new byte[32]);
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class,
            () ->
                Mpt.verifyPath(Mpt.EMPTY, b("a"), b("c"), new ProofReader(steps), 8193, Mpt.EMPTY));
    assertEquals("proof path leaves the target's branch", e.getMessage());
  }

  static byte[] hex(String hex) {
    return java.util.HexFormat.of().parseHex(hex);
  }

  static byte[] concat(byte[]... parts) {
    int length = 0;
    for (byte[] part : parts) {
      length += part.length;
    }
    byte[] out = new byte[length];
    int offset = 0;
    for (byte[] part : parts) {
      System.arraycopy(part, 0, out, offset, part.length);
      offset += part.length;
    }
    return out;
  }
}
