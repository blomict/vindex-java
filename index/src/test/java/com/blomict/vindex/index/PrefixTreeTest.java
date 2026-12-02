package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.merkle.Hash;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.SortedMap;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

class PrefixTreeTest {

  private static Hash value(String label) {
    return Mpt.sha256(label.getBytes(StandardCharsets.US_ASCII));
  }

  @Test
  void theEmptyTreeIsTheHashOfTheEmptyString() {
    assertEquals(Mpt.EMPTY, PrefixTree.EMPTY_ROOT);
    assertEquals(PrefixTree.EMPTY_ROOT, PrefixTree.rootHash(new TreeMap<>()));
  }

  @Test
  void hashesTheSameTrieAsTheProofVerifier() {
    SortedMap<String, Hash> roots = new TreeMap<>();
    for (String key : List.of("a", "ab", "b", "com.example.", "com.example.mail.", "~", "!")) {
      roots.put(key, value(key));
    }
    List<KeyMatch> matches = new ArrayList<>();
    roots.forEach((key, root) -> matches.add(new KeyMatch(key, root)));
    assertEquals(Mpt.treeHash(matches), PrefixTree.rootHash(roots));
    assertEquals(
        Mpt.leafHash("x".getBytes(StandardCharsets.US_ASCII), value("x")),
        PrefixTree.rootHash(new TreeMap<>(Map.of("x", value("x")))));
  }

  @Test
  void rejectsKeysThatAreNotCanonical() {
    for (String key : List.of("", "a b", "café", "x".repeat(1025))) {
      SortedMap<String, Hash> roots = new TreeMap<>();
      roots.put(key, value("v"));
      assertThrows(IllegalArgumentException.class, () -> PrefixTree.rootHash(roots), key);
    }
  }

  @Test
  void rejectsMapsNotInIncreasingByteOrder() {
    SortedMap<String, Hash> roots = new TreeMap<>(Comparator.<String>reverseOrder());
    roots.put("a", value("a"));
    roots.put("b", value("b"));
    assertThrows(IllegalArgumentException.class, () -> PrefixTree.rootHash(roots));
    // A single key is in order under any comparator.
    roots.remove("a");
    assertEquals(PrefixTree.rootHash(new TreeMap<>(roots)), PrefixTree.rootHash(roots));
  }

  private static SortedMap<String, Hash> randomKeys(Random random, int count) {
    SortedMap<String, Hash> roots = new TreeMap<>();
    String alphabet = "!ab~.";
    while (roots.size() < count) {
      StringBuilder key = new StringBuilder();
      int length = 1 + random.nextInt(6);
      for (int i = 0; i < length; i++) {
        key.append(alphabet.charAt(random.nextInt(alphabet.length())));
      }
      roots.put(key.toString(), value(key.toString()));
    }
    return roots;
  }

  /** Checks a proof the way the verifying client does, against brute force. */
  private static void checkKey(PrefixTree tree, SortedMap<String, Hash> roots, String target) {
    KeysProof proof = tree.proveKey(target);
    byte[] t = CanonicalKey.bytes(target);
    ProofReader reader = new ProofReader(proof.proof());
    if (roots.containsKey(target)) {
      assertEquals(List.of(new KeyMatch(target, roots.get(target))), proof.matches());
      Mpt.verifyPath(
          Mpt.leafHash(t, roots.get(target)), t, t, reader, Mpt.MAX_SPLIT_BIT + 1, tree.rootHash());
    } else {
      assertEquals(List.of(), proof.matches());
      checkAbsence(tree, reader, t, false);
    }
  }

  private static void checkAbsence(
      PrefixTree tree, ProofReader reader, byte[] target, boolean prefix) {
    if (tree.size() == 0) {
      assertEquals(false, reader.hasMore());
      return;
    }
    byte[] pathKey = reader.lengthPrefixed();
    Hash pathValue = Hash.of(reader.lengthPrefixed());
    String key = new String(pathKey, StandardCharsets.US_ASCII);
    String t = new String(target, StandardCharsets.US_ASCII);
    assertEquals(false, prefix ? key.startsWith(t) : key.equals(t));
    Mpt.verifyPath(
        Mpt.leafHash(pathKey, pathValue),
        target,
        pathKey,
        reader,
        Mpt.MAX_SPLIT_BIT + 1,
        tree.rootHash());
  }

  private static void checkPrefix(PrefixTree tree, SortedMap<String, Hash> roots, String prefix) {
    KeysProof proof = tree.provePrefix(prefix);
    List<KeyMatch> expected = new ArrayList<>();
    roots.forEach((k, v) -> {
      if (k.startsWith(prefix)) {
        expected.add(new KeyMatch(k, v));
      }
    });
    assertEquals(expected, proof.matches(), prefix);
    assertEquals(expected.size(), tree.countPrefix(prefix));
    byte[] p = CanonicalKey.bytes(prefix);
    ProofReader reader = new ProofReader(proof.proof());
    if (expected.isEmpty()) {
      checkAbsence(tree, reader, p, true);
    } else {
      Mpt.verifyPath(
          Mpt.treeHash(expected),
          p,
          CanonicalKey.bytes(expected.get(0).key()),
          reader,
          8 * p.length,
          tree.rootHash());
    }
  }

  @Test
  void provesEveryLookupInRandomTrees() {
    Random random = new Random(3);
    for (int round = 0; round < 60; round++) {
      SortedMap<String, Hash> roots = randomKeys(random, round % 20);
      PrefixTree tree = PrefixTree.of(roots);
      assertEquals(roots.size(), tree.size());
      assertEquals(PrefixTree.rootHash(roots), tree.rootHash());
      List<KeyMatch> matches = new ArrayList<>();
      roots.forEach((k, v) -> matches.add(new KeyMatch(k, v)));
      assertEquals(Mpt.treeHash(matches), tree.rootHash());
      for (String target : randomKeys(random, 40).keySet()) {
        checkKey(tree, roots, target);
        checkPrefix(tree, roots, target);
      }
      for (String key : roots.keySet()) {
        checkKey(tree, roots, key);
        checkPrefix(tree, roots, key);
      }
    }
  }

  @Test
  void provesNothingInAnEmptyTree() {
    PrefixTree tree = PrefixTree.of(new TreeMap<>());
    assertEquals(0, tree.size());
    assertEquals(0, tree.proveKey("a").proof().length);
    assertEquals(List.of(), tree.provePrefix("a").matches());
    assertEquals(0, tree.countPrefix("a"));
  }

  @Test
  void rejectsTargetsThatAreNotCanonical() {
    PrefixTree tree = PrefixTree.of(new TreeMap<>(Map.of("a", value("a"))));
    assertThrows(IllegalArgumentException.class, () -> tree.proveKey("a b"));
    assertThrows(IllegalArgumentException.class, () -> tree.provePrefix(""));
    assertThrows(IllegalArgumentException.class, () -> tree.countPrefix("\u00e9"));
  }
}
