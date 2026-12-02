package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.merkle.Hash;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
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
}
