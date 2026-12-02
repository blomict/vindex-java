package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.auditor.WhitespaceFields;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerifier;
import com.blomict.vindex.index.KeyLookup;
import com.blomict.vindex.index.KeyMatch;
import com.blomict.vindex.index.LookupMode;
import com.blomict.vindex.index.ValuesPage;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Random;
import java.util.TreeSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class IndexBuilderTest {

  private static List<byte[]> input;
  private static MerkleTree inputTree;
  private static IndexSnapshot last;
  private static byte[] tlogProof;

  @BeforeAll
  static void build() throws IOException {
    input = Fixtures.inputEntries();
    inputTree = Fixtures.inputTree(input);
    IndexBuilder builder = IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, new WhitespaceFields());
    for (byte[] entry : input) {
      builder.append(entry);
    }
    last = builder.publish(inputTree.root());
    TiledTree output = Fixtures.tree("honest", Fixtures.outputPolicy());
    long size = output.checkpoint().size();
    tlogProof =
        IndexSnapshot.tlogProof(
            last.stateEntry(),
            output.inclusionProof(size - 1),
            Fixtures.file("logs/honest/checkpoint"),
            size);
  }

  private static List<byte[]> publishAt(long from, long... sizes) {
    IndexBuilder builder = IndexBuilder.create(Fixtures.INPUT_ORIGIN, from, new WhitespaceFields());
    List<byte[]> states = new ArrayList<>();
    for (long size : sizes) {
      while (builder.inputSize() < size) {
        builder.append(input.get((int) builder.inputSize()));
      }
      states.add(builder.publish(inputTree.rootAt((int) size)).stateEntry());
    }
    return states;
  }

  @Test
  void publishesTheStatesOfTheReferenceIndex() throws IOException {
    List<byte[]> honest = Fixtures.entries(Fixtures.tree("honest", Fixtures.outputPolicy()));
    List<byte[]> ours = publishAt(0, 0, 700, 1500, 3000);
    for (int i = 0; i < honest.size(); i++) {
      assertArrayEquals(honest.get(i), ours.get(i), "state " + i);
    }
    List<byte[]> suffix = Fixtures.entries(Fixtures.tree("suffix", Fixtures.outputPolicy()));
    List<byte[]> oursSuffix = publishAt(500, 500, 1500, 3000);
    for (int i = 0; i < suffix.size(); i++) {
      assertArrayEquals(suffix.get(i), oursSuffix.get(i), "suffix state " + i);
    }
  }

  /** Byte for byte the responses built with the reference trie and accepted by its client. */
  @Test
  void answersEveryLookupExactlyAsTheReference() {
    int keys = 0;
    int values = 0;
    for (String line : Fixtures.text("reference-responses.txt").lines().toList()) {
      String[] f = line.split(" ", -1);
      if (f[0].equals("keys")) {
        LookupMode mode = f[1].equals("key") ? LookupMode.KEY : LookupMode.PREFIX;
        byte[] expected = Base64.getDecoder().decode(f[3]);
        assertArrayEquals(expected, last.keysResponse(f[2], mode, tlogProof), line);
        keys++;
      } else if (f[0].equals("values")) {
        byte[] expected = Base64.getDecoder().decode(f[3]);
        assertArrayEquals(expected, last.valuesResponse(f[1], Long.parseLong(f[2]), 16), line);
        values++;
      }
    }
    assertEquals(451, keys);
    assertEquals(846, values);
  }

  /** Random lookups near the real keys, checked by the verifying client against brute force. */
  @Test
  void provesRandomLookupsThatTheClientAccepts() {
    IndexVerifier verifier = IndexVerifier.create(Fixtures.outputPolicy(), Fixtures.INPUT_ORIGIN);
    List<String> all = new ArrayList<>();
    last.tree().provePrefix("!").matches(); // warm path
    for (char c = '!'; c <= '~'; c++) {
      last.tree().provePrefix(String.valueOf(c)).matches().forEach(m -> all.add(m.key()));
    }
    TreeSet<String> keys = new TreeSet<>(all);
    assertEquals(last.tree().size(), keys.size());
    Random random = new Random(7);
    for (int i = 0; i < 2000; i++) {
      String base = all.get(random.nextInt(all.size()));
      String target = base.substring(0, 1 + random.nextInt(base.length()));
      if (random.nextBoolean()) {
        target += (char) ('!' + random.nextInt(94));
      }
      LookupMode mode = random.nextBoolean() ? LookupMode.KEY : LookupMode.PREFIX;
      KeyLookup lookup =
          verifier.verifyKeys(last.keysResponse(target, mode, tlogProof), target, mode);
      List<String> found = lookup.matches().stream().map(KeyMatch::key).toList();
      String t = target;
      List<String> expected =
          mode == LookupMode.KEY
              ? (keys.contains(t) ? List.of(t) : List.of())
              : keys.subSet(t, true, t + Character.MAX_VALUE, false).stream().toList();
      assertEquals(expected, found, mode + " " + target);
      if (mode == LookupMode.PREFIX) {
        assertEquals(expected.size(), last.tree().countPrefix(target));
      }
    }
  }

  @Test
  void pagesValuesThatTheClientAccepts() {
    IndexVerifier verifier = IndexVerifier.create(Fixtures.outputPolicy(), Fixtures.INPUT_ORIGIN);
    String key = "golang.org/x/crypto";
    KeyMatch match = last.tree().proveKey(key).matches().get(0);
    List<Long> all = new ArrayList<>();
    Hash root = match.valueRoot();
    long before = 3000;
    for (int pageSize : new int[] {1, 7, 1000}) {
      all.clear();
      root = match.valueRoot();
      before = 3000;
      while (true) {
        byte[] body = last.valuesResponse(key, before, pageSize);
        ValuesPage page = verifier.verifyValues(body == null ? new byte[0] : body, root, 0, before);
        all.addAll(0, page.entryIndices());
        if (!page.hasOlder()) {
          break;
        }
        before = page.nextBefore();
        root = Objects.requireNonNull(page.olderRoot());
      }
      List<Long> expected = new ArrayList<>();
      for (int i = 0; i < input.size(); i++) {
        if (new WhitespaceFields().keys(input.get(i)).contains(key)) {
          expected.add((long) i);
        }
      }
      assertEquals(expected, all, "page size " + pageSize);
    }
  }

  @Test
  void answersNothingForKeysWithoutOccurrences() {
    assertNull(last.valuesResponse("absent", 3000, 16));
    long first =
        Long.parseLong(
            Fixtures.text("reference-responses.txt")
                .lines()
                .filter(l -> l.startsWith("values rsc.io/quote "))
                .reduce((a, b) -> b)
                .orElseThrow()
                .split(" ", -1)[2]);
    // No occurrence of the key comes before the first one.
    assertEquals(true, first > 0);
  }

  @Test
  void rejectsCursorsOutsideTheStateAndBadPageSizes() {
    assertThrows(IllegalArgumentException.class, () -> last.valuesResponse("a", 0, 16));
    assertThrows(IllegalArgumentException.class, () -> last.valuesResponse("a", 3001, 16));
    assertThrows(IllegalArgumentException.class, () -> last.valuesResponse("a", 3000, 0));
    assertThrows(
        IllegalArgumentException.class, () -> last.keysResponse("a b", LookupMode.KEY, tlogProof));
  }

  @Test
  void exposesTheState() {
    IndexState state = last.state();
    assertEquals(3000, state.inputSize());
    assertEquals(inputTree.root(), state.inputRoot());
    assertEquals(last.tree().rootHash(), state.mptRoot());
  }

  @Test
  void validatesItsInputs() {
    assertThrows(
        IllegalArgumentException.class,
        () -> IndexBuilder.create(Fixtures.INPUT_ORIGIN, -1, new WhitespaceFields()));
    for (String origin : List.of("", " a", "a ", "café", "a\tb")) {
      assertThrows(
          IllegalArgumentException.class,
          () -> IndexBuilder.create(origin, 0, new WhitespaceFields()),
          origin);
    }
    assertEquals(0, IndexBuilder.create("a log ~", 0, new WhitespaceFields()).inputSize());
    IndexBuilder builder = IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, e -> List.of("ok", "a b"));
    assertThrows(IllegalStateException.class, () -> builder.append(new byte[0]));
    assertEquals(0, builder.inputSize());
    // An empty input log has exactly one possible root.
    assertThrows(
        IllegalArgumentException.class, () -> builder.publish(Rfc6962.leafHash(new byte[0])));
    assertEquals(Rfc6962.EMPTY_ROOT, builder.publish(Rfc6962.EMPTY_ROOT).state().inputRoot());
    IndexBuilder other = IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, e -> List.of("k"));
    other.append("x".getBytes(StandardCharsets.US_ASCII));
    assertThrows(IllegalArgumentException.class, () -> other.publish(Hash.of(new byte[Hash.SIZE])));
  }
}
