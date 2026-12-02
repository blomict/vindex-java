package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.index.GoVindexVectorsTest.Case;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.VerifierKey;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** Replays valid responses against questions they do not answer: each must be rejected. */
class IndexVerifierTest {

  private final IndexVerifier verifier = GoVindexVectorsTest.verifier();

  private static Case keysCase(String scenario, String mode, String target) {
    return GoVindexVectorsTest.cases("keys").stream()
        .filter(c -> c.header().equals(List.of("keys", scenario, mode, target)))
        .findFirst()
        .orElseThrow();
  }

  private static String text(Case c) {
    return new String(c.body(), StandardCharsets.ISO_8859_1);
  }

  private static byte[] bytes(String text) {
    return text.getBytes(StandardCharsets.ISO_8859_1);
  }

  private void assertRejected(byte[] body, String target, LookupMode mode, String message) {
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class, () -> verifier.verifyKeys(body, target, mode));
    assertTrue(String.valueOf(e.getMessage()).contains(message), e.getMessage());
  }

  @Test
  void anAbsenceProofForOneKeyCannotHideAnother() {
    // The proof that golang.org/x/cryptography is absent ends at golang.org/x/crypto. Replayed as
    // an answer about golang.org/x/crypto, it would hide that key.
    byte[] body = keysCase("main", "key", "golang.org/x/cryptography").body();
    assertRejected(body, "golang.org/x/crypto", LookupMode.KEY, "matches the target");
    assertRejected(body, "golang.org/x/net", LookupMode.KEY, "leaves the target's branch");
  }

  @Test
  void aKeyCannotBeClaimedUnderAnotherName() {
    byte[] body = keysCase("main", "key", "golang.org/x/crypto").body();
    assertRejected(body, "golang.org/x/mod", LookupMode.KEY, "keys other than the target");
    String renamed =
        text(keysCase("main", "key", "golang.org/x/crypto"))
            .replace("golang.org/x/crypto ", "golang.org/x/cryptx ");
    assertRejected(
        bytes(renamed), "golang.org/x/cryptx", LookupMode.KEY, "does not lead to the committed");
  }

  @Test
  void aPrefixResultCannotDropOrAddKeys() {
    Case c = keysCase("main", "prefix", "com.example.");
    String text = text(c);
    // Three keys start with com.example.; drop the middle one.
    String dropped = text.replaceFirst("com\\.example\\.mail\\. [^\\n]*\\n", "");
    assertRejected(
        bytes(dropped), "com.example.", LookupMode.PREFIX, "does not lead to the committed");
    // The same response does not prove anything about a narrower prefix.
    assertRejected(c.body(), "com.example.mail.", LookupMode.PREFIX, "outside the prefix");
    // Nor about a wider one: com.examples. and com.exampl would be missing.
    assertRejected(c.body(), "com.exampl", LookupMode.PREFIX, "split bits are not strictly");
  }

  @Test
  void rejectsMalformedOrInconsistentKeysResponses() {
    String crypto = text(keysCase("main", "key", "golang.org/x/crypto"));
    String absent = text(keysCase("main", "key", "golang.org/x/cryptography"));
    String empty = text(keysCase("empty", "key", "any.key"));
    String emptyRoot = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    String zeroRoot = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    String matchLine = crypto.lines().toList().get(2);
    String cryptoRoot = matchLine.substring(matchLine.indexOf(' ') + 1);
    String hash = crypto.substring(crypto.indexOf("index "));
    hash = hash.lines().toList().get(1);
    int extraStart = crypto.indexOf("extra ");
    String extraLine = crypto.substring(extraStart, crypto.indexOf('\n', extraStart));
    String indexLine = crypto.lines().filter(l -> l.startsWith("index ")).findFirst().orElseThrow();

    record Attack(String body, String target, String message) {}
    List<Attack> attacks =
        List.of(
            new Attack(
                crypto.replace("\n\n", "\n"),
                "golang.org/x/crypto",
                "no empty line before its proof"),
            new Attack(
                // Every blank line after the keys block removed: no checkpoint can be found.
                crypto.substring(0, crypto.indexOf("\n\n") + 2)
                    + crypto.substring(crypto.indexOf("\n\n") + 2).replace("\n\n", "\n"),
                "golang.org/x/crypto",
                "no empty line before its checkpoint"),
            new Attack(
                crypto.replace("c2sp.org/tlog-vindex-keys@v1", "c2sp.org/tlog-vindex-keys@v2"),
                "golang.org/x/crypto",
                "wrong header"),
            new Attack(
                crypto.replace("c2sp.org/tlog-proof@v1", "c2sp.org/tlog-proof@v2"),
                "golang.org/x/crypto",
                "wrong header"),
            new Attack(
                crypto.replace(indexLine + "\n", indexLine + "\n" + (hash + "\n").repeat(64)),
                "golang.org/x/crypto",
                "too many inclusion proof hashes"),
            new Attack(
                crypto.replace(extraLine, "extra "), "golang.org/x/crypto", "extra line is empty"),
            new Attack(
                crypto.replace(extraLine, "extra=" + extraLine.substring(6)),
                "golang.org/x/crypto",
                "lacks the state entry"),
            new Attack(
                crypto.replace(extraLine, extraLine + "="),
                "golang.org/x/crypto",
                "not canonical base64"),
            new Attack(
                crypto.replace(indexLine, "index 0"),
                "golang.org/x/crypto",
                "not the output log's latest"),
            new Attack(
                crypto.replace(indexLine, "indx 2"), "golang.org/x/crypto", "lacks the index line"),
            new Attack(
                crypto.replace(hash, emptyRoot), "golang.org/x/crypto", "not in the output log"),
            new Attack(
                crypto.replaceFirst("proof [^\\n]*\\n", "proof \n"),
                "golang.org/x/crypto",
                "empty proof after a space"),
            new Attack(
                crypto.replaceFirst("proof [^\\n]*\\n", "proof !!\n"),
                "golang.org/x/crypto",
                "proof is not canonical base64"),
            new Attack(
                crypto.replaceFirst("proof [^\\n]*\\n", "prof\n"),
                "golang.org/x/crypto",
                "lacks the proof line"),
            new Attack(
                crypto.replace(cryptoRoot, emptyRoot),
                "golang.org/x/crypto",
                "empty value log root"),
            new Attack(
                crypto.replace(cryptoRoot, zeroRoot),
                "golang.org/x/crypto",
                "empty value log root"),
            new Attack(
                crypto.replace(cryptoRoot, cryptoRoot + " x"),
                "golang.org/x/crypto",
                "match line is malformed"),
            new Attack(
                crypto.replace(
                    "golang.org/x/crypto " + cryptoRoot, "golang.org/x/crypto" + cryptoRoot),
                "golang.org/x/crypto",
                "match line is malformed"),
            new Attack(
                crypto.replace(
                    cryptoRoot + "\n", cryptoRoot + "\ngolang.org/x/cryptz " + cryptoRoot + "\n"),
                "golang.org/x/crypto",
                "keys other than the target"),
            new Attack(
                crypto.replace(
                    "golang.org/x/crypto " + cryptoRoot + "\n",
                    "golang.org/x/crypto "
                        + cryptoRoot
                        + "\ngolang.org/x/crypt "
                        + cryptoRoot
                        + "\n"),
                "golang.org/x/crypto",
                "not strictly increasing"),
            new Attack(
                absent.replaceFirst("proof [^\\n]*\\n", "proof\n"),
                "golang.org/x/cryptography",
                "absence proof is empty"),
            new Attack(
                empty.replace("proof\n", "proof AA==\n"),
                "any.key",
                "proof for an empty index is not empty"),
            new Attack(
                empty.replace("proof\n", "proof\nany.key " + cryptoRoot + "\n"),
                "any.key",
                "matches for an empty range"));
    for (Attack attack : attacks) {
      assertRejected(bytes(attack.body()), attack.target(), LookupMode.KEY, attack.message());
    }

    // Exactly at the limit of 63 inclusion proof hashes, the response is not refused for its
    // length: it fails later, because these hashes prove nothing.
    int hashesStart = crypto.indexOf(indexLine + "\n") + indexLine.length() + 1;
    int hashesEnd = crypto.indexOf("\n\n", hashesStart) + 1;
    String atLimit =
        crypto.substring(0, hashesStart) + (hash + "\n").repeat(63) + crypto.substring(hashesEnd);
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class,
            () -> verifier.verifyKeys(bytes(atLimit), "golang.org/x/crypto", LookupMode.KEY));
    assertFalse(String.valueOf(e.getMessage()).contains("too many"), e.getMessage());
  }

  @Test
  void rejectsDuplicateMatchesInAPrefixResult() {
    String text = text(keysCase("main", "prefix", "com.example."));
    String line =
        text.lines().filter(l -> l.startsWith("com.example.mail. ")).findFirst().orElseThrow();
    String duplicated = text.replace(line + "\n", line + "\n" + line + "\n");
    assertRejected(bytes(duplicated), "com.example.", LookupMode.PREFIX, "not strictly increasing");
  }

  @Test
  void anIndexForAnotherInputLogIsRejected() {
    IndexVerifier other =
        IndexVerifier.create(
            CheckpointPolicy.builder(GoVindexVectorsTest.config("output-origin"))
                .logKey(VerifierKey.parse(GoVindexVectorsTest.config("log-key")))
                .build(),
            "example.com/some-other-log");
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class,
            () -> other.verifyKeys(keysCase("main", "key", "a").body(), "a", LookupMode.KEY));
    assertEquals("index is for a different input log", e.getMessage());
  }

  @Test
  void anOutputLogWithoutTheRequiredWitnessIsRejected() {
    VerifierKey stranger =
        VerifierKey.of("example.com/stranger", SignatureType.COSIGNATURE_ED25519, new byte[32]);
    IndexVerifier strict =
        IndexVerifier.create(
            CheckpointPolicy.builder(GoVindexVectorsTest.config("output-origin"))
                .logKey(VerifierKey.parse(GoVindexVectorsTest.config("log-key")))
                .witness(stranger)
                .witnessQuorum(1)
                .build(),
            GoVindexVectorsTest.config("input-origin"));
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class,
            () -> strict.verifyKeys(keysCase("main", "key", "a").body(), "a", LookupMode.KEY));
    assertTrue(String.valueOf(e.getMessage()).startsWith("output log checkpoint rejected"));
  }

  @Test
  void checksTargetsAndValueParameters() {
    byte[] body = keysCase("main", "key", "a").body();
    assertThrows(
        IllegalArgumentException.class, () -> verifier.verifyKeys(body, "a b", LookupMode.KEY));
    assertThrows(
        IllegalArgumentException.class, () -> verifier.verifyKeys(body, "", LookupMode.KEY));
    Hash root = Rfc6962.leafHash(new byte[] {1});
    byte[] values = bytes("c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5\n");
    assertThrows(
        IllegalArgumentException.class, () -> verifier.verifyValues(values, Mpt.EMPTY, 0, 10));
    assertThrows(
        IllegalArgumentException.class,
        () -> verifier.verifyValues(values, Hash.of(new byte[32]), 0, 10));
    assertThrows(IllegalArgumentException.class, () -> verifier.verifyValues(values, root, 0, 0));
    assertThrows(IllegalArgumentException.class, () -> verifier.verifyValues(values, root, 10, 10));
    assertThrows(IllegalArgumentException.class, () -> verifier.verifyValues(values, root, -1, 10));
  }

  @Test
  void valuesPagesMustFitTheirRange() {
    List<Long> indices = List.of(5L);
    Hash root = IndexVerifier.valueLogRoot(List.of(), 0, indices);
    byte[] body = bytes("c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5\n");
    assertEquals(List.of(5L), verifier.verifyValues(body, root, 0, 6).entryIndices());
    assertThrows(IndexVerificationException.class, () -> verifier.verifyValues(body, root, 0, 5));
    assertThrows(IndexVerificationException.class, () -> verifier.verifyValues(body, root, 6, 7));
    byte[] lying =
        bytes("c2sp.org/tlog-vindex-values@v1\npreceding 6\n" + root + "\n" + root + "\n\n5\n");
    assertThrows(IndexVerificationException.class, () -> verifier.verifyValues(lying, root, 0, 6));
    for (String malformed :
        List.of(
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5\n\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n\n5\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n5\n",
            "c2sp.org/tlog-vindex-values@v2\npreceding 0\n\n5\n",
            "c2sp.org/tlog-vindex-values@v1\n\n5\n",
            "c2sp.org/tlog-vindex-values@v1\nprecedin 0\n\n5\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 1\n\n5\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5\n5\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n05\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n\n5\n\n6\n",
            "c2sp.org/tlog-vindex-values@v1\npreceding 0\n" + "x".repeat(44) + "\n\n5\n")) {
      assertThrows(
          IndexVerificationException.class,
          () -> verifier.verifyValues(bytes(malformed), root, 0, 100),
          malformed);
    }
  }

  @Test
  void aPageCannotClaimMoreOlderEntriesThanFitBeforeIt() {
    // A dishonest index commits to a value log of six entries at 100..105 followed by entry 5.
    // The root is genuine, but six older entries cannot precede entry 5 in [0, 5).
    List<Hash> older = new ArrayList<>();
    List<Hash> leaves = new ArrayList<>();
    for (long i = 100; i < 106; i++) {
      leaves.add(Rfc6962.leafHash(uint64(i)));
    }
    older.add(MerkleTree.of(leaves.subList(0, 4)).root());
    older.add(MerkleTree.of(leaves.subList(4, 6)).root());
    Hash root = IndexVerifier.valueLogRoot(older, 6, List.of(5L));
    byte[] body =
        bytes(
            "c2sp.org/tlog-vindex-values@v1\npreceding 6\n"
                + older.get(0)
                + "\n"
                + older.get(1)
                + "\n\n5\n");
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class, () -> verifier.verifyValues(body, root, 0, 6));
    assertEquals("values response claims more older entries than fit", e.getMessage());
    // The same with a later start index: entries before it cannot be older occurrences either.
    IndexVerificationException fromOne =
        assertThrows(
            IndexVerificationException.class, () -> verifier.verifyValues(body, root, 1, 6));
    assertEquals("values response claims more older entries than fit", fromOne.getMessage());
  }

  @Test
  void valueLogRootsMatchTheReferenceMerkleTreeForEverySplit() {
    Random random = new Random(0x76616c);
    for (int round = 0; round < 60; round++) {
      int count = 1 + random.nextInt(70);
      List<Long> all = new ArrayList<>();
      long next = random.nextInt(5);
      for (int i = 0; i < count; i++) {
        all.add(next);
        next += 1 + random.nextInt(1000);
      }
      List<Hash> leaves = all.stream().map(i -> Rfc6962.leafHash(uint64(i))).toList();
      Hash expected = MerkleTree.of(leaves).root();
      for (int preceding = 0; preceding < count; preceding++) {
        List<Hash> range = compactRange(leaves.subList(0, preceding));
        assertEquals(
            expected,
            IndexVerifier.valueLogRoot(range, preceding, all.subList(preceding, count)),
            "count " + count + " preceding " + preceding);
      }
    }
  }

  /** The compact range of a prefix: the roots of its maximal aligned power-of-two subtrees. */
  private static List<Hash> compactRange(List<Hash> leaves) {
    List<Hash> range = new ArrayList<>();
    int start = 0;
    for (int bit = Integer.highestOneBit(Math.max(1, leaves.size())); bit > 0; bit >>= 1) {
      if ((leaves.size() & bit) != 0) {
        range.add(MerkleTree.of(leaves.subList(start, start + bit)).root());
        start += bit;
      }
    }
    return range;
  }

  private static byte[] uint64(long value) {
    return ByteBuffer.allocate(8).putLong(value).array();
  }

  @Test
  void matchesKeepTheirOrder() {
    KeyLookup lookup =
        verifier.verifyKeys(
            keysCase("main", "prefix", "golang.org/x/").body(), "golang.org/x/", LookupMode.PREFIX);
    List<String> keys = lookup.matches().stream().map(KeyMatch::key).toList();
    assertEquals(
        List.of(
            "golang.org/x/!text",
            "golang.org/x/crypto",
            "golang.org/x/mod",
            "golang.org/x/net",
            "golang.org/x/text"),
        keys);
    assertEquals(LookupMode.PREFIX, lookup.mode());
    assertEquals("golang.org/x/", lookup.target());
    assertFalse(lookup.matches().isEmpty());
  }
}
